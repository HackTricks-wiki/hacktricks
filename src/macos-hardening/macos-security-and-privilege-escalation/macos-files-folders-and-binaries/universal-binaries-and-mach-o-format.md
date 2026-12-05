# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Універсальні бінарні файли macOS і формат Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

У macOS використовується виконуваний формат **Mach-O** . **Універсальний**, або fat-бінарний файл містить кілька фрагментів Mach-O, кожен з яких призначений для окремої архітектури, в одному файлі. У заголовках з відкритим кодом Apple `fat.h` і `loader.h` визначено структури й константи, описані на цій сторінці. <sup>[[5]](#references)</sup>

Образ Mach-O складається з:

- Заголовка
- Команд завантаження
- Даних

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Fat-заголовка

Знайдіть файл за допомогою: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

<pre class="language-c"><code class="lang-c"><strong>#define FAT_MAGIC	0xcafebabe
</strong><strong>#define FAT_CIGAM	0xbebafeca	/* NXSwapLong(FAT_MAGIC) */
</strong>
struct fat_header {
<strong>	uint32_t	magic;		/* FAT_MAGIC or FAT_MAGIC_64 */
</strong><strong>	uint32_t	nfat_arch;	/* number of structs that follow */
</strong>};

struct fat_arch {
	cpu_type_t	cputype;	/* cpu specifier (int) */
	cpu_subtype_t	cpusubtype;	/* machine specifier (int) */
	uint32_t	offset;		/* file offset to this object file */
	uint32_t	size;		/* size of this object file */
	uint32_t	align;		/* alignment as a power of 2 */
};
</code></pre>

Заголовок містить байти **magic** , за якими йде **кількість** **архітектур** , які **містить** файл (`nfat_arch`); кожна архітектура матиме структуру `fat_arch`.

Перевірте за допомогою:

<pre class="language-shell-session"><code class="lang-shell-session">% file /bin/ls
/bin/ls: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64e:Mach-O 64-bit executable arm64e]
/bin/ls (for architecture x86_64):	Mach-O 64-bit executable x86_64
/bin/ls (for architecture arm64e):	Mach-O 64-bit executable arm64e

% otool -f -v /bin/ls
Fat headers
fat_magic FAT_MAGIC
<strong>nfat_arch 2
</strong><strong>architecture x86_64
</strong>    cputype CPU_TYPE_X86_64
    cpusubtype CPU_SUBTYPE_X86_64_ALL
    capabilities 0x0
<strong>    offset 16384
</strong><strong>    size 72896
</strong>    align 2^14 (16384)
<strong>architecture arm64e
</strong>    cputype CPU_TYPE_ARM64
    cpusubtype CPU_SUBTYPE_ARM64E
    capabilities PTR_AUTH_VERSION USERSPACE 0
<strong>    offset 98304
</strong><strong>    size 88816
</strong>    align 2^14 (16384)
</code></pre>

або скористайтеся інструментом [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Як ви, мабуть, здогадалися, універсальний бінарний файл, скомпільований для 2 архітектур, зазвичай **удвічі більший** за файл, скомпільований лише для 1 архітектури.

> [!TIP]
> Під час первинного аналізу шкідливого програмного забезпечення або підозрілих програм не зупиняйтеся на архітектурі, яку `file` визначає як «найкращу». Універсальний бінарний файл може приховувати різні імпорти, команди завантаження або метадані компілятора в кожному фрагменті, тому спершу перелічіть **усі** фрагменти, а потім перевірте кожен окремо:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

У нових SDK macOS також доступні `macho_for_each_slice()` і `macho_best_slice()` у `<mach-o/utils.h>`. На Apple Silicon до macOS 15 функція `macho_best_slice()` могла помилково повертати `EBADARCH` для виконуваного стороннього бінарного файла `arm64`; у macOS 15 цю помилку виправили. Використовуйте `macho_for_each_slice()` або `lipo -archs`, щоб перелічити всі фрагменти, а не вважати невдалий пошук найкращого фрагмента доказом того, що жоден фрагмент не може виконуватися.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Порівняння підписів коду між фрагментами

Кожна архітектура в універсальному бінарному файлі має власні CodeDirectory і CDHash. Під час аудиту підписаного виконуваного файла або привілейованого допоміжного процесу перевіряйте **підпис кожного фрагмента**. Різні CDHash — це нормально; натомість порівнюйте ідентифікатор підпису, прапорці CodeDirectory та права доступу.<sup>[[8]](#references)</sup>

Для політик, що зіставляють CDHash, один хеш ідентифікує лише один шлях виконання для конкретної архітектури. Apple рекомендує перелічити фрагменти й перевірити кожен за допомогою `codesign --arch`.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Докладніше про структуру підпису й перевірку див. у розділі [Підписування коду в macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Заголовок Mach-O**

Заголовок містить основну інформацію про файл, зокрема байти magic, за якими його можна розпізнати як файл Mach-O, і відомості про цільову архітектуру. Знайти його можна за допомогою: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

```c
#define	MH_MAGIC	0xfeedface	/* the mach magic number */
#define MH_CIGAM	0xcefaedfe	/* NXSwapInt(MH_MAGIC) */
struct mach_header {
	uint32_t	magic;		/* mach magic number identifier */
	cpu_type_t	cputype;	/* cpu specifier (e.g. I386) */
	cpu_subtype_t	cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file (usage and alignment for the file) */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
};

#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_CIGAM_64 0xcffaedfe /* NXSwapInt(MH_MAGIC_64) */
struct mach_header_64 {
	uint32_t	magic;		/* mach magic number identifier */
	int32_t		cputype;	/* cpu specifier */
	int32_t		cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
	uint32_t	reserved;	/* reserved */
};
```

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Типи файлів Mach-O

Існують різні типи файлів; їх визначення можна знайти, наприклад, у [**вихідному коді тут**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Найважливіші з них:

- `MH_OBJECT`: Переміщуваний об’єктний файл (проміжні результати компіляції, ще не виконувані файли).
- `MH_EXECUTE`: Виконувані файли.
- `MH_FVMLIB`: Файл бібліотеки з фіксованою віртуальною пам’яттю.
- `MH_CORE`: Дампи пам’яті.
- `MH_PRELOAD`: Попередньо завантажений виконуваний файл (більше не підтримується в XNU).
- `MH_DYLIB`: Динамічні бібліотеки.
- `MH_DYLINKER`: Динамічний компонувальник.
- `MH_BUNDLE`: «Файли плагінів». Створюються за допомогою параметра -bundle у gcc та явно завантажуються через `NSBundle` або `dlopen`.
- `MH_DSYM`: Супровідний файл `.dSYM` (файл із символами для налагодження).
- `MH_KEXT_BUNDLE`: Розширення ядра.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Або за допомогою [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Прапорці Mach-O**

У вихідному коді також визначено кілька прапорців, корисних для завантаження бібліотек:

- `MH_NOUNDEFS`: Немає невизначених посилань (повністю скомпоновано).
- `MH_DYLDLINK`: Компонування Dyld.
- `MH_PREBOUND`: Динамічні посилання попередньо прив’язані.
- `MH_SPLIT_SEGS`: Файл розділяє сегменти лише для читання та для читання й запису.
- `MH_WEAK_DEFINES`: Двійковий файл містить слабкі визначені символи.
- `MH_BINDS_TO_WEAK`: Двійковий файл використовує слабкі символи.
- `MH_ALLOW_STACK_EXECUTION`: Зробити стек виконуваним.
- `MH_NO_REEXPORTED_DYLIBS`: Бібліотека не містить команд LC_REEXPORT.
- `MH_PIE`: Незалежний від розташування виконуваний файл.
- `MH_HAS_TLV_DESCRIPTORS`: Є секція зі змінними локальними для потоку.
- `MH_NO_HEAP_EXECUTION`: Не виконувати код зі сторінок купи/даних
- `MH_HAS_OBJC`: Бінарний файл містить секції Objective-C
- `MH_SIM_SUPPORT`: Підтримка симулятора
- `MH_DYLIB_IN_CACHE`: Використовується для dylib і фреймворків у спільному кеші бібліотек.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Команди завантаження Mach-O**

Тут задається **розташування файлу в пам’яті** : указується **розташування таблиці символів**, контекст головного потоку на початку виконання та необхідні **спільні бібліотеки**. Динамічному завантажувачу **(dyld)** надаються інструкції щодо завантаження бінарного файлу в пам’ять.

Для цього використовується структура **load_command** , визначена у згаданому файлі **`loader.h`**:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Існує близько **50 різних типів команд завантаження** , які система обробляє по-різному. Найпоширеніші з них: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` і `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> По суті, цей тип команди завантаження визначає, **як завантажувати \_\_TEXT** (виконуваний код) **і \_\_DATA** (дані процесу) **сегменти** відповідно до **зміщень, указаних у секції даних** під час виконання бінарного файлу.

Ці команди **визначають сегменти** , які **відображаються** у **просторі віртуальної пам’яті** процесу під час його виконання.

Є **різні типи** сегментів, наприклад сегмент **\_\_TEXT** , у якому міститься виконуваний код програми, і сегмент **\_\_DATA** , що містить дані, які використовує процес. Ці **сегменти розташовані в секції даних** файлу Mach-O.

**Кожен сегмент** можна додатково **розділити** на кілька **секцій**. **Структура команди завантаження** містить **відомості** про **ці секції** у відповідному сегменті.

Спочатку в заголовку розташовано **заголовок сегмента**:

<pre class="language-c"><code class="lang-c">struct segment_command_64 { /* for 64-bit architectures */
	uint32_t	cmd;		/* LC_SEGMENT_64 */
	uint32_t	cmdsize;	/* includes sizeof section_64 structs */
	char		segname[16];	/* segment name */
	uint64_t	vmaddr;		/* memory address of this segment */
	uint64_t	vmsize;		/* memory size of this segment */
	uint64_t	fileoff;	/* file offset of this segment */
	uint64_t	filesize;	/* amount to map from the file */
	int32_t		maxprot;	/* maximum VM protection */
	int32_t		initprot;	/* initial VM protection */
<strong>	uint32_t	nsects;		/* number of sections in segment */
</strong>	uint32_t	flags;		/* flags */
};
</code></pre>

Приклад заголовка сегмента:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Цей заголовок визначає **кількість секцій, заголовки яких розташовані після нього** :

```c
struct section_64 { /* for 64-bit architectures */
	char		sectname[16];	/* name of this section */
	char		segname[16];	/* segment this section goes in */
	uint64_t	addr;		/* memory address of this section */
	uint64_t	size;		/* size in bytes of this section */
	uint32_t	offset;		/* file offset of this section */
	uint32_t	align;		/* section alignment (power of 2) */
	uint32_t	reloff;		/* file offset of relocation entries */
	uint32_t	nreloc;		/* number of relocation entries */
	uint32_t	flags;		/* flags (section type and attributes)*/
	uint32_t	reserved1;	/* reserved (for offset or index) */
	uint32_t	reserved2;	/* reserved (for count or sizeof) */
	uint32_t	reserved3;	/* reserved */
};
```

Приклад **заголовка секції**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Якщо **додати** **зміщення секції** (0x37DC) до **зміщення** , з якого **починається архітектура**, у цьому випадку `0x18000`, отримаємо --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Також можна отримати **відомості про заголовки** з **командного рядка** за допомогою:

```bash
otool -lv /bin/ls
```

Поширені сегменти, завантажувані цією командою:

- **`__PAGEZERO`:** Вона вказує ядру **відобразити** **нульову адресу** так, щоб її **не можна було читати, змінювати чи виконувати**. Змінні maxprot і minprot у структурі встановлено в нуль, щоб вказати, що на цій сторінці **немає прав на читання, запис і виконання**.
  - Таке виділення пам’яті важливе для **зменшення ризику вразливостей, пов’язаних із розіменуванням нульового вказівника**. Це пов’язано з тим, що XNU забезпечує захищену нульову сторінку, завдяки чому перша сторінка пам’яті (і лише вона) недоступна (за винятком i386). Бінарний файл може виконати цю вимогу, створивши невеликий сегмент \_\_PAGEZERO (за допомогою `-pagezero_size`), який охоплюватиме перші 4 КБ, а решту 32-бітної пам’яті залишить доступною як у режимі користувача, так і в режимі ядра.
- **`__TEXT`**: Містить **виконуваний** **код** із дозволами на **читання** та **виконання** (без дозволу на запис). Типові секції цього сегмента:
  - `__text`: скомпільований двійковий код
  - `__const`: константні дані (лише для читання)
  - `__[c/u/os_log]string`: рядкові константи C, Unicode або журналів os_log
  - `__stubs` і `__stubs_helper`: беруть участь у процесі завантаження динамічних бібліотек
  - `__unwind_info`: дані для розмотування стека.
  - Зверніть увагу: увесь цей вміст підписано, але також позначено як виконуваний (що створює більше можливостей для експлуатації секцій, яким цей дозвіл не обов’язково потрібен, наприклад секцій, призначених для рядків).
- **`__DATA`**: Містить дані, доступні для **читання** та **запису** (без дозволу на виконання).
  - `__got:` таблиця глобальних зміщень
  - `__nl_symbol_ptr`: вказівник на символ із відкладеним зв’язуванням (зв’язується під час завантаження)
  - `__la_symbol_ptr`: вказівник на символ із лінивим зв’язуванням (зв’язується під час використання)
  - `__const`: дані мають бути доступні лише для читання (насправді це не так)
  - `__cfstring`: рядки CoreFoundation
  - `__data`: глобальні змінні (яким присвоєно початкові значення)
  - `__bss`: статичні змінні (яким не присвоєно початкових значень)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist тощо): інформація, яку використовує середовище виконання Objective-C
- **`__DATA_CONST`**: \_\_DATA.\_\_const не гарантовано є константним (має дозвіл на запис); це також стосується інших вказівників і GOT. У цій секції `__const`, деякі ініціалізатори й таблиця GOT (після розв’язання) за допомогою `mprotect` переводяться в режим **лише для читання** .
- **`__AUTH` / `__AUTH_CONST`**: часто трапляються в новіших двійкових файлах для Apple Silicon. Ці сегменти містять вказівники, які потрібно автентифікувати під час завантаження або використання (наприклад, `__auth_got`). Якщо трюк із повторним прив’язуванням, перехопленням або виправленням імпорту перевіряє лише застарілі розділи `__got` / `__la_symbol_ptr`, він може пропустити справжні місця викликів у сучасних двійкових файлах `arm64e`. Докладніше про ці розділи дивіться [на цій сторінці](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: містить інформацію для компонувальника (dyld), зокрема записи таблиць символів, рядків і переміщень. Це універсальний контейнер для вмісту, який не належить до `__TEXT` або `__DATA`; його вміст описано в інших командах завантаження.
  - Інформація dyld: переміщення бази, опкоди зв’язування для нетривалого, тривалого та слабкого зв’язування, а також інформація про експорт
  - Початки функцій: таблиця початкових адрес функцій
  - Дані в коді: острівці даних у \_\_тексті
  - Таблиця символів: символи у двійковому файлі
  - Таблиця непрямих символів: символи вказівників і заглушок
  - Таблиця рядків
  - Підпис коду
- **`__OBJC`**: містить інформацію, яку використовує середовище виконання Objective-C. Хоча цю інформацію також можна знайти в сегменті \_\_DATA, у різних розділах \_\_objc\_\*.
- **`__RESTRICT`**: сегмент без вмісту з єдиним розділом **`__restrict`** (також порожнім), який гарантує, що під час запуску двійкового файла змінні середовища DYLD ігноруватимуться.

Як можна було побачити в коді, **сегменти також підтримують прапорці** (хоча їх використовують нечасто):

- `SG_HIGHVM`: лише для ядра (не використовується)
- `SG_FVMLIB`: не використовується
- `SG_NORELOC`: сегмент не містить переміщень
- `SG_PROTECTED_VERSION_1`: шифрування. Наприклад, Finder використовує його для шифрування сегмента тексту `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** містить точку входу в **атрибуті entryoff.** Під час завантаження **dyld** просто **додає** це значення до (розташованої в пам’яті) **базової адреси двійкового файла**, а потім **переходить** до цієї інструкції, щоб розпочати виконання коду двійкового файла.

**`LC_UNIXTHREAD`** містить значення, які мають бути в регістрах під час запуску головного потоку. Цей механізм уже застарів, але **`dyld`** досі його використовує. Значення регістрів, задані таким чином, можна побачити за допомогою:

```bash
otool -l /usr/lib/dyld
[...]
Load command 13
        cmd LC_UNIXTHREAD
    cmdsize 288
     flavor ARM_THREAD_STATE64
      count ARM_THREAD_STATE64_COUNT
	    x0  0x0000000000000000 x1  0x0000000000000000 x2  0x0000000000000000
	    x3  0x0000000000000000 x4  0x0000000000000000 x5  0x0000000000000000
	    x6  0x0000000000000000 x7  0x0000000000000000 x8  0x0000000000000000
	    x9  0x0000000000000000 x10 0x0000000000000000 x11 0x0000000000000000
	    x12 0x0000000000000000 x13 0x0000000000000000 x14 0x0000000000000000
	    x15 0x0000000000000000 x16 0x0000000000000000 x17 0x0000000000000000
	    x18 0x0000000000000000 x19 0x0000000000000000 x20 0x0000000000000000
	    x21 0x0000000000000000 x22 0x0000000000000000 x23 0x0000000000000000
	    x24 0x0000000000000000 x25 0x0000000000000000 x26 0x0000000000000000
	    x27 0x0000000000000000 x28 0x0000000000000000  fp 0x0000000000000000
	     lr 0x0000000000000000 sp  0x0000000000000000  pc 0x0000000000004b70
	   cpsr 0x00000000

[...]
```

### **`LC_CODE_SIGNATURE`**

{{#ref}}
../../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/mach-o-entitlements-and-ipsw-indexing.md
{{#endref}}


Містить інформацію про **підпис коду файла Mach-O**. Він містить лише **зміщення** , яке **вказує** на **блок підпису**. Зазвичай це розташовано в самому кінці файлу.\
Докладніше про цей розділ можна дізнатися в [**цій публікації в блозі**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) і [**цьому фрагменті коду**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Підтримка шифрування двійкових файлів. Однак, звісно, якщо зловмиснику вдасться скомпрометувати процес, він зможе зняти дамп пам’яті в незашифрованому вигляді.

### **`LC_LOAD_DYLINKER`**

Містить **шлях до виконуваного файла динамічного компонувальника** , який відображає спільні бібліотеки в адресний простір процесу. **Значення завжди дорівнює `/usr/lib/dyld`**. Важливо зазначити, що в macOS відображення dylib відбувається в **режимі користувача**, а не в режимі ядра.

### **`LC_IDENT`**

Застаріло, але якщо налаштовано створення дампів у разі паніки, створюється дамп ядра Mach-O, а версія ядра задається в команді `LC_IDENT`.

### **`LC_UUID`**

Випадковий UUID. Сам по собі він ні для чого не корисний, але XNU кешує його разом з іншими даними про процес. Його можна використовувати у звітах про аварійне завершення.

### **`LC_BUILD_VERSION`**

Сучасні двійкові файли зазвичай містять цю команду, щоб оголосити **цільову платформу**, **мінімальну версію ОС**, **версію SDK** і, за бажанням, **версії інструментів** , використаних для збирання цього фрагмента. З погляду атакувальника чи реверс-інженера це дуже корисно, щоб визначити, як було зібрано зразок, і швидко виявити підозрілі універсальні двійкові файли, у яких один фрагмент скомпільовано з іншим SDK або цільовою версією розгортання. У старіших двійкових файлах натомість може використовуватися `LC_VERSION_MIN_*`.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Дозволяє вказати змінні середовища для dyld перед запуском процесу. Це може бути дуже небезпечно, оскільки дає змогу виконувати довільний код у процесі, тому ця команда завантаження використовується лише в збірці dyld з `#define SUPPORT_LC_DYLD_ENVIRONMENT` і додатково обмежує обробку змінними вигляду `DYLD_..._PATH`, що задають шляхи завантаження.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` і `LC_DYLD_CHAINED_FIXUPS`**

У сучасних ланцюжках інструментів метадані експортування, зв’язування та переміщення часто зберігаються в цих командах, а не лише в старіших кодах операцій `LC_DYLD_INFO[_ONLY]`. Обидві є записами `linkedit_data_command`, що вказують на дані в **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: компактне префіксне дерево із символами, які експортує образ.
- **`LC_DYLD_CHAINED_FIXUPS`**: ланцюжки виправлень для кожного сегмента, які dyld використовує для застосування переміщень і зв’язувань. На Apple Silicon тут також можна знайти багато сучасних виправлень автентифікованих вказівників.

Ці метадані дуже корисні для відновлення імпортів і експортів, розуміння того, чому залежність, завантажена через `@rpath`, була розв’язана саме так, або з’ясування причини невдалої спроби перехоплення чи повторного зв’язування на сучасній цільовій платформі `arm64e`. `dyld_info` також можна застосовувати до **шляхів до dylib, наявних лише в кеші** , які не існують на диску як окремі файли. Це дуже зручно в сучасній macOS, де багато системних бібліотек містяться лише в спільному кеші.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Ця сучасна команда завантаження має значення переважно під час перевірки **колекцій ядра та файлів типу kernelcache**. Замість того щоб представляти окремий самостійний образ, зовнішній Mach-O виступає контейнером, а кожен `LC_FILESET_ENTRY` вказує на вбудований Mach-O із власним **ідентифікатором запису**, подібним до шляху, адресою VM і зміщенням у файлі. Якщо ви проводите реверс-інжиніринг компонентів ядра сучасних macOS/iOS, ця команда часто слугує зв’язком між контейнером верхнього рівня та фактичним образом, який потрібно витягти або дизасемблювати.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Практичні способи вилучення описано на [цій іншій сторінці про розширення ядра macOS і kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Ця команда завантаження описує **динамічну** **бібліотеку** -залежність, яка **вказує** **завантажувачу** (dyld) **завантажити й зв’язати цю бібліотеку**. Для **кожної бібліотеки** , потрібної двійковому файлу Mach-O, є команда завантаження `LC_LOAD_DYLIB`.

- Ця команда завантаження має структуру типу **`dylib_command`** (яка містить структуру dylib з описом фактичної залежної динамічної бібліотеки):

```objectivec
struct dylib_command {
        uint32_t        cmd;            /* LC_LOAD_{,WEAK_}DYLIB */
        uint32_t        cmdsize;        /* includes pathname string */
        struct dylib    dylib;          /* the library identification */
};

struct dylib {
    union lc_str  name;                 /* library's path name */
    uint32_t timestamp;                 /* library's build time stamp */
    uint32_t current_version;           /* library's current version number */
    uint32_t compatibility_version;     /* library's compatibility vers number*/
};
```

![LC DYLD ENVIRONMENT - LC LOAD DYLIB: uint32 t версія сумісності; / номер версії сумісності бібліотеки /](<../../../images/image (486).png>)

Цю інформацію також можна отримати з командного рядка:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Деякі бібліотеки, потенційно пов’язані зі шкідливим ПЗ:

- **DiskArbitration**: моніторинг USB-накопичувачів
- **AVFoundation:** захоплення аудіо та відео
- **CoreWLAN**: сканування мереж Wi-Fi.

> [!TIP]
> Бінарний файл Mach-O може містити **один або кілька** **конструкторів**, які буде **виконано** **до** адреси, зазначеної в **LC_MAIN**.\
> Зміщення всіх конструкторів зберігаються в секції **\_\_mod_init_func** сегмента **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Дані Mach-O**

В основі файла лежить область даних, що складається з кількох сегментів, визначених в області команд завантаження. **У кожному сегменті можуть міститися різні секції даних**, причому кожна секція **містить код або дані** певного типу.

> [!TIP]
> Дані — це, по суті, частина, що містить усю **інформацію** , яку завантажують команди завантаження **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Сюди належать:

- **Таблиця функцій:** містить інформацію про функції програми.
- **Таблиця символів**: містить інформацію про зовнішні функції, які використовує бінарний файл.
- Вона також може містити імена внутрішніх функцій і змінних та інші дані.

Для перевірки можна скористатися інструментом [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Або з командного рядка:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Дописані дані та накладення, розібрані у зворотному напрямку

Замість іменованої секції Mach-O завантажувач може зберігати конфігурацію в дописаних даних. Тоді зворотний парсер шукає кінцевий маркер, зчитує розмір, записаний безпосередньо перед ним, і використовує це значення, щоб знайти й розшифрувати блок даних перед ним. В одному з досліджених універсальних завантажувачів така структура використовувалася для URL-адреси завантажувача, зашифрованої XOR:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Під час аналізу незнайомого бінарного файла перевірте байти навколо впізнаваних кінцевих маркерів і простежте всі обчислення розміру у зворотному напрямку, перш ніж припускати, що рядки або конфігурація мають належати до секції команд завантаження. Маркер і XOR-ключ залежать від конкретного зразка; універсальним є прийом із самодокументованим кінцевим маркером.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Типові секції Objective-C

У сегменті `__TEXT` (r-x):

- `__objc_classname`: назви класів (рядки)
- `__objc_methname`: назви методів (рядки)
- `__objc_methtype`: типи методів (рядки)

У сегменті `__DATA` (rw-):

- `__objc_classlist`: покажчики на всі класи Objective-C
- `__objc_nlclslist`: покажчики на класи Objective-C, що не завантажуються ліниво
- `__objc_catlist`: покажчик на категорії
- `__objc_nlcatlist`: покажчик на категорії, що не завантажуються ліниво
- `__objc_protolist`: список протоколів
- `__objc_const`: константні дані
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Див. також: [Рефлексивне завантаження Mach-O](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## <span class="translation-source-anchor" id="swift"></span>Стрімкий

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Зрізи Mach-O не такі прості, як може здатися](https://objective-see.org/blog/blog_0x80.html)
- [2] [Сторінка man dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Як прочитати власні права доступу](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (сніпет)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Відкритий код Apple — Mach-O `fat.h` і `loader.h`](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist — Нова версія викрадача даних MacSync для macOS націлена на криптоентузіастів і розробників](https://securelist.com/macsync-new-version/121383/)
- [7] [Мистецтво шкідливого програмного забезпечення для Mac, том 2 — аналіз бінарних файлів](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Усередині підписування коду: хеші](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Дозволення та заборона програм і бінарних файлів](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
