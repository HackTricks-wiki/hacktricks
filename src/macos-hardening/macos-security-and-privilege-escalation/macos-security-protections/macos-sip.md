# <span class="translation-source-anchor" id="macos-sip"></span>SIP у macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Основна інформація**

**Захист цілісності системи (SIP)** у macOS — це механізм, призначений для запобігання несанкціонованим змінам важливих системних папок навіть з боку користувачів із найвищими привілеями. Ця функція відіграє вирішальну роль у підтримці цілісності системи, обмежуючи такі дії, як додавання, змінення або видалення файлів у захищених областях. SIP захищає такі основні папки:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Правила роботи SIP визначено у файлі конфігурації **`/System/Library/Sandbox/rootless.conf`**. У цьому файлі шляхи, перед якими стоїть зірочка (\*), позначено як винятки із суворих обмежень SIP.

Розгляньмо приклад:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Цей фрагмент свідчить, що хоча SIP зазвичай захищає каталог **`/usr`** , у деяких його підкаталогах (`/usr/libexec/cups`, `/usr/local` і `/usr/share/man`) зміни дозволено, про що свідчить зірочка (\*) перед відповідними шляхами.

Щоб перевірити, чи захищено каталог або файл засобами SIP, скористайтеся командою **`ls -lOd`** і перевірте, чи є прапорець **`restricted`** або **`sunlnk`** . Наприклад:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

У цьому випадку прапорець **`sunlnk`** означає, що сам каталог `/usr/libexec/cups` **не можна видалити**, однак файли в ньому можна створювати, змінювати або видаляти.

З іншого боку:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Тут прапорець **`restricted`** означає, що каталог `/usr/libexec` захищено SIP. У каталозі, захищеному SIP, не можна створювати, змінювати або видаляти файли.

Крім того, якщо файл має розширений **`com.apple.rootless`** **атрибут**, його також буде **захищено SIP**.

> [!TIP]
> Зауважте, що перехоплювач **Sandbox** **`hook_vnode_check_setextattr`** запобігає будь-яким спробам змінити розширений атрибут **`com.apple.rootless`.**

**SIP також обмежує інші дії root-користувача** , зокрема:

- Завантаження ненадійних розширень ядра
- Отримання портів завдань для процесів, підписаних Apple
- Змінення змінних NVRAM
- Увімкнення налагодження ядра

Параметри зберігаються у змінній NVRAM як бітові прапорці (`csr-active-config` на Intel; для ARM значення `lp-sip0` зчитується із завантаженого дерева пристроїв). Прапорці можна знайти у вихідному коді XNU у файлі `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="sip-status"></span>Стан SIP

Перевірити, чи ввімкнено SIP у вашій системі, можна за допомогою такої команди:

```bash
csrutil status
```

Якщо потрібно вимкнути SIP, перезавантажте комп’ютер у режимі відновлення (під час запуску натисніть Command+R), а потім виконайте таку команду:

```bash
csrutil disable
```

Якщо ви хочете залишити SIP увімкненим, але прибрати захист від налагодження, це можна зробити так:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Інші обмеження

- **Забороняє завантаження непідписаних розширень ядра** (kexts), гарантуючи, що із системним ядром взаємодіють лише перевірені розширення.
- **Перешкоджає налагодженню** системних процесів macOS, захищаючи основні компоненти системи від несанкціонованого доступу та змін.
- **Перешкоджає використанню таких інструментів,** як dtrace, для перевірки системних процесів, додатково захищаючи цілісність роботи системи.

[**Дізнайтеся більше про інформацію SIP у цій доповіді**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**Права, пов’язані із SIP**

- `com.apple.rootless.xpc.bootstrap`: керування launchd
- `com.apple.rootless.install[.heritable]`: доступ до файлової системи
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: керування UF_DATAVAULT
- `com.apple.rootless.xpc.bootstrap`: можливості налаштування XPC
- `com.apple.rootless.xpc.effective-root`: права root через XPC launchd
- `com.apple.rootless.restricted-block-devices`: доступ до необроблених блокових пристроїв
- `com.apple.rootless.internal.installer-equivalent`: необмежений доступ до файлової системи
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: повний доступ до NVRAM
- `com.apple.rootless.storage.label`: змінення файлів, обмежених атрибутом xattr com.apple.rootless із відповідною міткою
- `com.apple.rootless.volume.VM.label`: підтримка файлу підкачки VM на томі

## <span class="translation-source-anchor" id="sip-bypasses"></span>Обхід SIP

Обхід SIP дає зловмиснику змогу:

- **Отримати доступ до даних користувачів**: читати конфіденційні дані користувачів, як-от пошту, повідомлення та історію Safari, в усіх облікових записах.
- **Обійти TCC**: безпосередньо маніпулювати базою даних TCC (Transparency, Consent, and Control), щоб надати несанкціонований доступ до вебкамери, мікрофона та інших ресурсів.
- **Забезпечити постійну присутність**: розмістити шкідливе програмне забезпечення в захищених SIP місцях, де його буде важко видалити навіть із правами root. Це також дає змогу втручатися в роботу Malware Removal Tool (MRT).
- **Завантаження розширень ядра**: попри додаткові засоби захисту, обхід SIP спрощує завантаження непідписаних розширень ядра.

### <span class="translation-source-anchor" id="installer-packages"></span>Пакети інсталятора

**Пакети інсталятора, підписані сертифікатом Apple** , можуть обходити цей захист. Це означає, що навіть пакети, підписані звичайними розробниками, буде заблоковано, якщо вони намагатимуться змінити каталоги, захищені SIP.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Відсутній файл SIP

Одна з потенційних лазівок полягає в тому, що **файл, указаний у `rootless.conf`, але якого наразі не існує**, можна створити. Зловмисне програмне забезпечення може скористатися цим, щоб **закріпитися** в системі. Наприклад, шкідлива програма може створити файл .plist у `/System/Library/LaunchDaemons`, якщо він указаний у `rootless.conf`, але відсутній.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Право **`com.apple.rootless.install.heritable`** дає змогу обходити SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Було виявлено, що можна було **підмінити пакет інсталятора після перевірки його підпису коду системою** , і тоді система встановлювала шкідливий пакет замість оригінального. Оскільки ці дії виконував **`system_installd`**, це давало змогу обійти SIP.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Якщо пакет інсталювали з підключеного образу або зовнішнього диска, **інсталятор** **виконував** бінарний файл із **цієї файлової системи** (а не із захищеного SIP розташування), через що **`system_installd`** виконував довільний бінарний файл.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="cve-2021-30892---shrootless"></span>CVE-2021-30892 — Shrootless

[**Дослідники, автори цієї публікації в блозі**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/), виявили вразливість у механізмі захисту цілісності системи (SIP) macOS, названу вразливістю «Shrootless». Ця вразливість пов’язана з демоном **`system_installd`** , який має право **`com.apple.rootless.install.heritable`**, що дає змогу будь-якому його дочірньому процесу обходити обмеження SIP для файлової системи.<sup>[[4]](#references)</sup>

Демон **`system_installd`** встановлює пакети, підписані **Apple**.

Дослідники виявили, що під час встановлення пакета, підписаного Apple (файлу .pkg), **`system_installd`** **запускає** усі включені до пакета **скрипти після інсталяції** . Ці скрипти виконує оболонка за замовчуванням — **`zsh`**, яка автоматично **виконує** команди з файлу **`/etc/zshenv`** , якщо він існує, навіть у неінтерактивному режимі. Зловмисники могли скористатися цією поведінкою: створити шкідливий файл `/etc/zshenv` і дочекатися, поки **`system_installd` запустить `zsh`**, щоб виконувати на пристрої довільні операції.<sup>[[4]](#references)</sup>

Крім того, було виявлено, що **`/etc/zshenv` можна використовувати як загальний метод атаки**, а не лише для обходу SIP. Профіль кожного користувача містить файл `~/.zshenv`, який працює так само, як `/etc/zshenv`, але не потребує прав root. Цей файл можна використовувати для закріплення в системі, запускаючи його щоразу, коли стартує `zsh`, або для підвищення привілеїв. Якщо користувач із правами адміністратора підвищує привілеї до root за допомогою `sudo -s` або `sudo <command>`, спрацьовує файл `~/.zshenv`, фактично підвищуючи привілеї до root.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

У [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) виявили, що процес **`system_installd`** усе ще можна було використати, оскільки він поміщав **скрипт після встановлення в папку з випадковою назвою, захищену SIP, усередині `/tmp`**. Проблема полягала в тому, що **сама `/tmp` не захищена SIP**, тож на неї можна було **підключити** **віртуальний образ**, після чого **інсталятор** поміщав туди **скрипт після встановлення**, **відключав** віртуальний образ, **відновити** усі **папки** й **додати** скрипт **після встановлення** із **корисним навантаженням** для виконання.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[утиліта fsck_cs](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Виявлено вразливість, через яку **`fsck_cs`** можна було змусити пошкодити важливий файл, оскільки вона могла переходити за **символічними посиланнями**. Зокрема, зловмисники створили посилання з _`/dev/diskX`_ на файл `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Запуск **`fsck_cs`** на _`/dev/diskX`_ призводив до пошкодження `Info.plist`. Цілісність цього файлу має вирішальне значення для SIP (System Integrity Protection) операційної системи, яка контролює завантаження розширень ядра. Після пошкодження файлу здатність SIP керувати винятками для ядра порушується.<sup>[[6]](#references)</sup>

Команди для використання цієї вразливості:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Використання цієї вразливості має серйозні наслідки. Файл `Info.plist`, який зазвичай відповідає за керування дозволами для розширень ядра, стає неефективним. Через це стає неможливо блокувати певні розширення, зокрема `AppleHWAccess.kext`. Отже, коли механізм керування SIP виходить з ладу, це розширення можна завантажити, отримавши несанкціонований доступ на читання й запис до оперативної пам’яті системи.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Монтування поверх захищених SIP папок](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Було можливо змонтувати нову файлову систему поверх **папок, захищених SIP, щоб обійти захист**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Обхід захисту під час оновлення (2016)](https://objective-see.org/blog/blog_0x14.html)

Систему налаштовано на завантаження з вбудованого образу диска інсталятора в `Install macOS Sierra.app` для оновлення ОС за допомогою утиліти `bless`. Використовується така команда:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Безпеку цього процесу можна скомпрометувати, якщо зловмисник змінить образ оновлення (`InstallESD.dmg`) перед завантаженням. Для цього динамічний завантажувач (dyld) підмінюють шкідливою версією (`libBaseIA.dylib`). Унаслідок цієї підміни код зловмисника виконується під час запуску інсталятора.<sup>[[7]](#references)</sup>

Код зловмисника отримує контроль під час процесу оновлення, використовуючи довіру системи до інсталятора. Атака здійснюється шляхом зміни образу `InstallESD.dmg` за допомогою підміни методів (method swizzling), зокрема методу `extractBootBits`. Це дає змогу впровадити шкідливий код до використання образу диска.<sup>[[7]](#references)</sup>

Крім того, у складі `InstallESD.dmg` є `BaseSystem.dmg`, який слугує кореневою файловою системою для коду оновлення. Впровадження в неї динамічної бібліотеки дає змогу шкідливому коду працювати в процесі, здатному змінювати файли на рівні ОС, значно підвищуючи ризик компрометації системи.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

У цій доповіді з [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) показано, як **`systemmigrationd`** (який може обходити SIP) запускає скрипти **bash** і **perl** , якими можна зловживати через змінні середовища **`BASH_ENV`** і **`PERL5OPT`**.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Як [**детально описано в цій публікації блогу**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), скрипт `postinstall` із пакета `InstallAssistant.pkg` виконував:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

і можна було створити символічне посилання в `${SHARED_SUPPORT_PATH}/SharedSupport.dmg`, яке давало змогу користувачеві **зняти обмеження з будь-якого файлу, обходячи захист SIP**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Право **`com.apple.rootless.install`** дає змогу обходити SIP

Відомо, що право `com.apple.rootless.install` дає змогу обходити захист цілісності системи (SIP) у macOS. Зокрема, про нього згадувалося у зв’язку з [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/).<sup>[[10]](#references)</sup>

У цьому конкретному випадку це право має системна служба XPC, розташована за адресою `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc`. Це дає змогу відповідному процесу обходити обмеження SIP. Крім того, ця служба надає метод, який дає змогу переміщувати файли без застосування будь-яких заходів безпеки.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Запечатані знімки системи

Запечатані знімки системи — це функція, яку Apple представила в **macOS Big Sur (macOS 11)** як частину механізму **захисту цілісності системи (SIP)** , щоб забезпечити додатковий рівень безпеки та стабільності системи. По суті, це версії системного тому лише для читання.

Ось докладніше:

1. **Незмінність системи**: запечатані знімки системи роблять системний том macOS «незмінним», тобто його неможливо змінити. Це запобігає несанкціонованим або випадковим змінам системи, які можуть поставити під загрозу безпеку чи стабільність системи.
2. **Оновлення системного програмного забезпечення**: під час інсталяції оновлень або нових версій macOS система створює новий знімок. Потім завантажувальний том macOS використовує **APFS (файлову систему Apple)** , щоб перейти до цього нового знімка. Застосування оновлень стає безпечнішим і надійнішим, оскільки в разі збою під час оновлення система завжди може повернутися до попереднього знімка.
3. **Розділення даних**: У поєднанні з концепцією розділення томів із даними та системою, запровадженою в macOS Catalina, функція Sealed System Snapshot гарантує, що всі ваші дані й налаштування зберігаються на окремому томі «**Дані**». Таке розділення відокремлює ваші дані від системи, спрощуючи процес оновлення системи та підвищуючи її безпеку.

Пам’ятайте, що macOS керує цими знімками автоматично, і вони не займають додаткового місця на диску завдяки можливості спільного використання простору в APFS. Також важливо зазначити, що ці знімки відрізняються від **знімків Time Machine** — резервних копій усієї системи, доступних користувачам.

### <span class="translation-source-anchor" id="check-snapshots"></span>Перевірка знімків

Команда **`diskutil apfs list`** показує **відомості про томи APFS** та їхню структуру:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

У попередньому виводі видно, що **доступні користувачеві розташування** змонтовано в `/System/Volumes/Data`.

Крім того, **знімок системного тому macOS** змонтовано в `/`, і він **запечатаний** (криптографічно підписаний ОС). Тож якщо обійти SIP і змінити його, **ОС більше не завантажиться**.

Також можна **перевірити, чи ввімкнено запечатування** , виконавши:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Крім того, диск зі знімком змонтовано лише для **читання**:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [SyScan360 — Stefan Esser — OS X El Capitan: занурення в S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 — блог Objective-See](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: «Unauthd» (три) логічні помилки ftw! — блог Objective-See](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft виявила нову вразливість macOS — Shrootless, яка може обійти System Integrity Protection](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Технічний аналіз: CVE-2022-22583 — Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Безпеку Apple fruitless rootless зламано кодом, що вміщується в один твіт — The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\] Обхід System Integrity Protection від Apple — блог Objective-See](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 — Мігрень: унікальний обхід SIP у MacOS — Pearse, Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple усуває вразливості у скриптах інсталятора — блог Kandji](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: доказ концепції обходу SIP можна вмістити навіть у твіт](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
