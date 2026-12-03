# <span class="translation-source-anchor" id="macos-kernel-vulnerabilities"></span>Уразливості ядра macOS

{{#include ../../../banners/hacktricks-training.md}}

Недавня експлуатація ядра macOS полягає вже не стільки в «завантаженні простого непідписаного kext і отриманні ring-0», скільки у використанні **парсерів Mach/MIG**, **клієнтів користувацького простору IOKit**, **гонок лише за даними всередині XNU** та **демонів зі спеціальними правами** , які й досі можуть знову відкривати поверхню атаки ядра. Щоб розібратися з конкретними інтерфейсами, перегляньте також сторінки про [**IOKit**](macos-iokit.md) і [**розширення ядра / вилучення kernelcache**](macos-kernel-extensions.md).

## <span class="translation-source-anchor" id="attack-surfaces-that-still-matter"></span>Поверхні атаки, які досі мають значення

- **Обробники Mach/MIG** у системних демонах і службах, що взаємодіють із ядром: некоректні дескриптори, дані поза смугою (OOL) і багатоповідомленнєві потоки зі збереженням стану.
- **Клієнти користувацького простору IOKit**: специфічний для селекторів розбір даних, методи з доступом за правами та бібліотеки-обгортки/демони, що приховують справжній граф викликів.
- **Примітиви XNU, що змінюють лише дані**: гонки навколо облікових даних, вказівників під захистом SMR, зон лише для читання та інші місця, де пошкодження змінює політику без попереднього отримання контролю над RIP/PC.
- **Сторонній / допоміжний код ядра**: застарілі kext трапляються рідше, але корпоративні парки пристроїв, системи Apple Silicon зі зниженим рівнем безпеки та пакети постачальників `.fs` / допоміжних компонентів і далі створюють цінні шляхи до ядра.

## <span class="translation-source-anchor" id="pwning-ota"></span>[Злам OTA](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)

У [**цьому звіті**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) кілька вразливостей у ланцюжку OTA-оновлення поєднано, щоб скомпрометувати ядро через зловживання конвеєром оновлення ПЗ і можливостями, пов’язаними з rootless.<sup>[[3]](#references)</sup>

[**PoC**](https://github.com/jhftss/POC/tree/main/CVE-2022-46722).

---

## <span class="translation-source-anchor" id="2024-in-the-wild-kernel-protection-bypass-chain-cve-2024-23225--cve-2024-23296"></span>2024: ланцюжок обходу захисту ядра, використаний у реальних атаках (CVE-2024-23225 і CVE-2024-23296)

У [**березневих випусках оновлень безпеки macOS за 2024 рік**](https://support.apple.com/en-us/120895) Apple усунула дві проблеми, які **активно використовувалися**:<sup>[[6]](#references)</sup>

- **CVE-2024-23225 – ядро**: помилка пошкодження пам’яті, за допомогою якої зловмисник із довільним читанням/записом у пам’ять ядра міг обійти захист пам’яті ядра.
- **CVE-2024-23296 – RTKit**: друга помилка пошкодження пам’яті з таким самим публічним описом наслідків.

Докладних публічних відомостей про першопричини поки мало, але ця пара добре нагадує, що сучасні ланцюжки експлойтів Apple часто потребують **чогось більшого, ніж «просто» читання/запис у ядро**: саме робота після експлуатації, спрямована на захист пам’яті, код, пов’язаний із співпроцесором, або вторинні межі довіри, часто дає змогу стабілізувати весь ланцюжок.

Швидка оцінка оновлень:

```bash
sw_vers
uname -v
softwareupdate --history | tail -n 20
```

---

## <span class="translation-source-anchor" id="2025-smr--read-only-credential-race-cve-2025-24118"></span>2025: гонка SMR і облікових даних лише для читання (CVE-2025-24118)

[**Опис TRAVERTINE**](https://jprx.io/cve-2025-24118/) Джозефа Равічандрана — чудовий сучасний приклад розбору XNU, адже це **не** класичне переповнення буфера:<sup>[[1]](#references)</sup>

- `proc_ro.p_ucred` — це **вказівник під захистом SMR** , збережений в об’єкті `proc_ro`, доступному лише для **читання** .
- Автори запису мають оновлювати цей вказівник **атомарно**.
- У `kauth_cred_proc_update()` для зміни `p_ucred` використовувався `zalloc_ro_mut(...)`; на x86_64 цей шлях зрештою доходить до `memcpy` / `rep movsb`, тож конкурентний читач може побачити **частково записаний вказівник**.
- Помилка перетворюється на **підвищення привілеїв лише через зміну даних**: якщо пошкоджений вказівник на облікові дані вказує на інший чинний об’єкт облікових даних, поточний потік може успадкувати привілейованіший стан, не захоплюючи попередньо явний контроль над потоком виконання.

Мінімальний шаблон запуску:

```c
// writer thread: force frequent credential swaps
while (1) {
    setgid(real_gid);
    setgid(saved_or_effective_gid);
}

// reader thread: repeatedly dereference current credentials
while (1) {
    (void)getgid();
}
```

Корисна евристика для аудиту: якщо в шляху ядра поєднуються **читачі SMR**, **модифікація зон лише для читання** та **метадані облікових даних або завдань**, перевірте, чи оновлення використовують атомарні варіанти `zalloc_ro_mut_*`, а не допоміжні засоби на основі копіювання.

---

## <span class="translation-source-anchor" id="2024-2025-sip-bypass-that-re-opens-kernel-loading-paths-cve-2024-44243"></span>2024–2025: обхід SIP, що знову відкриває шляхи завантаження коду ядра (CVE-2024-44243)

Microsoft показала, що `storagekitd` можна використати для **обходу SIP** , а потім знову зробити актуальним сторонній код ядра на машинах, які інакше здавалися б такими, що вже «після kext». Ключова ідея:<sup>[[2]](#references)</sup>

1. Помістити або перезаписати шкідливий пакет `.fs` у `/Library/Filesystems`.
2. Запустити `storagekitd` через Disk Utility або `diskutil`.
3. Дозволити демону зі спеціальними правами запускати виконувані файли пакета **без належного скидання привілеїв / перевірки шляху**.
4. Скористатися отриманим обходом SIP, щоб змінити захищений стан файлової системи та, як у демонстрації Microsoft, перевизначити список виключень розширень ядра.

Для дослідників ядра головний висновок полягає в тому, що **поверхню атаки ядра можна знову відкрити через користувацькі керувальні демони**, навіть якщо пряме завантаження сторонніх kext суворо обмежене.

Корисне для первинного аналізу:

```bash
ls -la /Library/Filesystems
find /Library/Filesystems -maxdepth 3 -type f \( -name 'mount_*' -o -name 'fsck_*' -o -name 'newfs_*' \) 2>/dev/null
log stream --style syslog --predicate 'process == "storagekitd" || process == "diskarbitrationd"'
kmutil showloaded --collection aux
```

---

## <span class="translation-source-anchor" id="fuzzing--research-workflow"></span>Робочий процес фазингу й досліджень

Якщо ви активно шукаєте помилки цього класу, нещодавні публічні дослідження вказують в одному напрямку:

- [**KextFuzz**](https://www.usenix.org/conference/usenixsecurity23/presentation/yin) і досі залишається одним із найкращих орієнтирів для досліджень ядра в епоху Apple Silicon. Для відновлення покриття він використовує **статичне переписування бінарного коду** , під час тестування вимикає шляхи, **захищені правами** , і визначає структуру інтерфейсів на основі обгорток простору користувача.<sup>[[4]](#references)</sup>
- Матеріал Project Zero [**Простий фазинг розширень ядра macOS у просторі користувача за допомогою IDA і TinyInst**](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html) демонструє дуже практичний робочий процес для **перенесення kext / fileset у простір користувача** , щоб фазити код із великою кількістю парсерів на значно вищій швидкості, перш ніж відтворювати помилку на пристрої.<sup>[[5]](#references)</sup>
- Для цілей із великою кількістю Mach створюйте тестові стенди навколо **реальних форматів повідомлень і багатокрокових автоматів станів**, а не лише окремих блоків із селекторами. Нещодавні дослідження CoreAudio/Mach від Project Zero та доповіді на конференціях, як-от **Фазинг на швидкості Mach** , демонструють, чому послідовності повідомлень зі станом дають стабільні результати.

Короткий список команд, які ви часто використовуватимете:

```bash
# Loaded auxiliary / 3rd party kernel code
kmutil showloaded --collection aux

# Fileset entries in the boot kernel collection
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Diffable version info before matching a KDK / symbols pack
sw_vers
uname -a
```

## <span class="translation-source-anchor" id="quick-enumeration-cheatsheet"></span>Коротка шпаргалка з переліком

```bash
uname -a                          # Kernel build
sw_vers                           # ProductVersion / BuildVersion
kmutil showloaded                 # List loaded kernel extensions
kmutil showloaded --collection aux  # Auxiliary / 3rd party collections
kextstat 2>/dev/null | grep -v com.apple
csrutil status                    # Check SIP state
spctl --status                    # Confirm Gatekeeper state
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Joseph Ravichandran — TRAVERTINE: CVE-2025-24118](https://jprx.io/cve-2025-24118/)
- [2] [Блог безпеки Microsoft — Аналіз CVE-2024-44243: обхід захисту цілісності системи macOS через розширення ядра](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Mickey Jin — Кошмар OTA-оновлення Apple: обхід перевірки підпису та захоплення контролю над ядром](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [4] [Tingting Yin та ін. — KextFuzz: фазинг розширень ядра macOS на Apple Silicon шляхом використання механізмів пом’якшення (USENIX Security ’23)](https://www.usenix.org/conference/usenixsecurity23/presentation/yin)
- [5] [Ivan Fratric (Project Zero) — Простий фазинг розширень ядра macOS у просторі користувача за допомогою IDA і TinyInst](https://projectzero.google/2024/11/simple-macos-kernel-extension-fuzzing.html)
- [6] [Про вміст оновлення безпеки macOS Sonoma 14.4 — служба підтримки Apple](https://support.apple.com/en-us/120895)

{{#include ../../../banners/hacktricks-training.md}}
