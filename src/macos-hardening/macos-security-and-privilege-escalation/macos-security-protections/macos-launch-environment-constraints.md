# <span class="translation-source-anchor" id="macos-launchenvironment-constraints--trust-cache"></span>Обмеження запуску/середовища в macOS і кеш довіри

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Обмеження запуску в macOS запровадили для підвищення безпеки, **регулюючи, як, ким і звідки можна запускати процес**. Їх запровадили в macOS Ventura; вони надають структуру, яка розподіляє **кожен системний двійковий файл за окремими категоріями обмежень**, визначеними в **кеші довіри** — списку системних двійкових файлів і відповідних хешів​. Ці обмеження поширюються на кожен виконуваний двійковий файл у системі та передбачають набір **правил** , що визначають вимоги для **запуску певного двійкового файла**. Правила охоплюють власні обмеження, яких має дотримуватися двійковий файл, обмеження батьківського процесу, яких має дотримуватися його батьківський процес, та відповідальні обмеження, яких мають дотримуватися інші відповідні об’єкти​.<sup>[[1]](#references)[[4]](#references)</sup>

Починаючи з macOS Sonoma, механізм поширюється на сторонні програми завдяки **обмеженням середовища**, що дає розробникам змогу захищати свої програми, указуючи **набір ключів і значень для обмежень середовища.**<sup>[[5]](#references)</sup>

Ви визначаєте **обмеження середовища запуску та бібліотек** у словниках обмежень, які можна зберегти у **файлах списків властивостей `launchd`** або в **окремих файлах списків властивостей** , що використовуються під час підписування коду.<sup>[[5]](#references)</sup>

Є 4 типи обмежень:

- **Власні обмеження**: обмеження, що застосовуються до **запущеного** двійкового файла.
- **Батьківський процес**: обмеження, що застосовуються до **батьківського процесу** (наприклад, **`launchd`** , який запускає службу XP)
- **Відповідальні обмеження**: обмеження, що застосовуються до **процесу, який викликає службу** під час взаємодії XPC
- **Обмеження завантаження бібліотек**: використовуйте їх, щоб вибірково описувати код, який можна завантажити

Отже, коли процес намагається запустити інший процес — викликаючи `execve(_:_:_:)` або `posix_spawn(_:_:_:_:_:_:)`, — операційна система перевіряє, чи **виконуваний** файл **відповідає** **власному обмеженню**. Вона також перевіряє, чи виконуваний файл **батьківського** **процесу** **відповідає** **обмеженню батьківського процесу**, а також чи виконуваний файл **відповідального** **процесу** **відповідає обмеженню відповідального процесу** виконуваного файла. Якщо будь-яке з цих обмежень запуску не виконано, операційна система не запускає програму.

Якщо під час завантаження бібліотеки будь-яка частина **обмеження бібліотеки не виконується**, ваш процес **не завантажує** бібліотеку.

## <span class="translation-source-anchor" id="lc-categories"></span>Категорії LC

LC складається з **фактів** і **логічних операцій** (І, АБО тощо), які поєднують факти.

[**Факти, які може використовувати LC, задокументовано**](https://developer.apple.com/documentation/security/defining_launch_environment_and_library_constraints). Наприклад:

- is-init-proc: логічне значення, яке вказує, чи має виконуваний файл бути процесом ініціалізації операційної системи (`launchd`).
- is-sip-protected: логічне значення, яке вказує, чи має виконуваний файл бути файлом, захищеним засобом System Integrity Protection (SIP).
- `on-authorized-authapfs-volume:` логічне значення, яке вказує, чи завантажила операційна система виконуваний файл з авторизованого автентифікованого тому APFS.
- `on-authorized-authapfs-volume`: Логічне значення, яке вказує, чи завантажила операційна система виконуваний файл із авторизованого автентифікованого тому APFS.
  - Том Cryptexes
- `on-system-volume:` Логічне значення, яке вказує, чи завантажила операційна система виконуваний файл із поточного завантаженого системного тому.
  - Усередині /System...
- ...

Під час підписування двійкового файла Apple **призначає йому категорію LC** у **кеші довіри**.

- **Категорії LC в iOS 16** було [**відновлено й задокументовано тут**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056).<sup>[[6]](#references)</sup>
- Поточні **категорії LC (macOS 14** — Sonoma) було відновлено, а їхні [**описи наведено тут**](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53).<sup>[[7]](#references)</sup>

Наприклад, категорія 1 має такий вигляд:<sup>[[7]](#references)</sup>

```
Category 1:
        Self Constraint: (on-authorized-authapfs-volume || on-system-volume) && launch-type == 1 && validation-category == 1
        Parent Constraint: is-init-proc
```

- `(on-authorized-authapfs-volume || on-system-volume)`: має бути на системному томі або томі Cryptexes.
- `launch-type == 1`: має бути системною службою (plist у LaunchDaemons).
- `validation-category == 1`: виконуваний файл операційної системи.
- `is-init-proc`: Launchd

### <span class="translation-source-anchor" id="reversing-lc-categories"></span>Зворотне відновлення категорій LC

Докладніше про це можна дізнатися [**тут**](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints), але загалом їх визначено в **AMFI (AppleMobileFileIntegrity)**, тому потрібно завантажити Kernel Development Kit, щоб отримати **KEXT**. Символи, що починаються з **`kConstraintCategory`** , — це **цікаві** символи. Якщо їх витягти, ви отримаєте потік у кодуванні DER (ASN.1), який потрібно декодувати за допомогою [ASN.1 Decoder](https://holtstrom.com/michael/tools/asn1decoder.php) або бібліотеки python-asn1 та її скрипту `dump.py`, [andrivet/python-asn1](https://github.com/andrivet/python-asn1/tree/master), що надасть вам зрозуміліший рядок.<sup>[[3]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="environment-constraints"></span>Обмеження середовища

Це налаштовані обмеження запуску, задані в **сторонніх програмах**. Розробник може вибрати **факти** й **логічні операнди для використання** у своїй програмі, щоб обмежити доступ до неї.

Обмеження середовища програми можна перелічити за допомогою:

```bash
codesign -d -vvvv app.app
```

## <span class="translation-source-anchor" id="trust-caches"></span>Кеші довіри

У **macOS** є кілька кешів довіри:

- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4`**
- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4`**
- **`/System/Library/Security/OSLaunchPolicyData`**

А в iOS, схоже, він розташований у **`/usr/standalone/firmware/FUD/StaticTrustCache.img4`**.

> [!WARNING]
> У macOS на пристроях із Apple Silicon, якщо підписаного Apple двійкового файла немає в кеші довіри, AMFI відмовить у його завантаженні.

### <span class="translation-source-anchor" id="enumerating-trust-caches"></span>Перелік кешів довіри

Попередні файли кешу довіри мають формат **IMG4** і **IM4P**, причому IM4P — це секція даних формату IMG4.

За допомогою [**pyimg4**](https://github.com/m1stadev/PyIMG4) можна витягти дані з баз:

```bash
# Installation
python3 -m pip install pyimg4

# Extract payloads data
cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/BaseSystemTrustCache.img4 -p /tmp/BaseSystemTrustCache.im4p
pyimg4 im4p extract -i /tmp/BaseSystemTrustCache.im4p -o /tmp/BaseSystemTrustCache.data

cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/StaticTrustCache.img4 -p /tmp/StaticTrustCache.im4p
pyimg4 im4p extract -i /tmp/StaticTrustCache.im4p -o /tmp/StaticTrustCache.data

pyimg4 im4p extract -i /System/Library/Security/OSLaunchPolicyData -o /tmp/OSLaunchPolicyData.data
```

(Інший варіант — скористатися інструментом [**img4tool**](https://github.com/tihmstar/img4tool), який працюватиме навіть на M1, хоча випуск застарілий, а також на x86_64, якщо встановити його у відповідні місця.)

Тепер можна скористатися інструментом [**trustcache**](https://github.com/CRKatri/trustcache), щоб отримати інформацію в читабельному форматі:

```bash
# Install
wget https://github.com/CRKatri/trustcache/releases/download/v2.0/trustcache_macos_arm64
sudo mv ./trustcache_macos_arm64 /usr/local/bin/trustcache
xattr -rc /usr/local/bin/trustcache
chmod +x /usr/local/bin/trustcache

# Run
trustcache info /tmp/OSLaunchPolicyData.data | head
trustcache info /tmp/StaticTrustCache.data | head
trustcache info /tmp/BaseSystemTrustCache.data | head

version = 2
uuid = 35EB5284-FD1E-4A5A-9EFB-4F79402BA6C0
entry count = 969
0065fc3204c9f0765049b82022e4aa5b44f3a9c8 [none] [2] [1]
00aab02b28f99a5da9b267910177c09a9bf488a2 [none] [2] [1]
0186a480beeee93050c6c4699520706729b63eff [none] [2] [2]
0191be4c08426793ff3658ee59138e70441fc98a [none] [2] [3]
01b57a71112235fc6241194058cea5c2c7be3eb1 [none] [2] [2]
01e6934cb8833314ea29640c3f633d740fc187f2 [none] [2] [2]
020bf8c388deaef2740d98223f3d2238b08bab56 [none] [2] [3]
```

Кеш довіри має таку структуру, де **категорія LC — це 4-й стовпець**

```c
struct trust_cache_entry2 {
	uint8_t cdhash[CS_CDHASH_LEN];
	uint8_t hash_type;
	uint8_t flags;
	uint8_t constraintCategory;
	uint8_t reserved0;
} __attribute__((__packed__));
```

Потім можна скористатися таким скриптом, як [**цей**](https://gist.github.com/xpn/66dc3597acd48a4c31f5f77c3cc62f30), щоб витягти дані.

З цих даних можна визначити програми зі **значенням обмежень запуску `0`** — саме вони не мають обмежень ([**дивіться тут**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056), що означає кожне значення).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="attack-mitigations"></span>Засоби захисту від атак

Обмеження запуску могли б запобігти кільком давнім атакам, **гарантуючи, що процес не запускатиметься за неочікуваних умов:** наприклад, із неочікуваних місць або за викликом неочікуваного батьківського процесу (якщо запускати його має лише launchd).

Крім того, обмеження запуску також **захищають від атак зі зниженням версії.**

Однак вони **не захищають від типових зловживань XPC** , ін’єкцій коду **Electron** або **ін’єкцій dylib** за відсутності перевірки бібліотек (якщо невідомі ідентифікатори команд, яким дозволено завантажувати бібліотеки).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="xpc-daemon-protection"></span>Захист демонів XPC

У випуску Sonoma варто відзначити **конфігурацію відповідальності** служби XPC демона. За службу XPC відповідає вона сама, а не клієнт, який підключається. Це задокументовано у звіті про відгук FB13206884. Така конфігурація може здаватися недосконалою, оскільки вона дозволяє певні взаємодії зі службою XPC:

- **Запуск служби XPC**: якщо вважати це помилкою, така конфігурація не дозволяє запускати службу XPC за допомогою коду зловмисника.
- **Підключення до активної служби**: якщо служба XPC уже працює (можливо, її активувала початкова програма), перешкод для підключення до неї немає.

Хоча впровадження обмежень для служби XPC може бути корисним, **звужуючи часове вікно для потенційних атак**, воно не усуває основну проблему. Для забезпечення безпеки служби XPC принципово важливо **належним чином перевіряти клієнта, який підключається**. Це єдиний спосіб посилити безпеку служби. Також варто зазначити, що згадана конфігурація відповідальності наразі працює, хоча це може не відповідати задуму розробників.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="electron-protection"></span>Захист Electron

Навіть якщо вимагається, щоб програму **запускала LaunchService** (відповідно до обмежень для батьківського процесу), цього можна досягти за допомогою **`open`** (який може задавати змінні середовища) або API **Launch Services** (у якому можна вказати змінні середовища).<sup>[[3]](#references)</sup>

Про загальний механізм MACF, що лежить в основі атрибутів запуску для конкретної політики, див. [Атрибути запуску для конкретної політики MACF](macos-macf-mandatory-access-control-framework.md#policy-specific-spawn-attributes-as-a-macf-input).

### <span class="translation-source-anchor" id="cve-2025-43253---overriding-the-built-in-constraints-at-spawn-time"></span>CVE-2025-43253 — перевизначення вбудованих обмежень під час запуску

Обмеження запуску (офіційно — **вимоги до полегшеного коду**, *LWCR*) забезпечуються **політикою AMFI MAC**. `posix_spawn` дає змогу викликачеві передати довільний блок даних політиці MAC через **`posix_spawnattr_setmacpolicyinfo_np()`**, і AMFI приймала переданий викликачем словник LWCR цим шляхом. Помилка полягала в тому, що **обмеження, надані зловмисником, замінювали вбудовані обмеження двійкового файла** , а не перевірялися на додаток до них:

- Створіть мінімальний (навіть порожній) словник обмежень запуску.
- Установіть **категорію обмеження `127`** — значення, яке AMFI дозволяє в атрибутах запуску, але **не застосовує** : система лише записує в журнал `Launch Constraint Violation (not enforcing)`, а не блокує виконання.
- Передайте його через атрибути запуску — і процес запуститься в контексті, у якому його справжні обмеження та обмеження батьківського процесу заборонили б запуск.

Після виправлення перевіряються **обидва** набори обмежень — вбудовані та надані, тож наданий словник більше не може послабити вбудовані обмеження.<sup>[[2]](#references)</sup>

> [!TIP]
> Саме таку загальну схему варто шукати під час аудиту застосування обмежень: API, що дає змогу недовіреним даним *задавати* політику, заслуговує на увагу, якщо механізм політик трактує передане значення як заміну, а не як додаткову вимогу.



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Objective by the Sea #OBTS v6.0, день 2 (пряма трансляція)](https://youtu.be/f1HA5QhLQ7Y?t=24146)
- [2] [CVE-2025-43253: обхід обмежень запуску в macOS (wts.dev)](https://wts.dev/posts/bypassing-launch-constraints/)
- [3] [Докладний розбір обмежень запуску та середовища — theevilbit](https://theevilbit.github.io/posts/launch_constraints_deep_dive/)
- [4] [Чому системна програма або утиліта командного рядка не запускається? Обмеження запуску та кеші довіри — The Eclectic Light Company](https://eclecticlight.co/2023/06/13/why-wont-a-system-app-or-command-tool-run-launch-constraints-and-trust-caches/)
- [5] [Захистіть свою програму для Mac за допомогою обмежень середовища — WWDC23](https://developer.apple.com/videos/play/wwdc2023/10266/)
- [6] [Опис обмежень запуску, представлених в iOS 16 (gist LinusHenze)](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)
- [7] [Обмеження запуску в macOS Sonoma (14) (gist theevilbit)](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)
- [8] [За межами добрих старих LaunchAgents — про це тут](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)
{{#include ../../../banners/hacktricks-training.md}}
