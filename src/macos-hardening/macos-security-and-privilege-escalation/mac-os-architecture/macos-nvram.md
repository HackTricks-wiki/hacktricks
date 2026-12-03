# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM у macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

**NVRAM** (енергонезалежна пам’ять із довільним доступом) зберігає дані мікропрограми та стан раннього завантаження поза звичайною файловою системою macOS. Вплив на безпеку залежить і від змінної, і від архітектури завантаження:

| Змінна | Призначення / значення для безпеки |
|---|---|
| `boot-args` | Аргументи, що передаються ядру. Аргументи для налагодження або послаблення безпеки відфільтровуються, якщо політика завантаження їх не дозволяє. |
| `csr-active-config` | Бітова маска SIP на комп’ютерах Mac з Intel. На Apple silicon відповідна політика міститься в `LocalPolicy` для окремого тому, а не береться безпосередньо з цієї змінної. |
| `efi-boot-device` / `efi-boot-device-data` | Ціль завантаження EFI на комп’ютерах Mac з Intel. |
| `boot-volume` | Стан вибору тому завантаження на Apple silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Приклади звичайних постійних налаштувань. |

Важливо розрізняти **дані, збережені в NVRAM** , і **політику безпеки, прийняту ланцюжком завантаження**. На Apple silicon Secure Enclave підписує `LocalPolicy` для кожної групи томів завантаження; одноразове число, що зберігається в компоненті Secure Storage, захищає від повторного відтворення. Отже, зміна властивості NVRAM із подібною назвою сама по собі не переписує прийняту політику завантаження.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Доступ до NVRAM із простору користувача

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Зчитування та збір базових даних

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

Не вважайте кожен незнайомий ключ зловмисним. Апаратне забезпечення, recoveryOS, оновлення, «Локатор» і помилки завантаження створюють змінні, залежні від моделі та версії. Порівнюйте знімок із попереднім базовим знімком того самого **комп’ютера Mac**, а неочікувані двійкові блоки, змінений вибір завантаження або аргументи, що послаблюють безпеку, розглядайте як зачіпки, а не доказ компрометації.

### <span class="translation-source-anchor" id="writing-nvram"></span>Записування в NVRAM

Користувач root може створювати або змінювати багато звичайних змінних, але для захищених змінних додатково мають значення простір імен змінної, SIP, правила ядра для кожної змінної та обмежені дозволи Apple. Тому успішне виконання `sudo` для нешкідливого користувацького ключа **не** доводить, що процес може змінювати `boot-args`, SIP або змінні системного регіону.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Під час тестування не використовуйте `nvram -c`: ця команда запитує видалення всіх змінних, які можна видалити, і може змінити поведінку завантаження/відновлення. Деякі змінні доступні лише ядру, захищені дозволами, приховані під час читання або можуть бути видалені лише під час скидання NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Дозволи NVRAM і `CS_NVRAM_UNRESTRICTED`

Під час exec XNU зіставляє `com.apple.rootless.restricted-nvram-variables.heritable` із прапорцем процесу **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Це не те саме, що звичайна перевірка ефективного UID 0. Також існують вужчі приватні дозволи для окремих змінних або операцій.

Перевіряйте дозволи, а не покладайтеся на рядок загальних прапорців, який виводить `codesign`:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Під час аудиту привілейованого допоміжного процесу відстежуйте **фактичну ідентичність клієнта та шлях запиту**. Уразливість confused deputy у службі з відповідними повноваженнями може бути кориснішою, ніж прямий виклик `nvram`, але доступна змінна чи операція все одно можуть бути обмежені XNU.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Стан SIP на Intel і `LocalPolicy` на Apple Silicon

### Intel: `csr-active-config`

На Intel параметр `csr-active-config` кодує винятки `CSR_ALLOW_*`. Позиції бітів, які зазвичай мають значення:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Перевірте чинне налаштування за допомогою `csrutil status`; у виводі `nvram` необроблені дані можуть бути представлені у вигляді байтів у форматі little-endian із кодуванням відсотків. Див. [macOS SIP](../macos-security-protections/macos-sip.md), щоб дізнатися про наслідки для захисту й обходу.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: перевірка прийнятої політики завантаження

На Apple silicon поле `sip0` у підписаній Secure Enclave структурі `LocalPolicy` містить біти політики SIP, які раніше зберігалися в NVRAM. Інші важливі поля політики: `sip1` (дозволити збій перевірки кореневого хешу SSV), `sip2` (не блокувати пам’ять ядра за допомогою CTRR) і `sip3` (вимкнути список дозволених значень `boot-args` в iBoot). Змінювати ці поля можна лише з пов’язаної пари One True recoveryOS (1TR); для ввімкнення `sip3` також потрібно перейти на режим Permissive Security.<sup>[[4]](#references)</sup>

Під час переліку використовуйте лише операції перегляду:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> Під час аудиту не використовуйте параметри `bputil`, що змінюють політику. Звичайний злам macOS не повинен давати змогу непомітно ввімкнути наведені вище поля: для переходу на нижчий рівень захисту потрібен фізичний доступ до пов’язаної пари 1TR і автентифікація власника.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Наслідки для безпеки

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>`boot-args` як підсилювач наслідків зламу

Такі аргументи, як параметри налагодження ядра, `kcsuffix=development` або `amfi_get_out_of_my_way=1`, можуть послабити захист на наступних етапах завантаження, але лише якщо платформа їх приймає. На Apple silicon у режимах Full або Reduced Security iBoot фільтрує аргументи, що послаблюють захист; аргументи без обмежень потребують описаного вище переходу політики `sip3` на нижчий рівень захисту. На Intel обмеження SIP для NVRAM так само не дає вважати, що оболонка root автоматично забезпечує контроль над `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Зверніться до матеріалів про [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) та [налагодження ядра](macos-kernel-extensions.md), а не припускайте, що історичний аргумент працює однаково в усіх випусках macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Виконання `rc.trampoline` із даних NVRAM

Нещодавні дослідження задокументували конкретний механізм використання даних NVRAM: платформний двійковий файл Apple `/System/Library/CoreServices/rc.trampoline`. Коли launchd бачить аргумент завантаження `rc.trampoline=1`, це завдання завантаження читає властивість `apple-trusted-trampoline` з `IODeviceTree:/options`, записує її в тимчасовий виконуваний файл, запускає його призупиненим, перевіряє стан підпису коду, від’єднує файл і відновлює його виконання. Це завдання завантаження блокує launchd, доки дочірній процес не завершиться.<sup>[[5]](#references)</sup>

Це **механізм закріплення після зниження рівня захисту, а не обхід SIP**. Для продемонстрованого сценарію потрібно було вимкнути SIP, щоб завдання завантаження виконалося і можна було встановити `boot-args`. У дослідженні також зафіксовано приблизну верхню межу розміру значення — 390 КБ. Її цінність полягає в тому, що виконувані байти можуть зберігатися поза звичайною файловою системою та матеріалізуватися під час завантаження після того, як зловмисник уже отримав необхідне зниження рівня захисту.<sup>[[5]](#references)</sup>

Шукайте обидва необхідні артефакти та подію launchd:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Довільні користувацькі змінні NVRAM — це лише **сховище**: вони нічого не виконують, якщо їх не використовує прошивка, завантажувальний компонент Apple або окремий механізм закріплення. Це розрізнення допомагає не перебільшувати значення маркера на кшталт `nvram attacker-config=...`, подаючи його як виконання коду прошивки.

## <span class="translation-source-anchor" id="enumeration-script"></span>Скрипт переліку

<details>
<summary>Аудит NVRAM і політики завантаження Apple silicon</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Посібник із безпеки платформ Apple — процес завантаження](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Оновлення безпеки Apple — CVE, пов’язані з NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — безпека Apple T2](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Безпека платформ Apple — вміст файла LocalPolicy для Mac з Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Не лише звичні LaunchAgents — закріплення через NVRAM за допомогою apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
