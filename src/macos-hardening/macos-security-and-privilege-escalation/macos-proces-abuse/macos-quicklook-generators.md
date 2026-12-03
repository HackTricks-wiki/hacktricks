# <span class="translation-source-anchor" id="macos-quick-look-generators"></span>Генератори Quick Look для macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Quick Look — це **середовище попереднього перегляду файлів** у macOS. Коли користувач вибирає файл у Finder, натискає пробіл, наводить на нього курсор або переглядає каталог із мініатюрами, Quick Look **автоматично завантажує плагін-генератор** , щоб проаналізувати файл і створити його візуальний попередній перегляд.<sup>[[1]](#references)</sup>

Генератори Quick Look — це **пакети** (`.qlgenerator`), зареєстровані для певних **уніфікованих ідентифікаторів типів (UTI)**. Коли macOS потрібен попередній перегляд файлу, що відповідає цьому UTI, система завантажує генератор в ізольований допоміжний процес (`QuickLookSatellite` або `qlmanage`) і викликає його функцію-генератор.

### <span class="translation-source-anchor" id="why-this-matters-for-security"></span>Чому це важливо для безпеки

> [!WARNING]
> Генератори Quick Look запускаються, коли користувач **просто вибирає файл або переглядає його** — жодної дії «Відкрити» не потрібно. Це робить їх потужним **вектором пасивної експлуатації вразливостей**: користувачеві достатньо перейти до каталогу зі шкідливим файлом.

**Поверхня атаки:**
- Генератори **аналізують довільний вміст файлів** із диска, завантажень, вкладень електронної пошти або мережевих ресурсів
- Спеціально підготовлений файл може використати **вразливості аналізу** (переповнення буфера, форматні рядки, плутанина типів) у коді генератора
- Попередній перегляд створюється **автоматично** — достатньо відкрити папку «Завантаження», куди потрапив шкідливий файл
- Quick Look працює в **ізольованому допоміжному процесі**, однак було продемонстровано можливість виходу з пісочниці в цьому контексті

## <span class="translation-source-anchor" id="architecture"></span>Архітектура

```
User selects file in Finder
        ↓
Finder → QuickLookSatellite (sandboxed helper)
        ↓
Generator plugin loaded (.qlgenerator bundle)
        ↓
Plugin parses file content → Returns preview image/HTML
        ↓
Preview displayed to user
```

## <span class="translation-source-anchor" id="enumeration"></span>Розвідка

### <span class="translation-source-anchor" id="list-installed-generators"></span>Перегляд установлених генераторів

```bash
# List all Quick Look generators with their UTI registrations
qlmanage -m plugins 2>&1

# Find generator bundles on the system
find / -name "*.qlgenerator" -type d 2>/dev/null

# Common locations
ls /Library/QuickLook/
ls ~/Library/QuickLook/
ls /System/Library/QuickLook/

# Check a generator's Info.plist for UTI registrations
defaults read /path/to/Generator.qlgenerator/Contents/Info.plist 2>/dev/null
```

### <span class="translation-source-anchor" id="using-the-scanner"></span>Використання сканера

```bash
sqlite3 /tmp/executables.db "
SELECT e.path, h.handler_type, h.handler_metadata
FROM executables e
JOIN executable_handlers eh ON e.id = eh.executable_id
JOIN handlers h ON eh.handler_id = h.id
WHERE h.handler_type = 'quicklook_generator'
ORDER BY e.path;"
```

## <span class="translation-source-anchor" id="attack-scenarios"></span>Сценарії атак

### <span class="translation-source-anchor" id="file-based-exploitation"></span>Експлуатація через файли

Сторонній генератор Quick Look, який аналізує складні формати файлів (3D-моделі, наукові дані, архіви), є пріоритетною ціллю:

```bash
# 1. Identify a third-party generator and its UTI
qlmanage -m plugins 2>&1 | grep -v "com.apple" | head -20

# 2. Find what file types it handles
defaults read /Library/QuickLook/SomeGenerator.qlgenerator/Contents/Info.plist \
  CFBundleDocumentTypes 2>/dev/null

# 3. Craft a malicious file matching that UTI
# (fuzzer output or hand-crafted malformed file)

# 4. Place the file where the user will preview it
cp malicious.xyz ~/Downloads/

# 5. When user opens Downloads in Finder → preview triggers → exploit fires
```

### <span class="translation-source-anchor" id="drive-by-via-downloads"></span>Атака через папку «Завантаження»

```
1. Send crafted file via email/AirDrop/web download
2. File lands in ~/Downloads/
3. User opens Finder → navigates to Downloads
4. Finder requests thumbnail/preview → Quick Look loads generator
5. Generator parses malicious file → code execution in QuickLookSatellite
6. (Optional) Sandbox escape from QuickLookSatellite context
```

### <span class="translation-source-anchor" id="third-party-generator-replacement"></span>Підміна стороннього генератора

Якщо пакет генератора Quick Look установлено в **каталозі, доступному для запису користувачеві** (`~/Library/QuickLook/`), його можна замінити:

```bash
# Check for user-writable generators
ls -la ~/Library/QuickLook/ 2>/dev/null

# Replace with a malicious generator that:
# 1. Executes payload when any matching file is previewed
# 2. Optionally still generates a valid preview to avoid suspicion
```

### <span class="translation-source-anchor" id="trigger-quick-look-remotely"></span>Віддалений запуск Quick Look

```bash
# Force Quick Look preview generation (for testing)
qlmanage -p /path/to/malicious/file

# Generate thumbnail (triggers generator without full preview)
qlmanage -t /path/to/malicious/file

# Force thumbnail regeneration for a directory
qlmanage -r cache
```

## <span class="translation-source-anchor" id="sandbox-considerations"></span>Особливості пісочниці

Генератори Quick Look працюють в ізольованому допоміжному процесі. Профіль пісочниці обмежує:
- Доступ до файлової системи (переважно лише для читання файла, який попередньо переглядається)
- Доступ до мережі (обмежений)
- IPC (обмежений mach-lookup)

Однак у пісочниці відомі способи обходу обмежень:

```bash
# Check the sandbox profile used by QuickLookSatellite
sandbox-exec -p '(version 1)(allow default)' /usr/bin/true 2>&1
# Compare with QuickLookSatellite's actual profile

# Quick Look processes may have mach-lookup exceptions to system services
# A sandbox escape chain: QLGenerator vuln → QuickLookSatellite → mach-lookup → system daemon
```

## <span class="translation-source-anchor" id="real-world-cves2"></span>Реальні CVE<sup>[[2]](#references)</sup>

| CVE | Опис |
|---|---|
| CVE-2019-8741 | Пошкодження пам’яті під час попереднього перегляду Quick Look через спеціально сформований файл |
| CVE-2018-4293 | Обхід пісочниці генератора Quick Look |
| CVE-2020-9963 | Розголошення інформації під час обробки попереднього перегляду Quick Look |
| CVE-2021-30876 | Пошкодження пам’яті під час створення мініатюр |

## <span class="translation-source-anchor" id="fuzzing-quick-look-generators"></span>Фаззинг генераторів Quick Look

```bash
# Basic fuzzing approach for a Quick Look generator:

# 1. Identify the target generator and its file format
qlmanage -m plugins 2>&1 | grep "target-uti"

# 2. Collect seed corpus of valid files
find / -name "*.targetext" -size -1M 2>/dev/null | head -100

# 3. Mutate files and trigger preview
for f in /tmp/fuzz_corpus/*; do
  # Mutate the file (using radamsa, honggfuzz, etc.)
  radamsa "$f" > /tmp/fuzz_input.targetext
  
  # Trigger Quick Look (with timeout to catch hangs)
  timeout 5 qlmanage -t /tmp/fuzz_input.targetext 2>&1
  
  # Check if QuickLookSatellite crashed
  log show --last 5s --predicate 'process == "QuickLookSatellite" AND eventMessage CONTAINS "crash"' 2>/dev/null
done
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Apple Developer — Посібник із програмування Quick Look](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Introduction/Introduction.html)
- [2] [Оновлення безпеки Apple — CVE Quick Look](https://support.apple.com/en-us/HT201222)

{{#include ../../../banners/hacktricks-training.md}}
