# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Аналіз дампа пам’яті

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Виберіть за доказами або завданням

Виберіть шлях аналізу для наявних доказів або скористайтеся посиланнями на отримання даних для конкретної платформи. Попередні вимоги та обмеження збору даних наведено в кожному робочому процесі.

| Доказ або завдання | Почніть звідси |
| --- | --- |
| Отриманий образ системної пам’яті | [Огляд Volatility](#volatility) і [символи та профілі ОС](volatility-cheatsheet.md#os-profiles) |
| Невеликий дамп аварійного завершення | [Перегляд звітів про збої в minidump](#mini-dump-crash-report) |
| Отримання даних із пам’яті запущеної системи Linux | [Отримання даних за допомогою LiME, відповідні заголовкові файли ядра та формати виводу](../linux-forensics.md#memory-dump) |
| Отримання фізичної пам’яті Android | [Отримання даних за допомогою LiME та вимоги до пристрою й ядра](../android-forensics.md#memory) |
| Отримання фізичної пам’яті з підтримуваного застарілого Mac на базі Intel | [Робочий процес osxpmem і обмеження сучасної macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Створення дампа процесу в macOS | [Створення дампа процесу за допомогою LLDB і вимоги для підключення](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Створення знімка купи/віртуальної пам’яті macOS або його перевірка | [Створення знімка `.memgraph`, перевірка в автономному режимі та диференційне сортування за пріоритетністю](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility — це фреймворк із відкритим кодом для аналізу дампів пам’яті**. Цей інструмент на Python аналізує дампи із зовнішніх джерел або віртуальних машин VMware і визначає такі дані, як процеси та паролі, на основі профілю ОС у дампі. Його можна розширювати за допомогою плагінів, що робить його надзвичайно універсальним інструментом для судово-криміналістичних розслідувань.<sup>[[1]](#references)[[2]](#references)</sup>

[**Шпаргалка тут**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Звіт про збій у вигляді мінідампа

Якщо дамп невеликий (лише кілька КБ, можливо, кілька МБ), це може бути звіт про збій у вигляді мінідампа, а не повний дамп пам’яті.<sup>[[3]](#references)</sup>

![Volatility — звіт про збій у вигляді мінідампа: невеликий файл дампа, визначений як звіт про збій Mini DuMP](<../../../images/image (532).png>)

Якщо у вас інстальовано Visual Studio, можна відкрити цей файл і переглянути основні відомості, як-от назву процесу, архітектуру, дані про виняток і завантажені модулі:<sup>[[4]](#references)</sup>

![Volatility — звіт про збій у вигляді мінідампа: якщо у вас інстальовано Visual Studio, можна відкрити цей файл і прив’язати деякі основні відомості, як-от назву процесу, архітектуру, інформацію про виняток і...](<../../../images/image (263).png>)

Також можна перевірити виняток і переглянути дизасембльований код модуля.<sup>[[4]](#references)</sup>

![Панель дій Visual Studio для мінідампа з параметрами налагодження у власному режимі та налаштування шляхів до символів](<../../../images/image (142).png>)

![Дизасемблювання інструкцій винятку з мінідампа у Visual Studio](<../../../images/image (610).png>)

Утім, Visual Studio — не найкращий інструмент для глибокого аналізу дампа.

Вам слід **відкрити** його в **IDA** або **Radare** , щоб **детально** його дослідити.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Пов’язані докази PCAP

Почніть **шукати** **шкідливе програмне забезпечення** у файлі pcap. Скористайтеся **інструментами** , згаданими в [**Аналізі шкідливого програмного забезпечення**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Фреймворк Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Використання Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Файли мінідампів](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Використання файлів дампа у налагоджувачі Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
