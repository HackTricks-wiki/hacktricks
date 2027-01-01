# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Основи методології цифрової криміналістики

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Вибір за типом доказів

Скористайтеся розділом **Цифрова криміналістика** в навігації книги або виберіть початковий пункт відповідно до наявних доказів. У розділах нижче також є посилання на артефакти для конкретних платформ і аналіз шкідливого програмного забезпечення.

| Доказ або завдання | Почніть звідси |
| --- | --- |
| Пристрій або образ диска для отримання | [Отримання та перевірка образу](image-acquisition-and-mount.md#acquisition) |
| Образ для монтування й дослідження | [Монтування образів і робота з ворожими файловими системами](image-acquisition-and-mount.md#mount) |
| Отримання пам’яті з активної системи | [Точки входу для отримання пам’яті залежно від платформи](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Образ пам’яті | [Аналіз дампа пам’яті та Volatility](memory-dump-analysis/README.md#volatility) |
| Невеликий дамп аварійного завершення | [Перегляд звітів про збої в minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Мережеве захоплення трафіку | [Перегляд PCAP і вилучення даних](pcap-inspection/README.md#extract-information) |
| Журнали Zeek | [Аналіз журналів з’єднань і DNS у Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Дані файлової системи Windows, застосунків або реєстру | [Каталог артефактів Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Журнали подій Windows (EVTX) | [Розташування журналів, засоби перегляду та аналіз подій](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Системні журнали та історія автентифікації Linux | [Файли журналів і артефакти історії Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Журнали systemd або записи аудиту Linux | [Збереження журналу, офлайн-перевірка та фільтрування](linux-log-analysis.md#systemd-journal-triage-journalctl); [атрибуція в auditd і пошук за ключами](linux-log-analysis.md#audit-framework-triage-auditd) |
| Зміни файлів або відхилення від базового стану | [Моніторинг цілісності файлів (FIM) і порівняння з базовим станом](file-integrity-monitoring.md#baseline) |
| Відновлений артефакт програми або формату файлу | [Дослідження з урахуванням програмного забезпечення та типу файлу](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Створення та монтування образу


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Аналіз шкідливого програмного забезпечення

Це **не обов’язково має бути першим кроком після отримання образу**. Але ці методи аналізу шкідливого програмного забезпечення можна застосовувати окремо, якщо у вас є файл, образ файлової системи, образ пам’яті, pcap... Тож варто **пам’ятати про ці дії**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Дослідження образу

якщо вам надали **криміналістичний образ** пристрою, ви можете почати **аналізувати розділи та файлову систему** , а також **відновлювати** потенційно **цікаві файли** (зокрема й видалені). Дізнайтеся, як це зробити:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Залежно від використовуваної ОС і навіть платформи варто шукати різні цікаві артефакти:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Про розблокування пристрою Android, способи отримання даних і створення образу пам’яті див. у статті [Криміналістичний аналіз Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Поглиблене дослідження певних типів файлів і програмного забезпечення

Якщо у вас є дуже **підозрілий** **файл**, то **залежно від типу файлу та програми** , у якій його створено, можуть стати в пригоді кілька **хитрощів** .\
Прочитайте цю сторінку, щоб дізнатися про цікаві хитрощі:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Для зображення, аудіофайлу, документа чи іншого відновленого файлу, у якому можуть бути приховані дані, скористайтеся [процесом первинного аналізу стеганографії](../../stego/workflow/README.md#quick-triage-checklist) перед вилученням даних для конкретного формату.

Окремо хочу звернути увагу на сторінку:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Дослідження дампа пам’яті


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Дослідження Pcap


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Методи протидії цифровій криміналістиці**

Пам’ятайте про можливе використання методів протидії цифровій криміналістиці:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Моніторинг цілісності файлів і базові показники


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Джерела

{{#include ../../banners/hacktricks-training.md}}
