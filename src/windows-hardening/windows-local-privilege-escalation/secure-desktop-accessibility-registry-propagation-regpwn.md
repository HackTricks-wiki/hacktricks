# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Поширення реєстру спеціальних можливостей захищеного робочого стола з підвищенням привілеїв (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Огляд

На цій сторінці описано **поведінку до виправлення**: MDSec повідомила, що RegPwn було виправлено в **оновленнях Patch Tuesday за березень 2026 року**.<sup>[[1]](#references)</sup>

Функції спеціальних можливостей Windows зберігають конфігурацію користувача в HKCU та поширюють її до розташувань HKLM для кожного сеансу. Під час переходу до **захищеного робочого стола** (екрана блокування або запиту UAC) компоненти **SYSTEM** повторно копіюють ці значення. Якщо **ключ HKLM для сеансу доступний користувачу для запису**, він стає привілейованою точкою для запису, яку можна перенаправити за допомогою **символічних посилань реєстру**, отримавши **можливість довільного запису до реєстру від імені SYSTEM**.<sup>[[1]](#references)</sup>

Техніка RegPwn використовує цей ланцюжок поширення за допомогою невеликого вікна гонитви, стабілізованого через **опортуністичне блокування (oplock)** файлу, який використовує `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Ланцюжок поширення реєстру (спеціальні можливості -> захищений робочий стіл)

Приклад функції: **Екранна клавіатура** (`osk`). Відповідні розташування:

- **Загальносистемний список функцій**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Конфігурація для кожного користувача (доступна користувачу для запису)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Конфігурація HKLM для кожного сеансу (створюється `winlogon.exe`, доступна користувачу для запису)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Кущ профілю LocalSystem (контекст SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

`HKU\.DEFAULT` — це **кущ профілю LocalSystem**, а не шаблон профілю за замовчуванням, який використовується для створення профілів нових користувачів (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Поширення під час переходу до захищеного робочого стола (спрощено):

1. **Користувач `atbroker.exe`** копіює `HKCU\...\ATConfig\osk` до `HKLM\...\Session<session id>\ATConfig\osk`.
2. **SYSTEM `atbroker.exe`** копіює `HKLM\...\Session<session id>\ATConfig\osk` до `HKU\.DEFAULT\...\ATConfig\osk`.
3. **SYSTEM `osk.exe`** копіює `HKU\.DEFAULT\...\ATConfig\osk` назад до `HKLM\...\Session<session id>\ATConfig\osk`.

Якщо піддерево HKLM сеансу доступне користувачу для запису, кроки 2/3 дають змогу SYSTEM записувати дані через розташування, яке користувач може підмінити.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Примітив: довільний запис до реєстру від імені SYSTEM через посилання реєстру

Замініть доступний користувачу для запису ключ сеансу на **символічне посилання реєстру** , яке вказує на вибране зловмисником розташування. Під час копіювання від імені SYSTEM система переходить за посиланням і записує контрольовані зловмисником значення до довільного цільового ключа.

Основна ідея:

- Цільовий ключ для запису (доступний користувачу для запису):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Зловмисник замінює цей ключ на **посилання реєстру** на будь-який інший ключ.
- SYSTEM виконує копіювання та записує дані в ключ, вибраний зловмисником, із дозволами SYSTEM.

Це дає змогу довільно записувати до реєстру з дозволами **SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Виграти гонку завдяки oplock

Між запуском **`osk.exe` від імені SYSTEM** та записом ключа для сеансу є короткий проміжок часу. Щоб зробити експлойт надійним, зловмисник встановлює **oplock** на:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Коли спрацьовує oplock, зловмисник підмінює ключ HKLM для сеансу посиланням на розділ реєстру, дає запису SYSTEM завершитися, а потім видаляє посилання.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Приклад послідовності експлуатації (загальний огляд)

1. Отримати поточний **ідентифікатор сеансу** з маркера доступу.
2. Запустити прихований екземпляр `osk.exe` і трохи зачекати (щоб oplock спрацював).
3. Записати контрольовані зловмисником значення в:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Встановити **oplock** на `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Запустити **безпечний робочий стіл** (`LockWorkstation()`), унаслідок чого запуститься `atbroker.exe` / `osk.exe` від імені SYSTEM.
6. Коли спрацює oplock, замінити `HKLM\...\Session<session id>\ATConfig\osk` на **посилання на розділ реєстру** , що вказує на довільну ціль.
7. Трохи зачекати, поки копіювання від імені SYSTEM завершиться, а потім видалити посилання.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Перетворення примітива на виконання коду з правами SYSTEM

Один із простих способів — перезаписати значення **конфігурації служби** (наприклад, `ImagePath`), а потім запустити службу. У PoC RegPwn перезаписується значення `ImagePath` для **`msiserver`** , а потім служба запускається шляхом створення екземпляра **COM-об’єкта MSI**, що призводить до виконання коду з правами **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Пов’язане

Докладніше про політики, що керують запитами UAC на підвищення прав, див. [UAC — контроль облікових записів користувачів](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Про інші особливості безпечного робочого столу та UIAccess див.:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [Користувач .Default — це не користувач за замовчуванням — The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Налаштування профілю користувача за замовчуванням за допомогою CopyProfile — Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
