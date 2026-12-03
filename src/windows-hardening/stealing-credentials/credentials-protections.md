# <span class="translation-source-anchor" id="windows-credentials-protections"></span>Захист облікових даних Windows

{{#include ../../banners/hacktricks-training.md}}

## WDigest

Протокол [WDigest](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>), представлений у Windows XP, призначений для автентифікації через протокол HTTP і **увімкнений за замовчуванням у Windows XP–Windows 8.0 та Windows Server 2003–Windows Server 2012**. Цей параметр за замовчуванням призводить до **зберігання паролів у відкритому тексті в LSASS** (підсистемі локального органу безпеки). Зловмисник може скористатися Mimikatz, щоб **витягти ці облікові дані** , виконавши:<sup>[[8]](#references)</sup>

```bash
sekurlsa::wdigest
```

Щоб **вимкнути або ввімкнути цю функцію**, розділи реєстру _**UseLogonCredential**_ і _**Negotiate**_ у _**HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\WDigest**_ потрібно встановити значення "1". Якщо ці розділи **відсутні або мають значення "0"**, WDigest **вимкнено**:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest /v UseLogonCredential
```

## <span class="translation-source-anchor" id="lsa-protection-pp--ppl-protected-processes"></span>Захист LSA (захищені процеси PP і PPL)

**Захищений процес (PP)** і **полегшений захищений процес (PPL)** — це **засоби захисту на рівні ядра Windows** , призначені для запобігання несанкціонованому доступу до чутливих процесів, таких як **LSASS**. Запроваджена у **Windows Vista**, **модель PP** спочатку була створена для забезпечення **керування цифровими правами (DRM)** і дозволяла захищати лише двійкові файли, підписані **спеціальним сертифікатом носія** . До процесу, позначеного як **PP** , можуть отримувати доступ лише інші процеси, які **також є PP** і мають **рівень захисту не нижчий**; навіть тоді доступ надається **лише з обмеженими правами** , якщо інше не дозволено спеціально.

**PPL**, запроваджений у **Windows 8.1**, є гнучкішою версією PP. Він дає змогу застосовувати захист у **ширшому колі випадків** (наприклад, для LSASS і Defender), запроваджуючи **«рівні захисту»** на основі поля **EKU (розширене використання ключа) цифрового підпису** . Рівень захисту зберігається в полі `EPROCESS.Protection`, яке має тип структури `PS_PROTECTION` і містить:
- **Тип** (`Protected` або `ProtectedLight`)
- **Підписувач** (наприклад, `WinTcb`, `Lsa`, `Antimalware` тощо)

Ця структура упакована в один байт і визначає, **хто до кого може отримувати доступ**:
- **Процеси з вищим значенням підписувача можуть отримувати доступ до процесів із нижчим значенням**
- **Процеси PPL не можуть отримувати доступ до процесів PP**
- **Незахищені процеси не можуть отримувати доступ до процесів PPL/PP**
  
### <span class="translation-source-anchor" id="what-you-need-to-know-from-an-offensive-perspective"></span>Що потрібно знати з погляду наступальних дій

- Коли **LSASS працює як PPL**, спроби відкрити його за допомогою `OpenProcess(PROCESS_VM_READ | QUERY_INFORMATION)` зі звичайного облікового запису адміністратора **завершуються помилкою `0x5 (Access Denied)`**, навіть якщо ввімкнено `SeDebugPrivilege`.
- Ви можете **перевірити рівень захисту LSASS** за допомогою таких інструментів, як Process Hacker, або програмно, зчитавши значення `EPROCESS.Protection`.
- Зазвичай LSASS має `PsProtectedSignerLsa-Light` (`0x41`), доступ до якого мають **лише процеси, підписані сертифікатом вищого рівня**, наприклад `WinTcb` (`0x61` або `0x62`).
- PPL — це **обмеження лише на рівні користувача**; **код на рівні ядра може повністю його обійти**.
- PPL-захист LSASS **не запобігає викраденню облікових даних, якщо ви можете виконати шел-код ядра** або **скористатися процесом із високими привілеями та відповідними правами доступу**.
- **Увімкнення або вимкнення PPL** потребує перезавантаження або зміни **параметрів Secure Boot/UEFI**, які можуть зберігати налаштування PPL навіть після скасування змін у реєстрі.
  
### <span class="translation-source-anchor" id="create-a-ppl-process-at-launch-documented-api"></span>Створення процесу PPL під час запуску (документований API)

Windows надає документований спосіб запитати рівень Protected Process Light для дочірнього процесу під час його створення за допомогою списку розширених атрибутів запуску. Це не обходить вимоги до підпису — цільовий образ має бути підписаний для запитаного класу підписувача.

Мінімальна послідовність дій у C/C++:

```c
// Request a PPL protection level for the child process at creation time
// Requires Windows 8.1+ and a properly signed image for the selected level
#include <windows.h>

int wmain(int argc, wchar_t **argv) {
    STARTUPINFOEXW si = {0};
    PROCESS_INFORMATION pi = {0};
    si.StartupInfo.cb = sizeof(si);

    SIZE_T attrSize = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &attrSize);
    si.lpAttributeList = (PPROC_THREAD_ATTRIBUTE_LIST)HeapAlloc(GetProcessHeap(), 0, attrSize);
    if (!si.lpAttributeList) return 1;

    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &attrSize)) return 1;

    DWORD level = PROTECTION_LEVEL_ANTIMALWARE_LIGHT; // or WINDOWS_LIGHT/LSA_LIGHT/WINTCB_LIGHT
    if (!UpdateProcThreadAttribute(
            si.lpAttributeList, 0,
            PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL,
            &level, sizeof(level), NULL, NULL)) {
        return 1;
    }

    DWORD flags = EXTENDED_STARTUPINFO_PRESENT;
    if (!CreateProcessW(L"C\\Windows\\System32\\notepad.exe", NULL, NULL, NULL, FALSE,
                        flags, NULL, NULL, &si.StartupInfo, &pi)) {
        // If the image isn't signed appropriately for the requested level,
        // CreateProcess will fail with ERROR_INVALID_IMAGE_HASH (577).
        return 1;
    }

    // cleanup
    DeleteProcThreadAttributeList(si.lpAttributeList);
    HeapFree(GetProcessHeap(), 0, si.lpAttributeList);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return 0;
}
```

Примітки та обмеження:
- Використовуйте `STARTUPINFOEX` із `InitializeProcThreadAttributeList` та `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PROTECTION_LEVEL, ...)`, а потім передайте `EXTENDED_STARTUPINFO_PRESENT` у `CreateProcess*`.<sup>[[2]](#references)[[3]](#references)[[4]](#references)</sup>
- Для захисту `DWORD` можна встановити такі константи, як `PROTECTION_LEVEL_WINTCB_LIGHT`, `PROTECTION_LEVEL_WINDOWS`, `PROTECTION_LEVEL_WINDOWS_LIGHT`, `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` або `PROTECTION_LEVEL_LSA_LIGHT`.
- Дочірній процес запускається як PPL лише тоді, коли його образ підписано для відповідного класу підписувача; інакше створення процесу завершується помилкою, зазвичай `ERROR_INVALID_IMAGE_HASH (577)` / `STATUS_INVALID_IMAGE_HASH (0xC0000428)`.
- Це не обхід захисту, а підтримуваний API, призначений для належним чином підписаних образів. Він корисний для посилення захисту інструментів або перевірки конфігурацій із захистом PPL.

Приклад CLI із мінімальним завантажувачем:<sup>[[1]](#references)</sup>
- Підписувач Antimalware: `CreateProcessAsPPL.exe 3 C:\Tools\agent.exe --svc`
- Підписувач LSA-light: `CreateProcessAsPPL.exe 4 C:\Windows\System32\notepad.exe`

**Варіанти обходу захисту PPL:**

Якщо ви хочете зняти дамп LSASS попри PPL, є три основні варіанти:
1. **Використати підписаний драйвер ядра (наприклад, Mimikatz + mimidrv.sys)** , щоб **зняти прапорець захисту LSASS**:

![Вивід драйвера Mimikatz mimidrv, що демонструє взаємодію із захистом облікових даних](../../images/mimidrv.png)

2. **Принести власний вразливий драйвер (BYOVD)** , щоб виконувати власний код ядра й вимкнути захист. Такі інструменти, як **PPLKiller**, **gdrv-loader** або **kdmapper** , дають змогу це зробити.
3. **Викрасти наявний дескриптор LSASS** з іншого процесу, у якого він відкритий (наприклад, процесу антивірусу), а потім **дублювати його** у свій процес. На цьому ґрунтується техніка `pypykatz live lsa --method handledup`.
4. **Зловживати привілейованим процесом** , який дає змогу завантажити довільний код у свій адресний простір або в інший привілейований процес, фактично обходячи обмеження PPL. Приклад цього можна переглянути в [bypassing-lsa-protection-in-userland](https://blog.scrt.ch/2021/04/22/bypassing-lsa-protection-in-userland/) або [https://github.com/itm4n/PPLdump](https://github.com/itm4n/PPLdump).

**Перевірка поточного стану захисту LSA (PPL/PP) для LSASS**:

```bash
reg query HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA /v RunAsPPL
```

Під час запуску **`mimikatz privilege::debug sekurlsa::logonpasswords`**, імовірно, виникне помилка з кодом `0x00000005` через цей захист.

- Докладніше про цю перевірку: [https://itm4n.github.io/lsass-runasppl/](https://itm4n.github.io/lsass-runasppl/)<sup>[[5]](#references)</sup>


## Credential Guard

**Credential Guard** — функція, доступна лише у **Windows 10 (редакції Enterprise та Education)**, — підвищує безпеку облікових даних комп’ютера за допомогою **режиму віртуального захисту (VSM)** і **безпеки на основі віртуалізації (VBS)**. Вона використовує розширення віртуалізації процесора, щоб ізолювати ключові процеси в захищеній області пам’яті, недоступній для основної операційної системи. Ця ізоляція гарантує, що навіть ядро не може отримати доступ до пам’яті в VSM, ефективно захищаючи облікові дані від атак на кшталт **pass-the-hash**. **Локальна служба безпеки (LSA)** працює в цьому захищеному середовищі як довірений компонент, тоді як процес **LSASS** в основній ОС лише взаємодіє з LSA у VSM.

За замовчуванням **Credential Guard** не активовано — в організації його потрібно ввімкнути вручну. Ця функція критично важлива для посилення захисту від таких інструментів, як **Mimikatz**, яким вона заважає викрадати облікові дані. Однак уразливості все ще можна використати, додавши власні **постачальники підтримки безпеки (SSP)** , щоб перехоплювати облікові дані у відкритому вигляді під час спроб входу.

Щоб перевірити, чи активовано **Credential Guard**, можна перевірити розділ реєстру _**LsaCfgFlags**_ у _**HKLM\System\CurrentControlSet\Control\LSA**_ . Значення «**1**» означає, що функцію активовано із **блокуванням UEFI**, «**2**» — без блокування, а «**0**» означає, що її не ввімкнено. Ця перевірка реєстру є вагомою ознакою, але сама по собі не вмикає Credential Guard. В Інтернеті доступні докладні інструкції та сценарій PowerShell для ввімкнення цієї функції.

```bash
reg query HKLM\System\CurrentControlSet\Control\LSA /v LsaCfgFlags
```

Щоб дізнатися більше та отримати інструкції з увімкнення **Credential Guard** у Windows 10 і його автоматичної активації на сумісних системах **Windows 11 Enterprise та Education (версія 22H2)**, відвідайте [документацію Microsoft](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage).<sup>[[9]](#references)</sup>

Докладніші відомості про використання власних SSP для перехоплення облікових даних наведено в [цьому посібнику](../active-directory-methodology/custom-ssp.md).

## <span class="translation-source-anchor" id="rdp-restrictedadmin-mode"></span>Режим RDP RestrictedAdmin

У **Windows 8.1 і Windows Server 2012 R2** з’явилося кілька нових функцій безпеки, зокрема _**режим Restricted Admin для RDP**_. Цей режим розроблено для підвищення безпеки шляхом зниження ризиків, пов’язаних з атаками [**передавання хешу**](https://blog.ahasayen.com/pass-the-hash/).

Зазвичай під час підключення до віддаленого комп’ютера через RDP ваші облікові дані зберігаються на цільовому комп’ютері. Це створює значний ризик для безпеки, особливо під час використання облікових записів із підвищеними привілеями. Однак із появою _**режиму Restricted Admin**_ цей ризик суттєво зменшився.

Якщо встановити RDP-з’єднання за допомогою команди **mstsc.exe /RestrictedAdmin**, автентифікація на віддаленому комп’ютері відбувається без збереження на ньому ваших облікових даних. Цей підхід гарантує, що в разі зараження шкідливим програмним забезпеченням або отримання зловмисником доступу до віддаленого сервера ваші облікові дані не буде скомпрометовано, оскільки вони не зберігаються на сервері.

Важливо зазначити, що в **режимі обмеженого адміністрування** спроби отримати доступ до мережевих ресурсів із сеансу RDP не використовуватимуть ваші особисті облікові дані; натомість використовуватиметься **ідентичність комп’ютера** .

Ця функція є значним кроком уперед у захисті підключень до віддаленого робочого стола та запобіганні розголошенню конфіденційної інформації в разі порушення безпеки.

![Схема оперативної пам’яті Windows у контексті вилучення облікових даних](../../images/RAM.png)

Докладнішу інформацію дивіться в [цьому ресурсі](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/).<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="cached-credentials"></span>Кешовані облікові дані

Windows захищає **облікові дані домену** за допомогою **локальної служби безпеки (LSA)**, що підтримує процеси входу за допомогою протоколів безпеки, таких як **Kerberos** і **NTLM**. Однією з ключових функцій Windows є можливість кешувати **останні десять входів у домен** , щоб користувачі й надалі могли отримувати доступ до своїх комп’ютерів, навіть якщо **контролер домену недоступний** — це особливо корисно для користувачів ноутбуків, які часто перебувають поза мережею своєї компанії.

Кількість кешованих входів можна змінити за допомогою спеціального **розділу реєстру або групової політики**. Щоб переглянути або змінити цей параметр, використовують таку команду:

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

Доступ до цих кешованих облікових даних суворо контролюється: лише обліковий запис **SYSTEM** має необхідні дозволи для їх перегляду. Адміністратори, яким потрібно отримати доступ до цієї інформації, мають робити це з привілеями користувача SYSTEM. Облікові дані зберігаються тут: `HKEY_LOCAL_MACHINE\SECURITY\Cache`

Для вилучення цих кешованих облікових даних можна скористатися **Mimikatz** за допомогою команди `lsadump::cache`.

Докладнішу інформацію наведено в оригінальному [джерелі](http://juggernaut.wikidot.com/cached-credentials).<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="protected-users"></span>Захищені користувачі

Членство в **групі «Захищені користувачі»** забезпечує користувачам низку вдосконалених засобів безпеки та вищий рівень захисту від викрадення й неправомірного використання облікових даних:

- **Делегування облікових даних (CredSSP)**: навіть якщо параметр групової політики **Дозволити делегування облікових даних за замовчуванням** увімкнено, облікові дані користувачів із групи «Захищені користувачі» у вигляді звичайного тексту не кешуватимуться.
- **Windows Digest**: починаючи з **Windows 8.1 і Windows Server 2012 R2**, система не кешуватиме облікові дані користувачів із групи «Захищені користувачі» у вигляді звичайного тексту незалежно від стану Windows Digest.
- **NTLM**: система не кешуватиме облікові дані користувачів із групи «Захищені користувачі» у вигляді звичайного тексту або односторонні функції NT (NTOWF).
- **Kerberos**: для користувачів із групи «Захищені користувачі» автентифікація Kerberos не генеруватиме ключі **DES** або **RC4** і не кешуватиме облікові дані у вигляді звичайного тексту чи довгострокові ключі після початкового отримання квитка на отримання квитків (TGT).
- **Автономний вхід**: для користувачів із групи «Захищені користувачі» під час входу або розблокування не створюватиметься кешований верифікатор, а отже, для цих облікових записів автономний вхід не підтримується.

Ці засоби захисту активуються, щойно користувач, який входить до **групи «Захищені користувачі»**, входить на пристрій. Це гарантує застосування критично важливих заходів безпеки для захисту від різних способів компрометації облікових даних.

Докладнішу інформацію дивіться в офіційній [документації](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group).<sup>[[10]](#references)</sup>

**Таблиця з** [**документації**](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory).<sup>[[11]](#references)</sup>

| Windows Server 2003, випуск RTM | Сервер Windows 2003 SP1+ | `Windows Server 2012`<br>`Windows Server 2008 R2`<br>`Windows Server 2008` | Windows Server 2016          |
| ----------------------- | ------------------------ | ----------------------------------------------------------------------------- | ---------------------------- |
| Оператори облікових записів       | Оператори облікових записів        | Оператори облікових записів                                                             | Оператори облікових записів            |
| Адміністратор           | Адміністратор            | Адміністратор                                                                 | Адміністратор                |
| Адміністратори          | Адміністратори           | Адміністратори                                                                | Адміністратори               |
| Оператори архівації        | Оператори архівації         | Оператори архівації                                                              | Оператори архівації             |
| Видавці сертифікатів         |                          |                                                                               |                              |
| Адміністратори домену           | Адміністратори домену            | Адміністратори домену                                                                 | Адміністратори домену                |
| Контролери домену      | Контролери домену       | Контролери домену                                                            | Контролери домену           |
| Адміністратори підприємства       | Адміністратори підприємства        | Адміністратори підприємства                                                             | Адміністратори підприємства            |
|                         |                          |                                                                               | Адміністратори ключів підприємства        |
|                         |                          |                                                                               | Адміністратори ключів                   |
| Krbtgt                  | Krbtgt                   | Krbtgt                                                                        | Krbtgt                       |
| Оператори друку         | Оператори друку          | Оператори друку                                                               | Оператори друку              |
|                         |                          | Контролери домену лише для читання                                                  | Контролери домену лише для читання |
| Реплікатор              | Реплікатор               | Реплікатор                                                                    | Реплікатор                   |
| Адміністратори схеми           | Адміністратори схеми            | Адміністратори схеми                                                                 | Адміністратори схеми                |
| Оператори серверів        | Оператори серверів         | Оператори серверів                                                              | Оператори серверів             |

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Запуск мінімального процесу PPL за допомогою CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [2] [Структура STARTUPINFOEX (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-startupinfoexw)
- [3] [Ініціалізувати список атрибутів процесу та потоку (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-initializeprocthreadattributelist)
- [4] [Оновити атрибут процесу та потоку (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)
- [5] [LSASS RunAsPPL — передумови та внутрішня будова](https://itm4n.github.io/lsass-runasppl/)
- [6] [Режим Restricted Admin для RDP](https://blog.ahasayen.com/restricted-admin-mode-for-rdp/)
- [7] [Кешовані облікові дані — вікі Juggernaut AppSec](http://juggernaut.wikidot.com/cached-credentials)
- [8] [Автентифікація WDigest (Microsoft TechNet)](<https://technet.microsoft.com/pt-pt/library/cc778868(v=ws.10).aspx?f=255&MSPPError=-2147217396>)
- [9] [Керування Windows Defender Credential Guard (Microsoft Learn)](https://docs.microsoft.com/en-us/windows/security/identity-protection/credential-guard/credential-guard-manage)
- [10] [Група безпеки Protected Users (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/protected-users-security-group)
- [11] [Додаток C: захищені облікові записи та групи в Active Directory (Microsoft Learn)](https://docs.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/appendix-c--protected-accounts-and-groups-in-active-directory)

{{#include ../../banners/hacktricks-training.md}}
