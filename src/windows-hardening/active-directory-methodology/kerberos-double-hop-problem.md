# <span class="translation-source-anchor" id="проблема-kerberos-double-hop"></span><span class="translation-source-anchor" id="kerberos-double-hop-problem"></span>Проблема подвійного переходу Kerberos

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="introduction"></span>Вступ

Проблема «подвійного переходу» Kerberos виникає, коли зловмисник намагається використовувати **автентифікацію Kerberos через два** **переходи**, наприклад, за допомогою **PowerShell**/**WinRM**.

Коли відбувається **автентифікація** через **Kerberos**, **облікові дані** **не** кешуються в **пам’яті.** Тому, якщо запустити mimikatz, ви **не знайдете облікових даних** користувача на комп’ютері, навіть якщо він запустив процеси.

Це пояснюється тим, що під час підключення через Kerberos відбуваються такі кроки:<sup>[[1]](#references)</sup>

1. Користувач1 надає облікові дані, і **контролер домену** повертає користувачеві1 Kerberos **TGT**.
2. Користувач1 використовує **TGT**, щоб запросити **квиток служби** для **підключення** до сервера1.
3. Користувач1 **підключається** до **сервера1** і надає **квиток служби**.
4. **Сервер1** **не** має кешованих **облікових даних** користувача1 або **TGT** користувача1. Тому, коли користувач1 із сервера1 намагається увійти на другий сервер, він **не може пройти автентифікацію**.

### <span class="translation-source-anchor" id="unconstrained-delegation"></span>Необмежене делегування

Якщо на ПК увімкнено **необмежене делегування**, цього не станеться, оскільки **сервер** **отримає** **TGT** кожного користувача, який підключається до нього. Крім того, якщо використовується необмежене делегування, імовірно, звідти можна **скомпрометувати контролер домену**.\
[**Більше інформації на сторінці про необмежене делегування**](unconstrained-delegation.md).

### CredSSP

Ще один спосіб уникнути цієї проблеми, який є [**особливо небезпечним**](https://docs.microsoft.com/en-us/powershell/module/microsoft.wsman.management/enable-wsmancredssp?view=powershell-7), — це **Credential Security Support Provider**. Від Microsoft:

> Автентифікація CredSSP передає облікові дані користувача з локального комп’ютера на віддалений комп’ютер. Така практика підвищує ризик безпеки під час віддаленої операції. Якщо віддалений комп’ютер скомпрометовано, передані йому облікові дані можна використати для контролю мережевого сеансу.

Наполегливо рекомендується вимикати **CredSSP** у виробничих системах, чутливих мережах та подібних середовищах через проблеми безпеки. Щоб визначити, чи ввімкнено **CredSSP**, можна виконати команду `Get-WSManCredSSP`. Ця команда дає змогу **перевірити стан CredSSP** і навіть може виконуватися віддалено, якщо **WinRM** увімкнено.

```bash
Invoke-Command -ComputerName bizintel -Credential ta\redsuit -ScriptBlock {
    Get-WSManCredSSP
}
```

### Remote Credential Guard (RCG)

**Remote Credential Guard** зберігає TGT користувача на робочій станції, з якої ініційовано підключення, водночас дозволяючи сеансу RDP запитувати нові службові квитки Kerberos на наступному переході. Увімкніть **Конфігурація комп’ютера > Адміністративні шаблони > Система > Делегування облікових даних > Обмежити делегування облікових даних віддаленим серверам** і виберіть **Вимагати Remote Credential Guard**, а потім підключіться за допомогою `mstsc.exe /remoteGuard /v:server1`, не переходячи натомість на CredSSP.

Microsoft порушила роботу RCG для доступу через кілька переходів у Windows 11 22H2 і новіших версіях аж до **сукупних оновлень за квітень 2024 року** (KB5036896/KB5036899/KB5036894). Встановіть оновлення на клієнт і проміжний сервер, інакше другий перехід усе одно не працюватиме.<sup>[[5]](#references)</sup> Швидка перевірка виправлення:

```powershell
("KB5036896","KB5036899","KB5036894") | ForEach-Object {
    Get-HotFix -Id $_ -ErrorAction SilentlyContinue
}
```

З установленими цими збірками RDP-хоп може відповідати на запити Kerberos до наступних вузлів, не розкриваючи багаторазово використовувані секрети на першому сервері.

## <span class="translation-source-anchor" id="обхідні-шляхи"></span><span class="translation-source-anchor" id="workarounds"></span>Обхідні рішення

### Invoke Command

Щоб усунути проблему подвійного хопу, пропонується метод із вкладеним `Invoke-Command`. Він не розв’язує проблему безпосередньо, але дає змогу обійти її без спеціальних налаштувань. Цей підхід дає змогу виконати команду (`hostname`) на другому сервері за допомогою команди PowerShell, виконаної з початкової атакувальної машини, або через попередньо встановлену PS-Session із першим сервером. Ось як це робиться:<sup>[[2]](#references)</sup>

```bash
$cred = Get-Credential ta\redsuit
Invoke-Command -ComputerName bizintel -Credential $cred -ScriptBlock {
    Invoke-Command -ComputerName secdev -Credential $cred -ScriptBlock {hostname}
}
```

Альтернативно, для централізації завдань рекомендується встановити PS-Session із першим сервером і виконувати `Invoke-Command`, використовуючи `$cred`.

### <span class="translation-source-anchor" id="register-pssession-configuration"></span>Реєстрація конфігурації PSSession

Одне з рішень для обходу проблеми подвійного переходу — використати `Register-PSSessionConfiguration` разом із `Enter-PSSession`. Цей метод відрізняється від `evil-winrm` і дає змогу створити сеанс, на який не поширюється обмеження подвійного переходу.<sup>[[3]](#references)[[4]](#references)</sup>

```bash
Register-PSSessionConfiguration -Name doublehopsess -RunAsCredential domain_name\username
Restart-Service WinRM
Enter-PSSession -ConfigurationName doublehopsess -ComputerName TARGET_PC -Credential domain_name\username
klist
```

### <span class="translation-source-anchor" id="portforwarding"></span>Перенаправлення портів

Для локальних адміністраторів на проміжній цільовій системі перенаправлення портів дає змогу надсилати запити на кінцевий сервер. За допомогою `netsh` можна додати правило перенаправлення портів, а також правило брандмауера Windows, щоб дозволити перенаправлений порт.<sup>[[2]](#references)</sup>

```bash
netsh interface portproxy add v4tov4 listenport=5446 listenaddress=10.35.8.17 connectport=5985 connectaddress=10.35.8.23
netsh advfirewall firewall add rule name=fwd dir=in action=allow protocol=TCP localport=5446
```

#### winrs.exe

`winrs.exe` можна використовувати для пересилання запитів WinRM, потенційно як менш помітний варіант, якщо є занепокоєння щодо моніторингу PowerShell.<sup>[[2]](#references)</sup> Команда нижче демонструє його використання:

```bash
winrs -r:http://bizintel:5446 -u:ta\redsuit -p:2600leet hostname
```

### OpenSSH

Встановлення OpenSSH на першому сервері дає змогу обійти проблему подвійного переходу (double-hop), що особливо корисно в сценаріях із jump-сервером. Цей метод вимагає встановлення та налаштування OpenSSH для Windows через CLI. Якщо налаштовано автентифікацію за паролем, проміжний сервер зможе отримати TGT від імені користувача.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="кроки-встановлення-openssh"></span><span class="translation-source-anchor" id="openssh-installation-steps"></span>Етапи встановлення OpenSSH

1. Завантажте на цільовий сервер zip-архів останньої версії OpenSSH.
2. Розпакуйте архів і запустіть скрипт `Install-sshd.ps1`.
3. Додайте правило брандмауера, щоб відкрити порт 22, і перевірте, чи запущені служби SSH.

Щоб усунути помилки `Connection reset`, може знадобитися оновити дозволи, надавши всім користувачам права на читання та виконання в каталозі OpenSSH.

```bash
icacls.exe "C:\Users\redsuit\Documents\ssh\OpenSSH-Win64" /grant Everyone:RX /T
```

### <span class="translation-source-anchor" id="lsa-whisperer-cachelogon-розширений"></span>LSA Whisperer CacheLogon (Advanced)

**LSA Whisperer** (2024) надає доступ до виклику пакета `msv1_0!CacheLogon`, щоб можна було заповнити наявний *мережевий сеанс входу* відомим NT-хешем замість створення нового сеансу за допомогою `LogonUser`. Впровадивши хеш у сеанс входу, який WinRM/PowerShell уже відкрив на вузлі переходу №1, цей хост зможе автентифікуватися на вузлі переходу №2 без збереження явних облікових даних або створення додаткових подій 4624.<sup>[[6]](#references)</sup>

1. Отримайте виконання коду всередині LSASS (або вимкніть/обійдіть PPL, або запустіть це на лабораторній ВМ, яку ви контролюєте).
2. Перелічіть сеанси входу (наприклад, `lsa.exe sessions`) і зафіксуйте LUID, що відповідає вашому контексту віддаленого підключення.
3. Заздалегідь обчисліть NT-хеш і передайте його до `CacheLogon`, а потім очистьте його, коли завершите.

```powershell
lsa.exe cachelogon --session 0x3e4 --domain ta --username redsuit --nthash a7c5480e8c1ef0ffec54e99275e6e0f7
lsa.exe cacheclear --session 0x3e4
```

Після заповнення кешу повторно запустіть `Invoke-Command`/`New-PSSession` з переходу №1: LSASS повторно використає інжектований хеш, щоб відповідати на виклики автентифікації Kerberos/NTLM для другого переходу, ефективно обходячи обмеження подвійного переходу. Компромісом є більший обсяг телеметрії (виконання коду в LSASS), тож залиште цей спосіб для середовищ із жорсткими обмеженнями, де CredSSP/RCG заборонені.

## <span class="translation-source-anchor" id="посилання"></span><span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Розуміння подвійного переходу Kerberos — Microsoft Community Hub](https://techcommunity.microsoft.com/t5/ask-the-directory-services-team/understanding-kerberos-double-hop/ba-p/395463?lightbox-message-images-395463=102145i720503211E78AC20)
- [2] [Обхідні способи для подвійного переходу Kerberos](https://posts.slayerlabs.com/double-hop/)
- [3] [Ще одне рішення для багатопереходового віддаленого керування PowerShell](https://learn.microsoft.com/en-gb/archive/blogs/sergey_babkins_blog/another-solution-to-multi-hop-powershell-remoting)
- [4] [Розв’язання проблеми багатопереходового керування PowerShell без використання CredSSP](https://4sysops.com/archives/solve-the-powershell-multi-hop-problem-without-using-credssp/)
- [5] [9 квітня 2024 року — KB5036896 (збірка ОС 17763.5696)](https://support.microsoft.com/en-au/topic/april-9-2024-kb5036896-os-build-17763-5696-efb580f1-2ce4-4695-b76c-d2068a00fb92)
- [6] [LSA Whisperer](https://specterops.io/blog/2024/04/17/lsa-whisperer/)

{{#include ../../banners/hacktricks-training.md}}
