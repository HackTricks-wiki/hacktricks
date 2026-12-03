# <span class="translation-source-anchor" id="over-pass-the-hashpass-the-key"></span>Щодо передавання хешу/передавання ключа

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="overpass-the-hashpass-the-key-ptk"></span>Перехід через хеш / передавання ключа (PTK)

Атака **Overpass The Hash/Pass The Key (PTK)** призначена для середовищ, де традиційний протокол NTLM обмежений, а автентифікація Kerberos має пріоритет. У цій атаці використовується хеш NTLM або ключі AES користувача для запиту квитків Kerberos, що дає змогу отримати несанкціонований доступ до ресурсів у мережі.

Якщо бути точним:

- **Over-Pass-the-Hash** зазвичай означає перетворення **хешу NT** на TGT Kerberos за допомогою ключа Kerberos **RC4-HMAC** .
- **Pass-the-Key** — це загальніший варіант, коли у вас уже є ключ Kerberos, наприклад **AES128/AES256** , і ви безпосередньо запитуєте з його допомогою TGT.

Ця відмінність важлива в захищених середовищах: якщо **RC4 вимкнено** або KDC більше не вважає його алгоритмом за замовчуванням, **одного лише хешу NT недостатньо** — потрібен **ключ AES** (або пароль у відкритому вигляді, щоб вивести його).

Щоб виконати цю атаку, спершу потрібно отримати хеш NTLM або пароль облікового запису цільового користувача. Отримавши ці дані, можна запросити для облікового запису квиток надання квитків (TGT), що дасть змогу зловмиснику отримати доступ до служб або комп’ютерів, на які користувач має дозволи.

Процес можна розпочати за допомогою таких команд:<sup>[[1]](#references)</sup>

```bash
python getTGT.py -dc-ip 10.10.10.10 jurassic.park/velociraptor -hashes :2a3de7fe356ee524cc9f3d579f2e0aa7
export KRB5CCNAME=/root/impacket-examples/velociraptor.ccache
python psexec.py jurassic.park/velociraptor@labwws02.jurassic.park -k -no-pass
```

Для сценаріїв, де потрібен AES256, можна скористатися параметром `-aesKey [AES key]`:<sup>[[1]](#references)</sup>

```bash
python getTGT.py -dc-ip 10.10.10.10 jurassic.park/velociraptor -aesKey <AES256_HEX>
export KRB5CCNAME=velociraptor.ccache
python wmiexec.py -k -no-pass jurassic.park/velociraptor@labwws02.jurassic.park
```

`getTGT.py` також підтримує прямий запит **квитка служби через AS-REQ** за допомогою `-service <SPN>`, що може бути корисно, якщо потрібен квиток для конкретного SPN без додаткового TGS-REQ:

```bash
python getTGT.py -dc-ip 10.10.10.10 -aesKey <AES256_HEX> -service cifs/labwws02.jurassic.park jurassic.park/velociraptor
```

Крім того, отриманий квиток можна використовувати з різними інструментами, зокрема `smbexec.py` або `wmiexec.py`, що розширює можливості атаки.

Такі проблеми, як _PyAsn1Error_ або _KDC не може знайти ім’я_ , зазвичай усуваються оновленням бібліотеки Impacket або використанням імені хоста замість IP-адреси, що забезпечує сумісність із KDC Kerberos.

Альтернативна послідовність команд із Rubeus.exe демонструє ще один аспект цієї техніки:<sup>[[1]](#references)</sup>

```bash
.\Rubeus.exe asktgt /domain:jurassic.park /user:velociraptor /rc4:2a3de7fe356ee524cc9f3d579f2e0aa7 /ptt
.\PsExec.exe -accepteula \\labwws02.jurassic.park cmd
```

Цей метод відповідає підходу **Pass the Key** , зосереджуючись на перехопленні квитка та його безпосередньому використанні для автентифікації. На практиці:

- `Rubeus asktgt` сам надсилає **необроблений AS-REQ/AS-REP Kerberos** і **не** потребує прав адміністратора, якщо тільки ви не хочете націлитися на інший сеанс входу за допомогою `/luid` або створити окремий сеанс за допомогою `/createnetonly`.<sup>[[2]](#references)</sup>
- `mimikatz sekurlsa::pth` впроваджує облікові дані в сеанс входу, а отже, **взаємодіє з LSASS**, що зазвичай потребує прав локального адміністратора або `SYSTEM` і створює більше помітних для EDR ознак.

Приклади з Mimikatz:

```bash
sekurlsa::pth /user:velociraptor /domain:jurassic.park /ntlm:2a3de7fe356ee524cc9f3d579f2e0aa7 /run:cmd.exe
sekurlsa::pth /user:velociraptor /domain:jurassic.park /aes256:<AES256_HEX> /run:cmd.exe
```

Щоб дотриматися вимог операційної безпеки та використовувати AES256, можна застосувати таку команду:

```bash
.\Rubeus.exe asktgt /user:<USERNAME> /domain:<DOMAIN> /aes256:HASH /nowrap /opsec
```

Параметр `/opsec` важливий, оскільки трафік, згенерований Rubeus, дещо відрізняється від штатного трафіку Kerberos у Windows. Також зауважте, що `/opsec` призначений для трафіку **AES256** ; його використання з RC4 зазвичай потребує параметра `/force`, що нівелює більшу частину переваг, адже **RC4 у сучасних доменах сам по собі є чіткою ознакою**.

## <span class="translation-source-anchor" id="detection-notes"></span>Примітки щодо виявлення

Кожен запит TGT створює на контролері домену подію **`4768`** . У сучасних збірках Windows ця подія містить більше корисних полів, ніж згадується в старіших матеріалах:

- У полі `TicketEncryptionType` зазначено тип шифрування, використаний для виданого TGT. Типові значення: `0x17` для **RC4-HMAC**, `0x11` для **AES128** і `0x12` для **AES256**.<sup>[[3]](#references)</sup>
- В оновлених подіях також доступні `SessionKeyEncryptionType`, `PreAuthEncryptionType` і типи шифрування, заявлені клієнтом. Це допомагає відрізнити **реальну залежність від RC4** від оманливих застарілих типових налаштувань.
- Якщо в сучасному середовищі бачите `0x17`, це вагома ознака того, що обліковий запис, хост або резервний шлях KDC досі дозволяє RC4 і, відповідно, сприяє використанню NT-хешу для Over-Pass-the-Hash.

Починаючи з оновлень Kerberos для посилення безпеки, випущених у листопаді 2022 року, Microsoft поступово відмовляється від поведінки, за якої RC4 використовується за замовчуванням. Згідно з актуальними опублікованими рекомендаціями, потрібно **прибрати RC4 зі списку типів шифрування, які за замовчуванням використовують контролери домену AD, до кінця другого кварталу 2026 року**. З погляду атакувальника, це означає, що **Pass-the-Key з AES** дедалі частіше стає надійним варіантом, тоді як класичний **OpTH лише з NT-хешем** і далі частіше зазнаватиме невдач у середовищах із посиленим захистом.<sup>[[3]](#references)</sup>

Докладніше про типи шифрування Kerberos і пов’язану з ними поведінку системи квитків:

{{#ref}}
kerberos-authentication.md
{{#endref}}

## <span class="translation-source-anchor" id="stealthier-version"></span>Прихованіший варіант

> [!WARNING]
> У кожного сеансу входу може бути лише один активний TGT, тож будьте обережні.

1. Створіть новий сеанс входу за допомогою **`make_token`** у Cobalt Strike.
2. Потім скористайтеся Rubeus, щоб створити TGT для нового сеансу входу, не впливаючи на наявний.

Схожу ізоляцію можна забезпечити й безпосередньо в Rubeus за допомогою тимчасового сеансу **типу входу 9** :

```bash
.\Rubeus.exe asktgt /user:<USERNAME> /domain:<DOMAIN> /aes256:<AES256_HEX> /createnetonly:C:\Windows\System32\cmd.exe /show /ptt
```

Так ви не перезапишете TGT поточного сеансу, і зазвичай це безпечніше, ніж імпортувати квиток у наявний сеанс входу.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Tarlogic — Kerberos (II): як атакувати Kerberos?](https://www.tarlogic.com/blog/how-to-attack-kerberos/)
- [2] [GhostPack — Rubeus (репозиторій GitHub)](https://github.com/GhostPack/Rubeus)
- [3] [Microsoft Learn — виявлення та усунення використання RC4 у Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)

{{#include ../../banners/hacktricks-training.md}}

