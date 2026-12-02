# <span class="translation-source-anchor" id="shadow-credentials"></span>Тіньові облікові дані

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Вступ <a href="#3f17" id="3f17"></a>

**Перегляньте оригінальну публікацію, щоб дізнатися [всю інформацію про цей метод](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Якщо коротко, контроль над **`msDS-KeyCredentialLink`** користувача або комп’ютера може дозволити зловмиснику додати облікові дані ключа, автентифікуватися як цей об’єкт за допомогою PKINIT і — якщо KDC та обліковий запис підтримують необхідні потоки автентифікації — використати отриманий квиток разом із `S4U2Self`/автентифікацією «користувач-користувач», щоб отримати NT-хеш об’єкта.<sup>[[1]](#references)</sup>

У публікації описано спосіб налаштування **облікових даних автентифікації з відкритим і закритим ключами**, щоб отримати унікальний **квиток служби** з NTLM-хешем цільового об’єкта. Цей процес передбачає зашифрований NTLM_SUPPLEMENTAL_CREDENTIAL у сертифікаті атрибутів привілеїв (PAC), який можна розшифрувати.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Вимоги

Для застосування цього методу мають бути виконані певні умови:<sup>[[1]](#references)</sup>

- Потрібен щонайменше один контролер домену Windows Server 2016.
- На контролері домену має бути встановлений цифровий сертифікат автентифікації сервера.
- Схема каталогу має містити `msDS-KeyCredentialLink`; практичні вимоги до платформи, описані в дослідженні, — це контролер домену Windows Server 2016 або новішої версії та сертифікат із підтримкою PKINIT на KDC. Перевірте схему домену та склад контролерів домену, а не виходьте з припущення, що лише позначка функціонального рівня домену визначає можливість експлуатації.
- Потрібен обліковий запис із делегованими правами на зміну атрибута msDS-KeyCredentialLink цільового об’єкта.

## <span class="translation-source-anchor" id="abuse"></span>Зловживання

Зловживання Key Trust для об’єктів комп’ютерів охоплює не лише отримання квитка на надання квитків (TGT) і NTLM-хешу. Доступні такі варіанти:<sup>[[1]](#references)</sup>

1. Створення **silver ticket на основі RC4**, щоб діяти як привілейовані користувачі на потрібному вузлі.
2. Використання TGT із **S4U2Self** для імперсонації **привілейованих користувачів**, що вимагає змінити квиток служби, додавши клас служби до імені служби.

Важлива перевага зловживання Key Trust полягає в тому, що воно обмежується закритим ключем, згенерованим зловмисником, не потребує делегування потенційно вразливим обліковим записам і не вимагає створення облікового запису комп’ютера, який може бути складно видалити.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Інструменти

### [**Whisker**](https://github.com/eladshamir/Whisker)

Whisker використовує DSInternals для маніпуляцій із `msDS-KeyCredentialLink` мовою C#. Whisker і його аналог мовою Python **pyWhisker** підтримують додавання, перегляд, видалення та очищення облікових даних ключів.<sup>[[2]](#references)[[4]](#references)</sup>

Функції **Whisker**:

- **Add**: генерує пару ключів і додає облікові дані ключа.
- **List**: відображає всі записи облікових даних ключів.
- **Remove**: видаляє вказані облікові дані ключа.
- **Clear**: видаляє всі облікові дані ключів, що може порушити роботу легітимного WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker переносить цей робочий процес на **UNIX-подібні системи** за допомогою Impacket і PyDSInternals, зокрема підтримує операції перегляду списку, додавання й видалення, а також імпорту й експорту JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray перераховує об’єкти домену, щодо яких оператор має права на кшталт `GenericWrite`/`GenericAll`, намагається масово додавати облікові дані ключа та має режими очищення й рекурсивної обробки. Масове розпилення є помітним і може порушити роботу; використовуйте конкретні цілі та зберігайте ідентифікатор кожного доданого DeviceID для точного видалення.<sup>[[3]](#references)</sup>

ADWS може передавати запит на запис облікових даних ключа, якщо прямий LDAP-трафік фільтрується. Див. [робочий процес SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Тіньові облікові дані: зловживання зіставленням облікових записів із довірою до ключа для захоплення облікового запису](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker — інструмент для захоплення облікових записів AD шляхом маніпулювання msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray — інструмент для масового розповсюдження тіньових облікових даних у домені](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker — версія інструмента Shadow Credentials для Python](https://github.com/ShutdownRepo/pywhisker)
- [5] [Вікі SOAPy — постексплуатація](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
