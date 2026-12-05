# <span class="translation-source-anchor" id="macos-keychain"></span>Зв’язка ключів macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Основні зв’язки ключів

- **Зв’язка ключів користувача** (`~/Library/Keychains/login.keychain-db`), яка використовується для зберігання **облікових даних користувача** , як-от паролів до програм та інтернет-сервісів, створених користувачем сертифікатів, мережевих паролів і створених користувачем відкритих/закритих ключів.
- **Системна зв’язка ключів** (`/Library/Keychains/System.keychain`), у якій зберігаються **загальносистемні облікові дані** , як-от паролі Wi-Fi, кореневі системні сертифікати, системні закриті ключі та паролі системних програм.<sup>[[1]](#references)</sup>
  - Інші компоненти, як-от сертифікати, можна знайти в `/System/Library/Keychains/*`
- Зв’язка ключів **захисту даних** окремого користувача в Keychain Access відображається як **Локальні елементи** або **iCloud** . Вона відокремлена від `login.keychain-db` і містить як елементи, доступні лише локально, так і синхронізовані елементи; `security` — це насамперед інструмент для файлових зв’язок ключів, тому короткий результат `dump-keychain` не виключає наявності тут облікових даних.<sup>[[5]](#references)</sup>
- В **iOS** є лише одна **зв’язка ключів** , розташована в `/private/var/Keychains/`. Ця папка також містить бази даних `TrustStore`, центрів сертифікації (`caissuercache`) і записів OSCP (`ocspache`).
  - У зв’язці ключів програми матимуть доступ лише до своєї приватної області, визначеної ідентифікатором програми.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Доступ до зв’язки ключів за паролем

Скопійована зв’язка ключів **на основі файлу** не є відкритим текстом. Для автономного розшифрування захищених елементів потрібен пароль зв’язки ключів або еквівалентний ключовий матеріал; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) призначений для роботи з цим форматом.<sup>[[1]](#references)</sup> Це відрізняється від читання в активному сеансі розблокованого користувача, де засоби контролю доступу до елементів можуть дозволити читання або викликати запит на підтвердження, не вимагаючи повторного введення пароля для входу. Для зв’язки ключів захисту даних використовується інша модель захисту та груп доступу.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Захист записів зв’язки ключів

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>Списки керування доступом файлової зв’язки ключів

Наведені нижче правила ACL `SecAccess` і списку розділів описують зв’язки ключів **на основі файлів** . Для елементів зв’язки ключів захисту даних використовуються групи доступу на основі підпису коду та необов’язкові умови `SecAccessControl`; не робіть висновків про доступність цих елементів на підставі дампу ACL файлової зв’язки ключів.<sup>[[5]](#references)</sup>

Кожен запис у файловій зв’язці ключів регулюється **списками керування доступом (ACL)** , які визначають, хто може виконувати різні дії із записом у зв’язці ключів, зокрема:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: дозволяє власнику отримати секрет у відкритому вигляді.
- **`kSecACLAuthorizationExportWrapped`**: дозволяє власнику отримати секрет у відкритому вигляді, зашифрований іншим наданим паролем.
- **`kSecACLAuthorizationAny`**: дозволяє власнику виконувати будь-які дії.

ACL також супроводжуються **списком довірених програм** , які можуть виконувати ці дії без запиту на підтвердження. Це може бути:<sup>[[1]](#references)</sup>

- **N`il`** (авторизація не потрібна, **довіряти можна всім**)
- **Порожній** список (**нікому** не довіряють)
- **Список** конкретних **застосунків**.

Також запис може містити ключ **`kSecACLAuthorizationPartitionID`,** який використовується для ідентифікації **teamid, apple** і **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Якщо вказано **teamid** , застосунок повинен мати **той самий teamid** , щоб **отримати доступ до значення** запису **без** **запиту підтвердження**.
- Якщо вказано **apple** , застосунок має бути **підписаний** **Apple**.
- Якщо вказано **cdhash** , **застосунок** повинен мати конкретний **cdhash**.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Створення запису в’язки ключів на основі файлу

Коли **новий** **запис** створюється за допомогою **`Keychain Access.app`**, застосовуються такі правила:<sup>[[1]](#references)</sup>

- Усі застосунки можуть шифрувати.
- **Жоден застосунок** не може експортувати або розшифровувати дані без запиту підтвердження користувача.
- Усі застосунки можуть переглядати перевірку цілісності.
- Жоден застосунок не може змінювати ACL.
- Значення **partitionID** встановлено на **`apple`**.

Коли **застосунок створює запис у в’язці ключів**, правила дещо відрізняються:<sup>[[1]](#references)</sup>

- Усі застосунки можуть шифрувати.
- Лише **застосунок, який створив запис** (або інші явно додані застосунки) може експортувати або розшифровувати дані без запиту підтвердження користувача.
- Усі застосунки можуть переглядати перевірку цілісності.
- Жоден застосунок не може змінювати ACL.
- Значення **partitionID** встановлено на **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Доступ до в’язки ключів

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

Параметр `-S` задає список розділів для елемента, а `-k` передає поточний пароль в’язки ключів, потрібний для цієї зміни; параметр для передавання пароля застарів.<sup>[[4]](#references)</sup> Успішне оновлення не гарантує, що під час подальшого читання запит підтвердження не з’явиться: один зі спостережених прототипів, хоча й був вимкнений, усе одно викликав запит підтвердження, коли запитував елемент через `Security.framework`. Відповідний ідентифікатор розділу — лише одна зі складових перевірок ACL і довірених застосунків, описаних вище, тож перевірте фактичний шлях читання.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> Для **перебирання та дампу** секретів із в’язки ключів, що **не викликають запит підтвердження** , можна скористатися інструментом [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Інші кінцеві точки API можна знайти у вихідному коді [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Перелічіть і отримайте **інформацію** про кожен запис у зв’язці ключів за допомогою **Security Framework** або перевірте CLI-інструмент Apple з відкритим вихідним кодом [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Кілька прикладів API:<sup>[[1]](#references)</sup>

- API **`SecItemCopyMatching`** надає відомості про кожен запис і має кілька атрибутів, які можна задати під час його використання:
  - **`kSecReturnData`**: якщо має значення true, API спробує розшифрувати дані (задайте false, щоб уникнути можливих спливних вікон)
  - **`kSecReturnRef`**: отримати посилання на об’єкт ключа, сертифіката або ідентифікатора; елементи паролів не мають такого представлення об’єкта. Використовуйте `kSecReturnPersistentRef`, щоб ідентифікувати пароль для подальшого цільового запиту.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: отримати метадані про записи
  - **`kSecMatchLimit`**: кількість результатів, які потрібно повернути
  - **`kSecClass`**: тип запису у зв’язці ключів

Отримання **ACL** кожного запису:<sup>[[1]](#references)</sup>

- За допомогою API **`SecAccessCopyACLList`** можна отримати **ACL для елемента зв’язки ключів**. Він повертає список ACL (наприклад, `kSecACLAuthorizationExportClear` та інші згадані раніше), де кожен запис містить:<sup>[[1]](#references)[[2]](#references)</sup>
  - Опис
  - **Список довірених програм**. Це може бути:
    - Програма: /Applications/Slack.app
    - Бінарний файл: /usr/libexec/airportd
    - Група: group://AirPort

Експорт даних:<sup>[[1]](#references)</sup>

- API **`SecKeychainItemCopyContent`** отримує відкритий текст
- API **`SecItemExport`** експортує ключі й сертифікати, але для експорту зашифрованого вмісту може знадобитися задати паролі

А ось **вимоги** , які дають змогу **експортувати секрет без запиту**:<sup>[[1]](#references)</sup>

- Якщо в списку є **принаймні одна довірена** програма:
  - Потрібні відповідні **дозволи** (**`Nil`** або бути **частиною** списку дозволених програм для авторизації доступу до секретної інформації)
  - Потрібно, щоб підпис коду відповідав **PartitionID**
  - Підпис коду має відповідати підпису однієї з **довірених програм** (або бути учасником відповідної KeychainAccessGroup)
- Якщо **усі програми довірені**:
  - Потрібні відповідні **дозволи**
  - Потрібно, щоб підпис коду відповідав **PartitionID**
    - Якщо **PartitionID немає**, це не потрібно

> [!CAUTION]
> Отже, якщо **у списку є 1 програма**, потрібно **впровадити код у цю програму**.
>
> Якщо в **partitionID** зазначено **apple** , до нього можна отримати доступ через **`osascript`** , тобто до всього, що довіряє всім програмам із apple у partitionID. Для цього також можна використовувати **`Python`** .

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Два додаткові атрибути

- **Невидимий**: логічний прапорець, що дає змогу **приховати** запис у програмі «Зв’язка ключів» з **інтерфейсом користувача** <sup>[[1]](#references)</sup>
- **Загальний**: використовується для зберігання **метаданих** (тобто вони НЕ ЗАШИФРОВАНІ)<sup>[[1]](#references)</sup>
  - Microsoft зберігала у відкритому тексті всі токени оновлення для доступу до конфіденційної кінцевої точки.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Зв’язка ключів із захистом даних: перелічіть елементи, а потім надішліть запит для одного з них

Виконайте `SecItemCopyMatching` із **підписаної програми в контексті входу цільового користувача** , використовуючи `kSecUseDataProtectionKeychain: true`; не вважайте, що `security dump-keychain` або стандартний запит SecItem шукав у цьому сховищі. Викликач бачить лише групи доступу, до яких йому надано доступ.<sup>[[5]](#references)</sup>

Якщо тестовий код виконується всередині іншого процесу, доступ до зв’язки ключів із захистом даних визначається правами виконуваного файла хост-процесу. Перевірте фактичні права підписаного файла за допомогою `codesign -d --entitlements - /path/to/Target.app` і див. [права підпису коду macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md), щоб перевірити пов’язані параметри.<sup>[[7]](#references)</sup>

Спершу запитайте **лише атрибути** для одного класу елементів. `kSecAttrSynchronizableAny` охоплює як локальні збіги, так і збіги, синхронізовані через iCloud; якщо його не вказати, синхронізовані елементи не враховуватимуться.<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` дає змогу уникнути показу інтерфейсу автентифікації під час широкого переліку, але захищені збіги буде пропущено.<sup>[[9]](#references)</sup> За потреби повторіть запит із `kSecClassInternetPassword`.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Щоб дозволено прочитати секрет, сформуйте **новий** вузький запит для вибраного елемента (наприклад, за класом, службою й обліковим записом), задайте `kSecReturnData: true` і `kSecMatchLimit: kSecMatchLimitOne` та очікуйте на автентифікацію для конкретного елемента або помилку. **Не** поєднуйте `kSecReturnData` із `kSecMatchLimitAll` для елементів пароля.<sup>[[10]](#references)</sup> Результат `errSecItemNotFound` також може вказувати на неправильне сховище, фільтр синхронізації, або відсутність права для групи доступу, а не на відсутність облікових даних.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [#OBTS v5.0: «Зламування зв’язки ключів macOS» — Коді Томас](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Розробник Apple — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist — нова версія викрадача даних MacSync для macOS націлена на криптоентузіастів і розробників](https://securelist.com/macsync-new-version/121383/)
- [4] [Дзеркало сторінки довідки Apple security(1)](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Про API та реалізації зв’язки ключів на Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Форуми Apple Developer — SecItem: основи](https://developer.apple.com/forums/thread/724023)
- [7] [Форуми Apple Developer — SecItem: підводні камені та найкращі практики](https://developer.apple.com/forums/thread/724013)
- [8] [Для розробників Apple — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — доступ до елементів зв’язки ключів за допомогою Face ID або Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Розробник Apple — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
