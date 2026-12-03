# <span class="translation-source-anchor" id="kerberos-authentication"></span>Автентифікація Kerberos

{{#include ../../banners/hacktricks-training.md}}

Огляд обмінів на рівні протоколу, стисло викладених нижче, див. у статті Tarlogic про Kerberos.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="tldr-for-attackers"></span>Коротко для атакувальників
- Kerberos — протокол автентифікації AD за замовчуванням; більшість ланцюжків горизонтального переміщення так чи інакше його зачіпають.
- Мисліть у категоріях **трьох етапів оператора**:<sup>[[3]](#references)</sup>
  - **AS-REQ / AS-REP** → пароль/хеш/сертифікат, щоб отримати **TGT**. Саме тут застосовуються **AS-REP roasting**, **over-pass-the-hash / pass-the-key** і **PKINIT** .
  - **TGS-REQ / TGS-REP** → використати TGT, щоб отримати **квитки служб**. Саме тут стають актуальними **Kerberoasting**, **зловживання S4U**, **зловживання делегуванням** і більшість **прийомів підробки квитків** .
  - **AP-REQ / AP-REP** → пред'явити квиток службі. Саме тут відбуваються **pass-the-ticket** і горизонтальне переміщення, специфічне для служби.
- Практичні шпаргалки (AS-REP/Kerberoasting, підробка квитків, зловживання делегуванням тощо) див.:
{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/README.md
{{#endref}}
- Використовуйте цю сторінку як **огляд / покажчик «що змінилося нещодавно»** , а потім переходьте до окремих сторінок про [Kerberoast](kerberoast.md), [делегування з обмеженнями на основі ресурсів](resource-based-constrained-delegation.md), [сертифікати AD / зловживання PKINIT](ad-certificates.md) або [BadSuccessor / зловживання dMSA](acl-persistence-abuse/BadSuccessor.md).

## <span class="translation-source-anchor" id="fresh-attack-notes-2024-2026"></span>Нові нотатки про атаки (2024–2026)
- **Посилення захисту від RC4 змінило типові налаштування, а не сам Kerberos** — сучасне посилення захисту DC зосереджене на **типах шифрування, що використовуються за замовчуванням** для облікових записів, у яких **не** задано явно `msDS-SupportedEncryptionTypes`. Після розгортання оновлень у 2026 році для таких облікових записів на виправлених DC дедалі частіше типово використовуватиметься **лише AES** , тому припущення про Kerberoast із бездумним використанням `/rc4` частіше виявлятимуться хибними. Однак **облікові записи служб із явно ввімкненим RC4 залишаються чудовими цілями для офлайнового зламування**.<sup>[[1]](#references)</sup>
- **Примусова перевірка PAC має значення для підроблених квитків** — посилення перевірки підписів PAC у 2024 році означає, що для **зловживань типу golden/diamond/sapphire/extraSID** потрібні реалістичніші дані PAC і правильний контекст підписування. Невиправлені домени або домени, залишені в режимах сумісності чи аудиту, залишаються вразливішими цілями.<sup>[[2]](#references)</sup>
- **Kerberos на основі сертифікатів змінювався двічі**:
  - **Надійне прив'язування сертифіката** (графік KB5014754) робить ненадійні зіставлення сертифікатів з обліковими записами менш дієвими в середовищах із повністю ввімкненим примусовим застосуванням.
  - **CVE-2025-26647** додала ще один рівень посилення захисту для зіставлень `altSecurityIdentities`, у яких використовується ідентифікатор ключа суб'єкта сертифіката. Тому під час оцінювання pass-the-certificate та пов'язаних шляхів на основі сертифікатів важливо враховувати рівень оновлень, стан примусового застосування чи аудиту та явну конфігурацію зіставлення.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup> Для PKINIT, контролер домену (KDC) також перевіряє ланцюжок сертифікатів і підтверджує, що видавець є довіреним через сховище NTAuth.<sup>[[8]](#references)</sup>
- **Зловживання делегуванням між доменами та лісами все ще дуже поширене** — Windows підтримує сучасні потоки **S4U2Self/S4U2Proxy** між областями, тож атрибути делегування з правом запису в іншому домені досі мають цінність. Зазвичай перешкодою стає точність інструментів і нюанси довіри та політик, а не підтримка протоколу.
- **Рекурсивне RBCD у кількох доменах має практичне значення** — у лісах із 3 або більше доменами **S4U2Self/S4U2Proxy** можуть рекурсивно проходити через перенаправлення довіри, а для зловживання **без SPN** може знадобитися останній перехід **`S4U2Self+U2U`** і обробка квитків, залежна від RC4. Див. [Делегування з обмеженням на основі ресурсів](resource-based-constrained-delegation.md).<sup>[[4]](#references)</sup>
- **У Windows Server 2025 з’явилися делеговані керовані облікові записи служб (dMSA)** та логіка їх перенесення. Якщо в домені 2025 року ви бачите делеговані права для OU або об’єктів облікових записів служб, перегляньте спеціальну [сторінку BadSuccessor](acl-persistence-abuse/BadSuccessor.md), а не вважайте це «ще однією gMSA».<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="fast-operator-checks-in-modern-domains"></span>Швидкі перевірки для операторів у сучасних доменах

Перш ніж вибрати шлях атаки Kerberos, швидко дайте відповідь на чотири запитання:

1. **Які облікові записи досі підтримують RC4?**
2. **Для яких користувачів не потрібна попередня автентифікація?**
3. **Які об’єкти дають змогу зловживати делегуванням?**
4. **Які частини домену достатньо нові, щоб застосовувати останні посилені заходи захисту?**

```powershell
# 1) Service accounts explicitly pinned to RC4 / legacy etypes
Get-ADObject -LDAPFilter '(|(msDS-SupportedEncryptionTypes=4)(msDS-SupportedEncryptionTypes=12))' \
  -Properties samAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes

# 2) Service accounts with no explicit etype config
#    (these increasingly inherit AES-only defaults on patched 2026 DCs)
Get-ADObject -LDAPFilter '(&(servicePrincipalName=*)(!(msDS-SupportedEncryptionTypes=*)))' \
  -Properties samAccountName,servicePrincipalName

# 3) AS-REP roastable users
Get-ADUser -LDAPFilter '(&(samAccountType=805306368)(userAccountControl:1.2.840.113556.1.4.803:=4194304))' \
  -Properties userAccountControl

# 4) Delegation hot spots
Get-ADComputer -LDAPFilter '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' \
  -Properties msDS-AllowedToActOnBehalfOfOtherIdentity
Get-ADObject -LDAPFilter '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216))' \
  -Properties samAccountName,servicePrincipalName,userAccountControl

# 5) DC-side RC4 hardening / compatibility clues
Get-WinEvent -LogName System | Where-Object {
  $_.ProviderName -eq 'Microsoft-Windows-Kerberos-Key-Distribution-Center' -and $_.Id -in 201..209
}
```

Практичне тлумачення:
- Якщо **цікаві облікові записи SPN явно підтримують RC4**, Kerberoasting залишається швидким і недорогим.
- Якщо для більшості облікових записів служб **не задано явно тип шифрування**, на оновлених контролерах домену 2026 року очікуйте поведінки **лише з AES** і плануйте повільніший офлайн-підбір або інший шлях.
- Якщо наявне **RBCD / KCD / необмежене делегування** , S4U часто ефективніше за перебір.
- Якщо використовується **автентифікація за сертифікатом** , пам’ятайте: невдалий шлях PKINIT **не** завжди означає, що сертифікат марний; у багатьох середовищах той самий сертифікат і далі підходить для зловживання **Schannel/LDAPS** (див. [Сертифікати AD / зловживання PKINIT](ad-certificates.md)).

## <span class="translation-source-anchor" id="common-kerberos-errors-that-change-the-attack-plan"></span>Поширені помилки Kerberos, що змінюють план атаки
- **`KDC_ERR_ETYPE_NOTSUPP`** → Цільовий обліковий запис або контролер домену не використовуватиме запитаний тип шифрування. Припиніть повторні спроби лише з RC4; надайте **ключі AES** або запитуйте матеріали для Kerberoasting із **AES** .
- **`KRB_AP_ERR_MODIFIED`** → Імовірно, у вас **неправильний ключ служби**, **неправильний SPN** або підроблений квиток, який не відповідає обліковому запису служби, що його розшифровує.
- **`KRB_AP_ERR_SKEW`** → Ваш годинник відстає або поспішає. Синхронізуйте час із контролером домену, перш ніж налагоджувати щось інше.
- **`KDC_ERR_BADOPTION`** під час потоків S4U / делегування → часто означає, що йдеться про **чутливих користувачів або користувачів, яким заборонено делегування**, вибрано неправильну модель делегування або ви намагаєтеся використати **класичний KCD** там, де лише **RBCD** прийме квиток S4U2Self, який не можна пересилати.

## <span class="translation-source-anchor" id="references"></span>Джерела
- [1] [Microsoft Learn — виявлення та усунення використання RC4 у Kerberos](https://learn.microsoft.com/en-us/windows-server/security/kerberos/detect-remediate-rc4-kerberos)
- [2] [Підтримка Microsoft — найновіші рекомендації щодо посилення захисту Windows і важливі дати](https://support.microsoft.com/en-us/topic/latest-windows-hardening-guidance-and-key-dates-eb1bd411-f68c-4d74-a4e1-456721a6551b)
- [3] [Kerberos (I): Як працює Kerberos? — Теорія](https://www.tarlogic.com/en/blog/how-kerberos-works/)
- [4] [Synacktiv — Використання RBCD у середовищах із кількома доменами та лісами: частина 2](https://www.synacktiv.com/publications/exploiter-la-rbcd-en-environnements-cross-domain-cross-forest-partie-2)
- [5] [Служба підтримки Microsoft — зміни автентифікації на основі сертифікатів KB5014754](https://support.microsoft.com/help/5014754)
- [6] [Microsoft — уразливість зіставлення сертифікатів Kerberos CVE-2025-26647](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-26647)
- [7] [Microsoft Learn — огляд делегованих керованих облікових записів служб](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/delegated-managed-service-accounts/delegated-managed-service-accounts-overview)
- [8] [Microsoft Learn — вимоги до сертифікатів смарт-карток і перевірка KDC](https://learn.microsoft.com/en-us/windows/security/identity-protection/smart-cards/smart-card-certificate-requirements-and-enumeration)

{{#include ../../banners/hacktricks-training.md}}
