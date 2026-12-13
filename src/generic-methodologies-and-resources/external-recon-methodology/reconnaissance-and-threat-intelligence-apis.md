# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API для розвідки та аналізу загроз

{{#include ../../banners/hacktricks-training.md}}

Ці сервіси підтримують робочі процеси з розвідки, оцінювання репутації, виявлення витоків або збагачення даних. Їхні API, квоти, ціни та дозволені способи використання часто змінюються; перш ніж надсилати ідентифікатори клієнтів або конфіденційні дані, перевірте актуальну документацію постачальника та наявність дозволу на проведення робіт. Послідовність дій для виявлення активів описано в [методології зовнішньої розвідки](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Проєкт Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Перевірте, чи пов’язана IP-адреса з підозрілою або зловмисною діяльністю. Для доступу може знадобитися обліковий запис або ключ API.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Перевірте, чи пов’язані IP-адреса, ім’я користувача або адреса електронної пошти з автоматизованою реєстрацією облікових записів або іншою зафіксованою бот-активністю.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Знаходьте й перевіряйте професійні адреси електронної пошти та пов’язані з доменами контактні дані. Перевірте актуальний план на наявність обмежень на кількість запитів і дозволених способів використання.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Шукайте індикатори кіберзагроз і дані про активність, пов’язану з IP-адресами та доменами.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Доповнюйте адресу електронної пошти, домен або компанію доступними діловими даними чи даними профілю. Охоплення, доступ і обмеження щодо конфіденційності залежать від актуального продукту й тарифного плану.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Визначайте технології, виявлені на вебсайтах, і отримуйте історичні дані або дані про зв’язки, якщо це дозволяє вибраний тарифний план.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Перевірте, чи пов’язана IP-адреса з підозрілою або зловмисною діяльністю. Переконайтеся, що тарифні плани й обмеження API актуальні.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Перевірте категоризацію FortiGuard і дані розвідки щодо загроз для доменів, URL-адрес або IP-адрес. Доступність залежить від сервісу.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Перевірте, чи внесено IP-адресу до списку через повідомлення про спам.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Отримайте оцінку репутації домену на основі даних спільноти сервісу та інших сигналів.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Отримуйте геолокацію, ASN, дані про організацію та інші метадані для IP-адреси. Перевірте поточний тарифний план, щоб дізнатися про ліміти.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Ця платформа надає дані DNS та інфраструктурну інформацію, зокрема історію розв’язання доменних імен, домени, пов’язані з IP-адресами або серверами імен, та інші пов’язані записи. Історичні дані DNS можуть виявити попередню адресу джерела, але не дають змоги надійно обійти CDN, тому їх потрібно перевіряти.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Доповнюйте адресу електронної пошти, домен або назву компанії доступними атрибутами ідентифікації та бізнес-даними. Обробляйте персональні дані відповідно до вимог щодо авторизації та конфіденційності.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (перехід із застарілого продукту) <sup>[[14]](#references)</sup>

Можливості RiskIQ PassiveTotal перейшли до Microsoft Defender Threat Intelligence. Доступ до продукту, API та збережені функції змінилися, тому звертайтеся до актуальної документації Microsoft, а не покладайтеся на застарілі відомості про PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Шукайте домени, IP-адреси, адреси електронної пошти, а також проіндексовані історичні дані або витоки з урахуванням обмежень доступу сервісу.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Обмін IBM X-Force](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Шукайте IP-адреси та інші індикатори, щоб отримати дані про кіберзагрози та репутацію.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Шукайте IP-адреси або діапазони, щоб переглянути спостереження за скануванням інтернету та типовою активністю сервісів. Перевірте актуальні умови пробного доступу та доступу для спільноти.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Отримуйте дані про сканування інтернету та сервіси для IP-адреси, хоста або пошукового запиту. Доступ до API залежить від тарифного плану облікового запису.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Шукайте в наборах даних про хости, сертифікати, домени та інтернет-сервіси; модель даних і охоплення сервісу відрізняються від Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Пошук у сховищах GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Шукайте за ключовим словом у покажчику постачальника, що містить загальнодоступні об’єкти та сховища хмарних даних.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Шукайте в проіндексованих даних витоків адреси електронної пошти, імена користувачів, домени та пов’язані записи. Використовуйте сервіс лише з дозволу й не розголошуйте зайві дані про витоки.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Шукайте в проіндексованому вмісті паст за адресою електронної пошти або іншим терміном. Перш ніж інтегрувати сервіс, перевірте, чи він досі доступний.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Отримуйте дані про репутацію та ризики адреси електронної пошти.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (історичний) <sup>[[24]](#references)</sup>

Раніше сервіс пропонував пошук у витоках даних електронної пошти та паролів. Вважайте його стороннім сервісом із високим рівнем ризику та перед використанням перевірте його доступність, законність і наявність дозволу.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (припинено) <sup>[[25]](#references)</sup>

Сервіс надавав дані інтернет-сканування, про вразливість і розвідку загроз для IP-адрес та пов’язаних активів. Тепер сайт перенаправляє на повідомлення про перехід до Coalition, а API відхиляє запити, тож вважайте сервіс недоступним.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Чи мене зламали?](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Перевірте, чи фігурує адреса електронної пошти або підтверджений домен у відомих витоках даних. Окремий сервіс Pwned Passwords перевіряє хеші паролів за префіксом; він **не** розкриває паролі у відкритому тексті.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Чи мене зламали?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Перевірте, чи фігурує адреса електронної пошти, номер телефону, ім’я користувача або домен у даних витоків програм-вимагачів, журналах викрадених даних або витоках даних. Для API потрібен персональний токен, що надається з платним планом, який передається як `Authorization: Bearer <token>`.

## <span class="translation-source-anchor" id="breach-house-34"></span>[Бріч-хаус](https://breach.house/) <sup>[[34]](#references)</sup>

Шукайте дописи про програми-вимагачі та витоки даних, зібрані із сайтів витоків, із зазначенням джерела та дати виявлення кожного допису. Доступ до API входить до плану Professional; токен потрібно передавати в `Authorization: Bearer <token>` або в заголовку `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Отримуйте геолокацію IP-адреси, дані про дата-центр, ASN, проксі/VPN та інші пов’язані поля. Квоти залежать від поточного тарифного плану.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Геолокація IP-адреси та дані для OSINT-розвідки з окремими відомостями. Умови комерційного використання перевіряйте в поточній редакції.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Шукайте домен (реєстратора, дати реєстрації та закінчення строку дії, сервери імен, IP-адресу хостингу й країну) або IP-адресу (інші домени, розміщені на ній), а також перевіряйте, чи є домен або IP у безкоштовних списках скомпрометованих об’єктів: фішингові домени й домени шкідливого ПЗ, перенаправлені в sinkhole, а також адреси, які атакували сенсори honeypot за останні 48 годин. Для вебпошуку та API перевірки скомпрометованих об’єктів обліковий запис не потрібен; API-доступ до пошукових запитів доступний за платним тарифним планом.


[DNSDumpster](https://dnsdumpster.com/) надає результати DNS-розвідки.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) надає дані про сайти, хостинг та інтернет-інфраструктуру.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) надає онлайн-інтерфейс для пошуку субдоменів.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Проєкт «Медовий горщик»](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [API AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Мережа довіри](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Аналітика загроз Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [Обмін IBM X-Force](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Дослідження Корнелльського університету — протоколи перевірки скомпрометованих облікових даних (містить GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Пошук піддоменів NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Документація API NetAPI](https://netapi.com/help/api/)
- [33] [API «Чи мене вимагали викупити?»](https://haveibeenransom.com/howapi)
- [34] [Документація API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
