# <span class="translation-source-anchor" id="database-leaks"></span>Витоки баз даних

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Пошукові системи витоків даних

Щоб дізнатися про доступ до API та особливості окремих сервісів під час пошуку даних про витоки чи репутацію, перегляньте [каталог API для розвідки та аналізу загроз](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) — пошук IP-адрес і CIDR-діапазонів, а також запити про активність сканерів за тегами, CVE та метаданими.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) — пошук відкритих даних за іменами користувачів, адресами електронної пошти, IP-адресами та іншими параметрами; також доступні моніторинг і API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) — перевірка, чи є адреса електронної пошти у відомих витоках даних або записах паст; також доступні сповіщення й API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) — пошук записів про шахраїв за зображенням профілю, адресою електронної пошти, іменем користувача, номером телефону, криптоадресою або вебсайтом.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) — пошук за такими параметрами, як адреси електронної пошти, домени, URL-адреси, IP-адреси та CIDR-діапазони, у проіндексованих джерелах.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) — перевірка робочої адреси електронної пошти або домену на наявність відкритих облікових даних, ідентифікаційних даних, викрадених інфостилерами, і викрадених файлів cookie сеансів.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) — пошук у злитих базах даних за доменами, іменами, адресами електронної пошти, ідентифікаторами, телефонами, IP-адресами, URL-адресами або хешами.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) — перевірка, чи було скомпрометовано вашу адресу електронної пошти або ім’я користувача.
- [LeakCheck](https://leakcheck.io/) — пошук відкритих даних за адресою електронної пошти, іменем користувача, телефоном, хешем або доменом і моніторинг нових записів.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) — пошук адрес електронної пошти для певної компанії.
- [Library of Leaks](https://search.libraryofleaks.org/) — пошук у публічних документах, інформації про компанії та людей, зокрема в наборах даних із витоків.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) — пошук викрадених облікових даних за адресою електронної пошти, доменом або рядком тексту та моніторинг нових витоків.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) — пошук журналів інфостилерів із заражених пристроїв і моніторинг нових даних.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) — пошук у витоках даних і моніторинг викрадення облікових даних.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) — пошукова система витоків баз даних, створена спільнотою.
- [Leaked.domains](https://leaked.domains/) — пошук викрадених облікових даних і пов’язаних записів за доменом, адресою електронної пошти, іменем користувача, паролем, IP-адресою та іншими параметрами.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) — моніторинг активності в даркнеті, витоків облікових даних, даних інфостилерів і згадок про бренд.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) — платформа для пошуку й моніторингу зливів із Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) — перевірка, чи є адреса електронної пошти, номер телефону, ім’я користувача або домен у даних про витоки програм-вимагачів, журналах інфостилерів чи витоках даних; також доступний API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) — пошук дописів про програми-вимагачі та витоки даних, зібраних із сайтів витоків, із зазначенням джерела й дати виявлення кожного допису; також доступний API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Інструменти для пошуку витоків даних

- [Leaker](https://github.com/vflame6/leaker) — CLI для пасивного виявлення витоків, який шукає в багатьох онлайн-джерелах за електронною поштою, іменем користувача, доменом, ключовим словом або номером телефону.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Використання візуалізатора GreyNoise](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Чи потрапили мої дані у витік?](https://haveibeenpwned.com/)
- [4] [Глобальна база шахраїв — ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Перевірте, чи були ваші дані розкриті — SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Пошукова система витоків даних — LeakCheck](https://leakcheck.io/)
- [9] [Бібліотека витоків](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup — пошукова система витоків даних](https://leak-lookup.com/)
- [13] [Leaked.Domains — універсальний пошук](https://leaked.domains/)
- [14] [WhiteIntel — платформа для аналізу та моніторингу даркнету](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Чи вимагали за мої дані викуп? API](https://haveibeenransom.com/howapi)
- [17] [Документація API Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
