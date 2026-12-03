# <span class="translation-source-anchor" id="external-recon-methodology"></span>Методологія зовнішньої розвідки

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Виявлення активів

Перелік інших проєктів із OSINT та веброзвідки за категоріями див. у розділі [Сторонні інструменти та ресурси](../third-party-tools-and-resources.md#osint).

> Вам сказали, що все, що належить певній компанії, входить до сфери перевірки, і ви хочете з’ясувати, чим ця компанія насправді володіє.

Мета цього етапу — знайти всі **компанії, що належать головній компанії** , а потім усі **активи** цих компаній. Для цього ми:<sup>[[1]](#references)</sup>

1. Знайдемо придбані головною компанією компанії — це дасть змогу визначити компанії, що входять до сфери перевірки.
2. Знайдемо ASN кожної компанії (якщо є) — це дасть змогу визначити діапазони IP-адрес, що належать кожній компанії.
3. Скористаємося зворотним пошуком WHOIS, щоб знайти інші пов’язані записи (назви організацій, домени тощо). Це можна робити рекурсивно.
4. Скористаємося іншими методами, наприклад фільтрами Shodan `org` та `ssl`, щоб знайти інші активи (трюк із `ssl` можна застосовувати рекурсивно).

Про поетапну передачу роботи від визначених субдоменів до сканування HTTP і пошуку портів див. у розділі [Методологія пентестингу](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Придбання**

Перш за все, потрібно з’ясувати, які **інші компанії належать головній компанії**.\
Один із варіантів — перейти на [https://www.crunchbase.com/](https://www.crunchbase.com), **знайти** **головну компанію** та **натиснути** «**придбання**». Там ви побачите інші компанії, придбані головною компанією.\
Інший варіант — відвідати сторінку **Вікіпедії** головної компанії та пошукати інформацію про **придбання**.\
Щодо публічних компаній перевірте **документи SEC/EDGAR**, сторінки **для інвесторів** або місцеві реєстри компаній (наприклад, **Companies House** у Великій Британії).\
Щоб переглянути глобальні структури компаній і дочірні підприємства, скористайтеся **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) та базою даних **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> Гаразд, на цьому етапі ви маєте знати всі компанії, що входять до сфери перевірки. З’ясуймо, як знайти їхні активи.

### <span class="translation-source-anchor" id="asns"></span>**ASN**

Номер автономної системи (**ASN**) — це **унікальний номер** , який **Інтернет-корпорація з присвоєння імен і номерів (IANA)** призначає **автономній системі** (AS).\
**Автономна система** складається з **блоків** **IP-адрес** , для яких визначено окрему політику доступу до зовнішніх мереж. Нею керує одна організація, хоча вона може складатися з кількох операторів.

Варто з’ясувати, чи **призначено компанії ASN** , щоб визначити її **діапазони IP-адрес** . Також варто провести **перевірку на вразливості** всіх **хостів** у **сфері перевірки** та **пошукати домени** серед цих IP-адрес.\
Ви можете шукати за назвою компанії, IP-адресою або доменом у [https://bgp.he.net/](https://bgp.he.net) чи [https://ipinfo.io/](https://ipinfo.io/).\
**Залежно від регіону, у якому розташована компанія, ці посилання можуть допомогти зібрати більше даних:** [**AFRINIC**](https://www.afrinic.net) **(Африка),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Північна Америка),** [**APNIC**](https://www.apnic.net) **(Азія),** [**LACNIC**](https://www.lacnic.net) **(Латинська Америка),** [**RIPE NCC**](https://www.ripe.net) **(Європа). Утім, імовірно, усю** корисну інформацію **(діапазони IP-адрес і Whois)** уже можна знайти за першим посиланням.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Крім того, [**BBOT**](https://github.com/blacklanternsecurity/bbot) **автоматично** 
 збирає та підсумовує ASN наприкінці сканування.

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

Діапазони IP-адрес організації також можна знайти за допомогою [ASNLookup](https://asnlookup.com/), який має обмежений безплатний рівень API.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Пошук уразливостей**

На цьому етапі ми знаємо **всі активи в межах обсягу тестування**, тож, якщо маєте дозвіл, можете запустити **сканер вразливостей** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) для всіх хостів.\
Також можна виконати [**сканування портів**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **або скористатися такими сервісами, як** Shodan, Censys, або ZoomEye **щоб знайти** відкриті порти, **а залежно від результатів варто** переглянути цей посібник, щоб дізнатися, як тестувати на проникнення різні служби, що можуть працювати.\
**Також варто згадати, що можна підготувати списки** типових імен користувачів **та** паролів **і спробувати виконати** перебір облікових даних служб за допомогою [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Домени

> Ми знаємо всі компанії в межах обсягу тестування та їхні активи; час знайти домени, що входять до цього обсягу.

_Зверніть увагу: запропоновані нижче методи також допоможуть знайти субдомени, і цю інформацію не слід недооцінювати._

Насамперед потрібно знайти **основний домен** кожної компанії. Наприклад, для _Tesla Inc._ це буде _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**Зворотний DNS**

Знайшовши діапазони IP-адрес доменів, можна виконати **зворотний DNS-пошук** за цими IP-адресами, щоб знайти більше доменів у межах області дослідження. Використовуйте DNS-сервер жертви або загальновідомий DNS-сервер (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Для цього адміністратор має вручну ввімкнути запис PTR.\
Для пошуку цієї інформації також можна скористатися [SecurityTrails](https://securitytrails.com/), хоча доступ до історичних даних DNS потребує платного тарифу.\
Для великих діапазонів стануть у пригоді такі інструменти, як [**massdns**](https://github.com/blechschmidt/massdns) і [**dnsx**](https://github.com/projectdiscovery/dnsx), щоб автоматизувати зворотні запити та збагачення даних.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Зворотний пошук Whois (цикл)**

У записі **whois** можна знайти багато цікавої **інформації** , як-от **назва організації**, **адреса**, **електронні адреси**, номери телефонів... Але ще цікавіше те, що можна знайти **більше ресурсів, пов’язаних із компанією** , якщо виконати **зворотний пошук WHOIS за будь-яким із цих полів** (наприклад, в інших реєстрах WHOIS, де вказано ту саму електронну адресу).\
Можна скористатися такими онлайн-інструментами:

- [https://ip.thc.org/](https://ip.thc.org/) — **безкоштовно** (вебверсія й API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) — **безкоштовно**
- [https://www.reversewhois.io/](https://www.reversewhois.io) — **безкоштовно**
- [https://www.whoxy.com/](https://www.whoxy.com) — **безкоштовний** вебінтерфейс; API платний.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) — платно
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) — платно (лише **100 безкоштовних** пошуків)
- [https://www.domainiq.com/](https://www.domainiq.com) — платно
- [https://securitytrails.com/](https://securitytrails.com/) — обмежений безкоштовний доступ до API для поточних записів DNS і субдоменів; для історичних даних і зворотного пошуку потрібен платний тариф.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) — 500 безкоштовних кредитів API після реєстрації; надалі послуга платна.

Це завдання можна автоматизувати за допомогою [**DomLink** ](https://github.com/vysecurity/DomLink)(потрібен ключ API whoxy).\
Також можна виконати автоматичний зворотний пошук WHOIS за допомогою [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Зауважте, що цю техніку можна використовувати, щоб знаходити нові доменні імена щоразу, коли ви виявляєте новий домен.**

### <span class="translation-source-anchor" id="trackers"></span>**Трекери**

Якщо на двох різних сторінках виявлено **той самий ідентифікатор того самого трекера** , можна припустити, що **обома сторінками** **керує та сама команда**.\
Наприклад, якщо на кількох сторінках ви бачите той самий **ідентифікатор Google Analytics** або той самий **ідентифікатор AdSense** .

Є кілька сторінок та інструментів, які дають змогу шукати за цими та іншими трекерами:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) — **платний** вебсервіс та API ([тарифи](https://www.stackscan.com/pricing)); безкоштовний тариф наразі не пропонується. Для пошуку зв’язків можна використовувати будь-який ресурс, що віддається сайтом, а не лише ідентифікатори трекерів: шлях до скрипту, назву пакета, розміщеного на власному сервері, або хост, із якого завантажується ресурс. Результатом будуть усі сайти, на яких він є.

API повертає технологічний стек для одного домену, що корисно для перевірки, чи належить певний ресурс до тієї самої інфраструктури:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Повертає кожну виявлену технологію разом із її категорією. Пошук зв’язків за ресурсами наразі доступний лише у вебверсії, а API дає змогу шукати окремо за доменом.

### <span class="translation-source-anchor" id="favicon"></span>**Фавікон**

Чи знали ви, що можемо знаходити пов’язані домени й піддомени нашої цілі, шукаючи той самий хеш іконки favicon? Саме це робить інструмент [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py), створений [@m4ll0k2](https://twitter.com/m4ll0k2). Ось як ним користуватися:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Результати Favihash, використані для виявлення доменів зі спільним хешем favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Простіше кажучи, favihash допомагає знаходити домени, що мають такий самий хеш іконки favicon, як і наша ціль.

![Вивід favihash, використаний для виявлення доменів з однаковим хешем favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Використовуйте відомий хеш favicon як точку відліку в Shodan або FOFA, щоб знайти інші доступні ззовні екземпляри тієї самої технології.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Ось як можна **обчислити хеш favicon** вебсайту (MMH3 для байтів favicon, закодованих у **base64** ):

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

Також можна масово отримувати хеші favicon за допомогою [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`), а потім використовувати їх як точку відліку в Shodan/Censys.

Розглядайте відбитки favicon як підказки та перевіряйте їх за супутніми ознаками.<sup>[[3]](#references)[[4]](#references)</sup>

- **Розглядайте хеш як індикатор, а не доказ**: MMH3 компактний; можливі колізії, повторне використання іконок і навмисне підроблення.
- **Перевіряйте не лише** `/favicon.ico`: оглядайте шляхи до фреймворків і збірок, файли маніфестів, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, вбудовані URL-адреси даних і теги HTML `<link rel="icon">`.
- **Статичні ресурси можуть залишатися доступними за наявності засобів контролю WAF/SSO/IdP**: запитуйте іконку безпосередньо й перевіряйте `ETag`, `Last-Modified`, перенаправлення та заголовки кешу.
- **Перевіряйте збіги за супутніми ознаками**: порівнюйте заголовок сторінки, хеш HTML/тіла відповіді, заголовки, суб’єкти/SAN сертифіката TLS, компоненти продукту та відкриті порти.
- **Групуйте за хешем HTML/тіла відповіді**: однаковий шаблон підсилює достовірність відбитка; різні шаблони можуть свідчити про типову або спільну іконку.
- **Якщо хеш трапляється в різних сигнатурах, на портах і в продуктах, розглядайте це як можливу ознаку honeypot або заповнювача.**
- **Для неоднозначних цілей порівнюйте реальну сторінку з неіснуючим шляхом** , наприклад `/_favicon_probe_<8-hex>`; однакові відповіді хостингу чи сторінки-заглушки можуть пояснювати спільну іконку.
- **Починайте первинне сортування з правил виявлення Nuclei або загальнодоступних наборів даних** , які пов’язують хеші favicon із продуктами та CPE.
- **Пам’ятайте про прогалину в охопленні, зумовлену орієнтацією на IP-адреси**: ресурси за CDN, маршрутизація SNI, anycast і поверхні, доступні лише за доменом, можуть бути відсутні в наборах даних на кшталт Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Авторське право / унікальний рядок**

Шукайте на вебсторінках **рядки, які можуть бути спільними для різних вебсайтів тієї самої організації**. **Рядок авторського права** може бути вдалим прикладом. Потім шукайте цей рядок у **Google**, в інших **браузерах** або навіть у **Shodan**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Час CRT**

Поширеною практикою є налаштування завдання cron, наприклад

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

щоб поновлювати всі сертифікати на сервері одночасно. Зіставлення часових позначок сертифікатів або позицій у журналах Certificate Transparency може виявити пов’язані домени.<sup>[[6]](#references)</sup>

Також використовуйте безпосередньо журнали **Certificate Transparency** :

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Інформація DMARC пошти

Ви можете скористатися вебсайтом, наприклад [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com), або інструментом, наприклад [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains), щоб знайти **домени та піддомени, які мають спільну інформацію DMARC**.\
Ще один корисний сервіс — [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Пасивне перехоплення**

Забутий запис A може стати доступним, коли хмарний провайдер повторно призначить IP-адресу. У згаданому дослідженні описано опортуністичний підхід: створення екземпляра та зіставлення його адреси з даними пасивного DNS; перевіряйте сценарії перехоплення лише в межах дозволеного обсягу.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Інші способи**

Повторюйте відповідні кроки пошуку щоразу, коли знаходите новий домен: кожен результат може виявити додаткові імена в сертифікатах, зв’язки пасивного DNS, збіги фавіконів та ідентифікатори організацій, яких не було видно з початкової цілі.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Оскільки вам уже відома назва організації, якій належить діапазон IP-адрес, можна шукати ці дані в Shodan за допомогою запиту: `org:"Tesla, Inc."` Перевірте знайдені вузли на наявність нових неочікуваних доменів у сертифікаті TLS.

Можна переглянути **сертифікат TLS** головної вебсторінки, дізнатися **назву організації** , а потім шукати цю назву в **сертифікатах TLS** усіх вебсторінок, відомих **Shodan** , за фільтром: `ssl:"Tesla Motors"` або скористатися таким інструментом, як [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)— це інструмент для пошуку **пов’язаних доменів** і **піддоменів** основного домену — неймовірно корисна річ.

**Пасивний DNS / історичні дані DNS**

Дані пасивного DNS чудово допомагають знаходити **старі й забуті записи** , які досі розв’язуються або які можна перехопити. Перегляньте:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Пошук уразливостей**

Перевірте, чи можливе [перехоплення домену](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Можливо, якась компанія **користується певним доменом** , але **втратила право власності** на нього. Просто зареєструйте його (якщо це недорого) і повідомте компанію.

Якщо ви знайдете **домен з IP-адресою, відмінною** від тих, які вже виявили під час пошуку активів, слід виконати **базове сканування на вразливості** (за допомогою Nessus або OpenVAS) і провести [**сканування портів**](../pentesting-network/index.html#discovering-hosts-from-the-outside) за допомогою **nmap/masscan/shodan**. Залежно від запущених служб у **цій книзі ви знайдете кілька прийомів для їхньої «атаки»**.\
_Зверніть увагу: іноді домен розміщено на IP-адресі, яка не контролюється клієнтом і тому не входить до дозволеного обсягу робіт. Будьте обережні._

## <span class="translation-source-anchor" id="subdomains"></span>Піддомени

> Ми знаємо всі компанії в межах дозволеного обсягу робіт, усі активи кожної компанії та всі домени, пов’язані з цими компаніями.

Час знайти всі можливі субдомени кожного знайденого домену.

> [!TIP]
> Зверніть увагу, що деякі інструменти й методи пошуку доменів також можуть допомогти знайти субдомени

### **DNS**

Спробуймо отримати **субдомени** із записів **DNS** . Також варто перевірити можливість **передавання зони** (якщо вона вразлива, про це слід повідомити).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Щоб знайти API та платформи, що охоплюють інфраструктуру, репутацію, записи про витоки даних і збагачення інформації поза межами пошуку субдоменів, дивіться [каталог API для розвідки та аналізу кіберзагроз](reconnaissance-and-threat-intelligence-apis.md).

Найшвидший спосіб отримати багато субдоменів — шукати їх у зовнішніх джерелах. Найчастіше використовують такі **інструменти** (для кращих результатів налаштуйте ключі API):


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

Є й **інші цікаві інструменти/API** , які, хоч і не спеціалізуються безпосередньо на пошуку субдоменів, можуть стати в пригоді, зокрема:

- [**IP.THC.ORG**](https://ip.thc.org) — безплатний API

```bash
curl https://ip.thc.org/tesla.com
```

- [**Безкоштовний API AnubisDB**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) — безплатний API

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau)**:** отримує відомі URL-адреси для будь-якого домену з AlienVault Open Threat Exchange, Wayback Machine і Common Crawl.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **і** [**subscraper**](https://github.com/Cillian-Collins/subscraper): шукають в інтернеті файли JS і витягують із них субдомени.

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Пошуковик піддоменів Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) пропонує обмежений безкоштовний доступ до API для отримання актуальних даних DNS і субдоменів; для доступу до історичних даних DNS/IP потрібен платний тариф.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Цей проєкт безкоштовно надає **всі субдомени, пов’язані з програмами пошуку помилок за винагороду**. Отримати ці дані можна також за допомогою [chaospy](https://github.com/Moaaz-0x/chaospy) або навіть отримати перелік цілей, який використовує цей проєкт: [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

**Порівняння** багатьох із цих інструментів можна знайти тут: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Перебір DNS**

Спробуймо знайти нові **субдомени** , перебираючи DNS-сервери за можливими назвами субдоменів.

Для цього знадобляться **поширені словники субдоменів, наприклад**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

А також IP-адреси надійних DNS-резолверів. Щоб створити список надійних DNS-резолверів, можна завантажити резолвери звідси: [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) і відфільтрувати їх за допомогою [**dnsvalidator**](https://github.com/vortexau/dnsvalidator). Або можна скористатися: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Найрекомендованіші інструменти для перебору DNS:

- [**massdns**](https://github.com/blechschmidt/massdns): це був перший інструмент для ефективного перебору DNS. Він дуже швидкий, але схильний давати хибнопозитивні результати.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): здається, він використовує лише один резолвер.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) — це написана мовою Go обгортка для `massdns`, яка дає змогу знаходити дійсні субдомени активним перебором, а також виконувати пошук субдоменів з обробкою wildcard-записів і зручною підтримкою введення та виведення даних.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): також використовує `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) використовує asyncio для асинхронного перебору доменних імен.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Другий раунд перебору DNS

Знайшовши субдомени за допомогою відкритих джерел і перебору, можна створити варіанти знайдених субдоменів, щоб спробувати знайти ще більше. Для цього стануть у пригоді кілька інструментів:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** генерує перестановки на основі доменів і субдоменів.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): генерує перестановки на основі доменів і субдоменів.
  - **Словник** перестановок goaltdns можна знайти [**тут**](https://github.com/subfinder/goaltdns/blob/master/words.txt).

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Створює перестановки на основі доменів і піддоменів. Якщо файл із перестановками не вказано, gotator використовуватиме власний.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Окрім створення перестановок піддоменів, програма також може спробувати їх розв’язати (але для цього краще використовувати згадані вище інструменти).
  - Список слів **перестановок** для altdns можна знайти [**тут**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Ще один інструмент для створення перестановок, мутацій і модифікацій піддоменів. Він перебирає отримані варіанти методом грубої сили (підтримки DNS wild card немає).
  - Список слів перестановок для dmut можна знайти [**тут**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** На основі домену **генерує нові потенційні назви піддоменів** за заданими шаблонами, щоб спробувати виявити більше піддоменів.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Розумна генерація перестановок

- [**regulator**](https://github.com/cramppet/regulator): Вивчає шаблони, подібні до регулярних виразів, на основі виявлених піддоменів і генерує кандидатні назви для розв’язання.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ — це фазер для перебору піддоменів методом грубої сили, доповнений надзвичайно простим, але ефективним алгоритмом, що керується DNS-відповідями. Він використовує наданий набір вхідних даних, наприклад спеціально підібраний список слів або історичні записи DNS/TLS, щоб точно синтезувати більше відповідних доменних імен і циклічно розширювати їх на основі інформації, зібраної під час сканування DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Робочий процес виявлення піддоменів**

Приклади робочих процесів Trickest поєднують OSINT, перебір DNS методом грубої сили та етапи створення перестановок для повторюваного переліку піддоменів.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / віртуальні хости**

Якщо ви знайшли IP-адресу, на якій розміщено **одну чи кілька вебсторінок** , що належать піддоменам, можна спробувати **знайти інші піддомени з вебсайтами на цій IP-адресі** : пошукати домени, пов’язані з цією IP-адресою, у **джерелах OSINT** або **перебрати методом грубої сили доменні імена VHost на цій IP-адресі**.

#### OSINT

Знайти деякі **VHost на IP-адресах можна за допомогою** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **або інших API**.

**Перебір методом грубої сили**

Якщо ви підозрюєте, що вебсервер може приховувати піддомен, спробуйте перебрати можливі варіанти методом грубої сили:

Для віртуальних хостів на основі імені підставляйте різні значення в заголовок `Host` і використовуйте автокалібрування ffuf, щоб відфільтрувати стандартну відповідь.<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> За допомогою цього методу ви навіть можете отримати доступ до внутрішніх/прихованих кінцевих точок.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Перебір CORS методом грубої сили**

Іноді трапляються сторінки, які повертають заголовок _**Access-Control-Allow-Origin**_ лише тоді, коли в заголовку _**Origin**_ вказано дійсний домен або піддомен. У таких випадках можна скористатися цією особливістю, щоб **виявити** нові **піддомени**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Перебір бакетів методом грубої сили**

Шукаючи **субдомени** , звертайте увагу, чи не **вказують** вони на якийсь тип **сховища**, і в такому разі [**перевірте дозволи**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Крім того, оскільки на цьому етапі ви знатимете всі домени в межах області тестування, спробуйте [**перебором підібрати можливі назви сховищ і перевірити дозволи**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Моніторинг**

Ви можете **відстежувати** створення **нових субдоменів** домену за допомогою журналів **Certificate Transparency** , які перевіряє [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Пошук уразливостей**

Перевірте, чи можливе [**перехоплення субдоменів**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Якщо **субдомен** вказує на **сховище S3**, [**перевірте дозволи**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Якщо ви знайдете будь-який **субдомен з IP-адресою, що відрізняється** від тих, які вже виявили під час пошуку активів, слід виконати **базове сканування на вразливості** (за допомогою Nessus або OpenVAS) і [**сканування портів**](../pentesting-network/index.html#discovering-hosts-from-the-outside) за допомогою **nmap/masscan/shodan**. Залежно від запущених служб у **цій книзі ви знайдете кілька прийомів для їхньої «атаки»**.\
_Зверніть увагу: іноді субдомен розміщено на IP-адресі, яка не контролюється клієнтом і тому не входить до області тестування. Будьте обережні._

## <span class="translation-source-anchor" id="ips"></span>IP-адреси

На початкових етапах ви могли **знайти діапазони IP-адрес, домени та субдомени**.\
Тепер час **зібрати всі IP-адреси з цих діапазонів** , а також IP-адреси **доменів/субдоменів (через DNS-запити).**

За допомогою таких сервісів можна також знайти **IP-адреси, які раніше використовувалися доменами та субдоменами**. Ці IP-адреси все ще можуть належати клієнту (і допомогти виявити [**способи обходу Cloudflare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md))

- [**SecurityTrails**](https://securitytrails.com/) (для доступу до історичних даних DNS/IP потрібен платний тариф)

За допомогою інструмента [**hakip2host**](https://github.com/hakluke/hakip2host) або онлайн-сервісу зворотного пошуку за IP, наприклад [**NetAPI**](https://netapi.com/lookup-ip/), можна також перевірити, які домени вказують на певну IP-адресу.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Пошук уразливостей**

**Проскануйте всі IP-адреси, що не належать CDN** (оскільки там навряд чи знайдеться щось цікаве). Серед виявлених запущених служб ви можете **знайти вразливості**.

**Знайдіть** [**посібник**](../pentesting-network/index.html) **зі сканування хостів.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Пошук вебсерверів

> Ми знайшли всі компанії та їхні активи й знаємо діапазони IP-адрес, домени та субдомени в межах області тестування. Час шукати вебсервери.

На попередніх етапах ви, ймовірно, вже **провели розвідку виявлених IP-адрес і доменів**, тож, можливо, **вже знайшли всі потенційні вебсервери**. Якщо ні, зараз розглянемо кілька **швидких способів пошуку вебсерверів** у межах області тестування.

Зверніть увагу: це буде **орієнтовано на виявлення вебзастосунків**, тому також слід **перевірити вразливості** та виконати **сканування портів** (**якщо це дозволено** межами оцінювання).

**Швидкий спосіб** виявити **відкриті порти** , пов’язані з **веб** -серверами, за допомогою [**masscan** можна знайти тут](../pentesting-network/index.html#http-port-discovery).\
Ще один зручний інструмент для пошуку вебсерверів — [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) та [**httpx**](https://github.com/projectdiscovery/httpx). Достатньо передати список доменів, і інструмент спробує підключитися до портів 80 (http) і 443 (https). Крім того, можна вказати перевірку інших портів:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Знімки екрана**

Тепер, коли ви виявили **усі вебсервери** в межах оцінювання (серед **IP-адрес** компанії, а також усіх її **доменів** і **піддоменів**), ви, мабуть, **не знаєте, з чого почати**. Тож спростімо завдання й почнімо просто зі створення знімків екрана всіх серверів. Просто **поглянувши** на **головну сторінку** , можна знайти **дивні** кінцеві точки, які з більшою **ймовірністю** можуть бути **вразливими**.

Щоб реалізувати цю ідею, можна скористатися [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) або [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Крім того, можна скористатися [**eyeballer**](https://github.com/BishopFox/eyeballer), щоб проаналізувати всі **знімки екрана** та визначити, **на яких із них, імовірно, є вразливості**, а на яких — ні.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Ресурси у публічних хмарах

Щоб знайти потенційні хмарні ресурси, що належать компанії, **почніть зі списку ключових слів, які дають змогу її ідентифікувати**. Наприклад, для криптовалютної компанії можна використати такі слова: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Також знадобляться списки **поширених слів, які використовують у назвах бакетів**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Потім на основі цих слів слід згенерувати **перестановки** (докладніше див. [**Другий раунд перебору DNS**](#second-dns-bruteforce-round)).

Для отриманих списків слів можна скористатися такими інструментами, як [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **або** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Пам’ятайте, що під час пошуку хмарних ресурсів варто **шукати не лише бакети AWS**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Пошук уразливостей**

Якщо ви знайдете щось на кшталт **відкритих бакетів або хмарних функцій, доступних ззовні** , вам слід **отримати до них доступ** і спробувати з’ясувати, що вони пропонують і чи можна ними зловживати.

## <span class="translation-source-anchor" id="emails"></span>Електронні адреси

Маючи в межах скоупу **домени** та **субдомени** , ви вже маєте все, що **потрібно для пошуку електронних адрес**. Ось **API** та **інструменти** , які найкраще допомогли мені знайти електронні адреси компанії:

- [**theHarvester**](https://github.com/laramies/theHarvester) — з API
- API [**https://hunter.io/**](https://hunter.io/) (безплатна версія)
- API [**https://app.snov.io/**](https://app.snov.io/) (безплатна версія)
- API [**https://minelead.io/**](https://minelead.io/) (безплатна версія)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Пошук уразливостей**

Електронні адреси згодом стануть у пригоді для **перебору вебоблікових записів і служб автентифікації** (наприклад, SSH). Крім того, вони потрібні для **фішингових атак**. Ба більше, ці API нададуть вам ще більше **інформації про людину** , якій належить адреса, що стане в пригоді для фішингової кампанії.

## <span class="translation-source-anchor" id="credential-leaks"></span>Витоки облікових даних

Маючи **домени,** **субдомени** та **електронні адреси** , можна почати шукати облікові дані, що належать до цих адрес і витекли раніше:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Пошук уразливостей**

Якщо знайдете **дійсні викрадені** облікові дані, це буде легка здобич.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Витоки секретів

Витоки облікових даних пов’язані зі зламами компаній, під час яких **конфіденційну інформацію викрали й продали**. Однак компанії можуть постраждати й від **інших витоків** , інформація про які не міститься в цих базах даних:

### <span class="translation-source-anchor" id="github-leaks"></span>Витоки з GitHub

Облікові дані та API можуть потрапити у витоки з **публічних репозиторіїв** **компанії** або **користувачів** , які працюють у цій компанії та користуються GitHub.\
За допомогою **інструмента** [**Leakos**](https://github.com/carlospolop/Leakos) можна **завантажити** усі **публічні репозиторії** **організації** та її **розробників** і запустити [**gitleaks**](https://github.com/gitleaks/gitleaks) для їх автоматичної перевірки.

**Leakos** також можна використовувати, щоб запускати **gitleaks** для пошуку секретів у всьому **тексті** , переданому через **URL-адреси** , оскільки іноді **вебсторінки також містять секрети**.

#### <span class="translation-source-anchor" id="github-dorks"></span>Дорки GitHub

Перегляньте [сторінку з дорками та витоками GitHub](github-leaked-secrets.md), щоб знайти відповідні **дорки GitHub** для пошуку в організації.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Витоки з Paste-сервісів

Іноді зловмисники або просто працівники **публікують вміст компанії на сайтах для обміну текстом**. Там може міститися або не міститися **конфіденційна інформація**, але шукати її дуже цікаво.\
За допомогою інструмента [**Pastos**](https://github.com/carlospolop/Pastos) можна одночасно шукати на понад 80 таких сайтах.

### <span class="translation-source-anchor" id="google-dorks"></span>Пошукові запити Google

Старі, але перевірені Google dorks завжди допомагають знаходити **оприлюднену інформацію, якої там не мало б бути**. Єдина проблема в тому, що [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) містить кілька **тисяч** можливих запитів, які неможливо виконати вручну. Тож можна вибрати 10 улюблених запитів або скористатися **таким інструментом, як** [**Gorks**](https://github.com/carlospolop/Gorks), **щоб виконати їх усі**.

_Зауважте, що інструменти, які намагаються виконати всі запити з бази даних через звичайний браузер Google, працюватимуть нескінченно, оскільки Google дуже швидко вас заблокує._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Пошук уразливостей**

Якщо ви знайдете **дійсні викрадені** облікові дані чи токени API, це буде дуже легка перемога.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Уразливості у відкритому коді

Якщо ви виявили, що компанія має **код із відкритим вихідним кодом** , ви можете його **проаналізувати** та пошукати в ньому **уразливості** .

**Залежно від мови програмування** , можна скористатися різними **інструментами** ; див. список [інструментів для аналізу вихідного коду](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Є також безкоштовні сервіси, які дають змогу **сканувати загальнодоступні репозиторії**, наприклад:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Методологія вебпентестингу**](../../network-services-pentesting/pentesting-web/index.html)

**Більшість уразливостей** , які знаходять мисливці за багами, містяться у **вебзастосунках**, тому на цьому етапі я хотів би розповісти про **методологію тестування вебзастосунків**, і ви можете [**знайти цю інформацію тут**](../../network-services-pentesting/pentesting-web/index.html).

Також хочу окремо згадати розділ [**Інструменти з відкритим кодом для автоматичного сканування вебзастосунків**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), адже, хоча не варто очікувати, що вони виявлять дуже критичні вразливості, їх зручно впроваджувати в **робочі процеси для отримання початкової інформації про вебзастосунок.**

## <span class="translation-source-anchor" id="recapitulation"></span>Підсумок

> Вітаю! На цьому етапі ви вже виконали **всю базову розвідку**. Так, вона базова, адже можна провести ще багато розвідки (пізніше розглянемо більше хитрощів).

Отже, ви вже:

1. Знайшли всі **компанії** у межах визначеної області
2. Знайдіть усі **активи** , що належать компаніям (і виконайте сканування на вразливості, якщо це входить до обсягу робіт)
3. Знайдіть усі **домени** , що належать компаніям
4. Знайдіть усі **субдомени** цих доменів (чи можна перехопити якийсь субдомен?)
5. Знайдіть усі **IP-адреси** (як CDN, так і **не CDN**) у межах обсягу робіт.
6. Знайдіть усі **вебсервери** та зробіть їхні **знімки екрана** (чи є щось дивне, що варто дослідити глибше?)
7. Знайдіть усі **потенційні активи загальнодоступної хмарної інфраструктури** , що належать компанії.
8. **Електронні адреси**, **витоки облікових даних** і **витоки секретів** , що можуть дати вам **велику перевагу з мінімальними зусиллями**.
9. **Проведіть пентест усіх знайдених вебсайтів**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Інструменти для повної автоматизованої розвідки**

Існує кілька інструментів, які виконують частину запропонованих дій у межах заданого обсягу робіт.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) — трохи застарілий і не оновлюється



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Jason Haddix — Методологія мисливця за багами v4.0: розвідка](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf — HTB: Guardian](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) — Про фавікони: від значків браузера до аналізу поверхні атаки](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) — Використання favicon.ico для пошуку багів, OSINT та іншого](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov — Виявлення доменів за допомогою атаки на часову кореляцію в журналах Certificate Transparency](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) — Пасивне перехоплення: викриття (та відтворення) дорогої кампанії з перехоплення субдоменів](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet — Regulator: унікальний метод переліку субдоменів](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop — Повний процес пошуку субдоменів, частина 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop — Повний автоматизований процес брутфорсу для пошуку субдоменів за допомогою Trickest, частина 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter — знімок екрана з результатами favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
