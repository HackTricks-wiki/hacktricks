# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Гомографічні атаки та атаки з використанням гліфів-двійників у фішингу

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Огляд

Атака з використанням гомографів (також відома як атака з використанням гліфів-двійників) використовує те, що багато **кодових точок Unicode з нелатинських писемностей візуально ідентичні символам ASCII або дуже схожі на них**. Замінюючи один чи кілька латинських символів на схожі на них відповідники, зловмисник може створити:

* Відображувані імена, теми або текст повідомлень, які на перший погляд здаються легітимними, але обходять виявлення за ключовими словами.
* Домени, піддомени або шляхи URL, які змушують жертв повірити, що вони відвідують надійний сайт.<sup>[[1]](#references)</sup>

Оскільки кожен гліф внутрішньо визначається своєю **кодовою точкою Unicode**, однієї підміненої літери достатньо, щоб обійти наївне порівняння рядків (наприклад, `"Παypal.com"` і `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>Типова схема фішингової атаки

1. **Створення тексту повідомлення** — заміна окремих латинських літер у назві бренду або ключовому слові, яке зловмисник видає за справжнє, на візуально нерозрізнювані символи з іншої писемності (грецької, кириличної, вірменської, черокі тощо).
2. **Реєстрація допоміжної інфраструктури** — за потреби реєстрація домену з гліфами-двійниками й отримання сертифіката TLS (більшість центрів сертифікації не перевіряє візуальну схожість).
3. **Надсилання електронного листа або SMS** — повідомлення містить гліфи-двійники в одному чи кількох із таких місць:
   * Відображуване ім’я відправника (наприклад, `Ηеlрdеѕk`)
   * Рядок теми (`Urgеnt Аctіon Rеquіrеd`)
   * Текст гіперпосилання або повне доменне ім’я
4. **Ланцюжок перенаправлень** — жертва переходить через на перший погляд нешкідливі вебсайти або скорочувачі URL, перш ніж потрапити на шкідливий хост, який викрадає облікові дані або доставляє шкідливе ПЗ.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>Домени, схожі на роздільники

Візуальний роздільник може створити враження, що **піддомен** , який контролює зловмисник, — це довірений хост, за яким іде шлях. У деяких шрифтах хіраґана `ん` (U+3093) нагадує `/n` або `/~`. На відміну від `/`, цей символ залишається частиною мітки DNS. Через це ліва частина імені хоста може здаватися шляхом у межах довіреного домену, хоча фактичний реєстрований домен розташований праворуч.<sup>[[7]](#references)</sup>

Для авторизованого тестування фішингу розмістіть довірене ім’я хоста та уявний шлях **перед** доменом, який ви контролюєте. Приклад `https://login.example.comんverify.attacker.invalid/` може виглядати як шлях у межах `login.example.com`, але `attacker.invalid` — це заповнювач реєстрованого домену. Налаштуйте DNS і TLS для повного імені хоста, а потім перевірте посилання в цільовому поштовому клієнті та браузері: правила відображення IDN можуть показувати мітку в кодуванні `xn--` замість Unicode.<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

Уявний сегмент `verify` **не** входить до `parts.path`; він є частиною імені хоста. Докладніше про налаштування кампанії див. у розділі [Методологія фішингу](./), а про моніторинг доменів-двійників — у розділі [Виявлення фішингу](detecting-phising.md).

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Діапазони Unicode, які часто використовують зловмисники

Нижче наведено приклади блоків Unicode, що містять символи, які часто використовують для створення схожих на вигляд символів з різних писемностей.<sup>[[2]](#references)[[3]](#references)</sup>

| Скрипт | Діапазон | Приклад гліфа | Схожий на |
|--------|-------|---------------|------------|
| Грецька  | U+0370-03FF | `Η` (U+0397) | Латинська `H` |
| Грецька  | U+0370-03FF | `ρ` (U+03C1) | Латинська `p` |
| Кирилиця | U+0400-04FF | `а` (U+0430) | Латинська `a` |
| Кирилиця | U+0400-04FF | `е` (U+0435) | Латинська `e` |
| Вірменська | U+0530-058F | `օ` (U+0585) | Латинська `o` |
| Черокі | U+13A0-13FF | `Ꭲ` (U+13A2) | Латинська `T` |

> Порада: скористайтеся таблицями кодів Unicode, щоб знайти блоки та кодові точки.

## <span class="translation-source-anchor" id="detection-techniques"></span>Методи виявлення

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Перевірка змішаних систем письма

Фішингові листи, націлені на англомовну організацію, рідко мають змішувати символи з кількох систем письма. Простий, але ефективний евристичний підхід:

1. Переберіть кожен символ перевірюваного рядка.
2. Визначте назву писемності або блоку Unicode для кодової точки.
3. Підніміть сповіщення, якщо присутня більш ніж одна писемність **або** якщо там, де це не очікується (відображуване ім’я, домен, тема, URL тощо), з’являються неписемності на основі латиниці.<sup>[[3]](#references)</sup>

Приклад реалізації на Python:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Нормалізація Punycode (домени)

Інтернаціоналізовані доменні імена (IDN) мають форму Unicode і сумісну з ASCII форму **Punycode** з префіксом `xn--`. Перш ніж додавати імена хостів до списку дозволених або порівнювати їх, перетворюйте їх у формат IDNA/Punycode, зберігаючи форму Unicode для відображення.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Словники гомогліфів / алгоритми

Такі інструменти, як **dnstwist** (`--fuzzers homoglyph`) або **urlcrazy** , можуть перераховувати візуально схожі варіанти доменів і корисні для завчасного вжиття заходів щодо їх блокування та моніторингу.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Запобігання та пом’якшення наслідків

* Застосовуйте суворі політики DMARC/DKIM/SPF — запобігайте підробленню листів із неавторизованих доменів.
* Реалізуйте описану вище логіку виявлення в **захищених поштових шлюзах** і сценаріях автоматизації **SIEM/XSOAR** .
* Позначайте або поміщайте в карантин повідомлення, у яких домен у відображуваному імені ≠ домен відправника.
* Навчайте користувачів: вставляйте підозрілий текст у перевірку Unicode, наведіть курсор на посилання та ніколи не довіряйте скорочувачам URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Приклади з реального світу

* Відображуване ім’я: `Сonfidеntiаl Ꭲiꮯkеt` (кириличні `С`, `е`, `а`; черокі `Ꭲ`; мала прописна латинська `ꮯ`).
* Ланцюжок доменів: `bestseoservices.com` ➜ каталог `/templates` муніципального сайту ➜ `kig.skyvaulyt.ru` ➜ підроблена сторінка входу Microsoft за адресою `mlcorsftpsswddprotcct.approaches.it.com`, захищена спеціальною CAPTCHA з одноразовим кодом.
* Імітація Spotify: відправник `Sρօtifս` із посиланням, прихованим за `redirects.ca`.

Ці приклади взято з дослідження Unit 42 (липень 2025 року). Вони показують, як зловживання омоформами поєднують із перенаправленням URL і обходом CAPTCHA, щоб уникнути автоматизованого аналізу.<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Ілюзія омоформ: не все є таким, яким здається](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Таблиці кодів символів Unicode](https://www.unicode.org/charts/)
- [3] [Технічний стандарт Unicode № 39: механізми безпеки Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist — механізм генерації варіантів доменів](https://github.com/elceef/dnstwist)
- [5] [URLCrazy — генератор помилок і варіантів написання доменів](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: інтернаціоналізовані доменні імена для застосунків (IDNA): визначення та структура документа](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [У нірку хіраґани: викриття нової хвилі схожих доменів](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Інтернаціоналізовані доменні імена (IDN) у Google Chrome](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
