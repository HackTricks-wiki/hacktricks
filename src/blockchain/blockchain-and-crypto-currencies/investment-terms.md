# <span class="translation-source-anchor" id="investment-terms"></span>Услови инвестирања

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="spot"></span>Спот

Спот трговање подразумева размену имовине уз тренутну испоруку. Лимитирани налог одређује количину и граничну цену; извршава се само када тржиште може да понуди ту цену или повољнију. Тржишни налог, насупрот томе, настоји да се брзо изврши по најбољим тренутно доступним ценама, али може доћи до клизања цене.<sup>[[4]](#references)</sup>

Стоп-лимит налог има стоп цену која активира лимитирани налог. Може да ограничи цену извршења, али не гарантује извршење ако се цена на тржишту помери преко лимита.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="futures"></span>Фјучерси

Фјучерс уговор је стандардизовани споразум о куповини или продаји одређене робе или финансијског инструмента на неки будући датум. На пример, две стране би могле да се договоре о цени од 70.000 долара за један биткоин, уз поравнање за шест месеци.<sup>[[1]](#references)</sup>

Ако је цена поравнања 80.000 долара, дуга позиција остварује добит, а кратка губитак у односу на уговорену цену од 70.000 долара. Ако је цена 60.000 долара, смер је обрнут. Стварним фјучерсима којима се тргује на берзи обично се свакодневно врши обрачун по тржишној вредности, а позиције се затварају или пребацују у нови уговор пре истека, па је ово поједностављен пример.<sup>[[2]](#references)</sup>

Произвођачи и потрошачи користе фјучерсе да би се заштитили од ценовног ризика; други учесници их користе ради остваривања добити или обезбеђивања ликвидности.<sup>[[1]](#references)</sup>

- **Дуга позиција** генерално доноси добит када цена уговора расте.
- **Кратка позиција** генерално доноси добит када цена уговора пада.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="hedging-with-futures"></span>Заштита од ризика фјучерсима

Ако менаџер фонда очекује пад вредности портфеља, могао би да заузме кратку позицију у фјучерс уговору на берзански индекс који је довољно корелисан са портфељем. Добит од кратке позиције као заштите може да надокнади део губитака портфеља; ризик основице значи да је надокнада ретко потпуна. Фјучерс на биткоин штити од изложености биткоину, а не аутоматски од изложености акцијском портфељу.

Ако заштићено тржиште падне, кратка фјучерс позиција може да донесе добит док вредност имовине у поседу опада. Ако тржиште порасте, вредност имовине у поседу може да порасте, док заштитна позиција губи вредност. Заштита умањује одређени ризик, уместо да гарантује добит.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="perpetual-futures"></span>Перпетуални фјучерси

Перпетуални уговори су деривати без утврђеног датума истека. Крипто платформе обично користе периодична плаћања финансирања како би цена уговора остала близу спот цене основне имовине; услови се разликују од платформе до платформе.<sup>[[3]](#references)</sup>

За тестове злоупотребе стопе финансирања у протоколима перпетуалних уговора на блокчејну погледајте [Искоришћавање стопе финансирања код перпетуалних уговора](perpetual-funding-rate-exploitation.md).

Добит и губитак се мењају како се мења цена по којој се позиција вреднује. Померање цене од 1% доводи до приближно 1% промене номиналне вредности позиције пре накнада и плаћања финансирања, али због левериџа та промена може представљати знатно већи проценат уплаћеног колатерала.

### <span class="translation-source-anchor" id="futures-with-leverage"></span>Фјучерси са левериџом

**Левериџ** омогућава трговцу да контролише позицију веће номиналне вредности уз мањи депозит марже. Губици нису увек ограничени на почетну маржу: ликвидација, ценовни јазови, накнаде и правила платформе могу довести до додатних губитака.<sup>[[3]](#references)</sup>

На пример, маржа од 100 долара уз левериџ 50x омогућава контролу позиције од 5.000 долара. Ако занемаримо накнаде, плаћања финансирања и механизме ликвидације, повољно кретање од 1% доноси добит од 50 долара (50% почетне марже), док неповољно кретање од 1% доноси губитак од 50 долара. Неповољно кретање од 2% одговара губитку од 100 долара, иако ће платформа обично ликвидирати позицију пре него што се потроши цела маржа.

Левериџ увећава и добитке и губитке и омогућава ликвидацију након релативно малог неповољног померања цене.

## <span class="translation-source-anchor" id="differences-between-futures-and-options"></span>Razlike između fjučersa i opcija

Kupac opcije stiče pravo, ali ne i obavezu, da je iskoristi u skladu sa uslovima ugovora. Izdavalac opcije ima odgovarajuću obavezu ako kupac iskoristi opciju. Kupac plaća izdavaocu premiju za to pravo.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-obligation-vs-right"></span>1. **Obaveza naspram prava:**

* **Fjučersi:** Kada kupujete ili prodajete fjučers ugovor, sklapate **obavezujući sporazum** o kupovini ili prodaji imovine po određenoj ceni na budući datum. I kupac i prodavac su **obavezni** da ispune ugovor po dospeću (osim ako se ugovor ne zatvori pre toga).
* **Opcije:** Kod opcija imate **pravo, ali ne i obavezu** da kupite (u slučaju **kupovne opcije**) ili prodate (u slučaju **prodajne opcije**) imovinu po određenoj ceni pre određenog datuma isteka ili na taj datum. **Kupac** ima mogućnost da realizuje opciju, dok je **prodavac** obavezan da izvrši transakciju ako kupac odluči da iskoristi opciju.

### <span class="translation-source-anchor" id="2-risk"></span>2. **Rizik:**

* **Fjučersi:** Obe strane mogu pretrpeti znatne gubitke. Da li je gubitak matematički neograničen zavisi od pozicije i osnovne imovine: kratka pozicija može imati teorijski neograničen gubitak, dok duga pozicija ne može izgubiti više od nominalne vrednosti ako vrednost osnovne imovine ne može pasti ispod nule.
* **Opcije:** Kupac koji ne izdaje drugu opciju uglavnom rizikuje iznos plaćene premije. Izdavalac nepokrivene kupovne opcije može se suočiti s teorijski neograničenim gubitkom; druge strategije izdavanja opcija imaju različite ograničene ili neograničene profile rizika.

### <span class="translation-source-anchor" id="3-cost"></span>3. **Trošak:**

* **Fjučersi:** Nema početnih troškova osim marže potrebne za držanje pozicije, jer su i kupac i prodavac obavezni da izvrše transakciju.
* **Opcije:** Kupac unapred plaća **premiju opcije** za pravo da iskoristi opciju. Ta premija je, u suštini, trošak opcije.

### <span class="translation-source-anchor" id="4-profit-potential"></span>4. **Potencijalna dobit:**

* **Fjučersi:** Dobit ili gubitak zasniva se na razlici između tržišne cene po dospeću i cene dogovorene u ugovoru.
* **Opcije:** Kupac ostvaruje dobit kada se tržište pomeri u povoljnom smeru za iznos veći od cene izvršenja uvećane za plaćenu premiju. Prodavac ostvaruje dobit zadržavanjem premije ako se opcija ne iskoristi.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [CFTC – Ekonomska svrha tržišta fjučersa](https://www.cftc.gov/LearnAndProtect/EducationCenter/economicpurpose)
- [2] [CFTC – Osnove tržišta fjučersa](https://www.cftc.gov/LearnAndProtect/EducationCenter/FuturesMarketBasics/index2.htm)
- [3] [CFTC – Razumevanje rizika trgovanja virtuelnim valutama](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/understand_risks_of_virtual_currency.html)
- [4] [CFTC rečnik pojmova – Opcija, premija i izvršenje](https://www.cftc.gov/LearnAndProtect/AdvisoriesAndArticles/CFTCGlossary/index.htm)

{{#include ../../banners/hacktricks-training.md}}
