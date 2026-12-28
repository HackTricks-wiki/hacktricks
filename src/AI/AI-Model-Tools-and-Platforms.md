# <span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>Алати и платформе за AI моделе

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Покретање и обучавање модела локално

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Transformers biblioteka kompanije Hugging Face**](https://github.com/huggingface/transformers)

Hugging Face Transformers је библиотека отвореног кода за учитавање, обучавање и послуживање унапред обучених модела за задатке обраде текста, вида, звука, видеа и мултимодалне задатке. Модели и скупови података се засебно хостују на Hugging Face Hub-у.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain је оквир за изградњу апликација и агената заснованих на моделима, који обухвата састављање упита, управљање историјом разговора и стањем, алате, проналажење података и интеграције са моделима, API-јима и базама података.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Тестирање поновног оживљавања серијализованих објеката у LangChain-у

Када апликација прихвата **структурирани** кориснички унос или излаз модела, проверите да ли угнежђени речници опстају у `metadata`, `additional_kwargs`, `response_metadata`, сачуваној историји ћаскања или току извршавања. LangChain користи речнике означене са `lc` као серијализоване објекте. У погођеним кружним конверзијама `dumps()`/`dumpd()` → `load()`/`loads()`, речник под контролом нападача могао би да се поново оживи као објекат оквира уместо да остане податак. И директно учитавање непоузданог манифеста је опасно; обичан стринг који се никада не рашчлањује као речник не испуњава овај предуслов.<sup>[[10]](#references)[[11]](#references)</sup>

За овлашћено тестирање, пошаљите безопасни канаринац обликован као конструктор **као угнежђени JSON објекат**, а не као стринг, и проверите да ли наредна историја или ток садрже објекат `AIMessage` уместо изворног речника:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Проверите `RunnableWithMessageHistory`, `astream_log()` и `astream_events(version="v1")` ако се заиста користе. Успешно поновно оживљавање објекта може да затрује каснију историју ћаскања; шири спискови дозвољених објеката могу да инстанцирају друге поуздане класе чији конструктори имају споредне ефекте. Немојте ово поистовећивати са неограниченим извршавањем pickle-а. Првобитни пропуст у escaping-у исправљен је у верзијама `langchain-core` 0.3.81/1.2.5, а каснија исправка широког списка дозвољених објеката и ознака тајни уведена је у верзијама 0.3.85/1.3.3. За непоуздане манифесте користите актуелно издање и ограничите `allowed_objects` на класе порука или изричито безбедну листу, уз `secrets_from_env=False`.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> За [мапирање граница поверења агента](AI-Agent-Security-Methodology.md), разликујте ово од [RCE-а при учитавању датотека модела](AI-Models-RCE.md).

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT нуди читљиве имплементације и токове рада преко командне линије за претходно обучавање, дообучавање, евалуацију и примену подржаних језичких модела.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Опис:**\
LitServe је Lightning AI оквир за послуживање модела, намењен излагању API-ја за инференцију, са могућностима груписања захтева, стримовања, убрзања и скалирања.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl је оквир отвореног кода за дообучавање и посттренинг, којим се управља путем YAML конфигурације. Подржава технике као што су потпуно дообучавање, LoRA/QLoRA, оптимизација преференција и обучавање на више GPU-ова; сам по себи није платформа за примену у облаку.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="try-models-online"></span>Испробајте моделе на мрежи

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** је водећа платформа и заједница за машинско учење, посебно позната по свом раду у области обраде природног језика (NLP). Пружа алате, библиотеке и ресурсе који олакшавају развој, дељење и примену модела машинског учења.\
Hub нуди неколико релевантних одељака:<sup>[[6]](#references)</sup>

* **Модели**: Обимно складиште **унапред обучених модела машинског учења** у којем корисници могу да прегледају, преузимају и интегришу моделе за различите задатке као што су генерисање текста, превођење, препознавање слика и друго.
* **Скупови података:** Свеобухватна **колекција скупова података** који се користе за обучавање и евалуацију модела. Омогућава лак приступ разноврсним изворима података, па корисници могу да пронађу и користе податке за своје конкретне пројекте машинског учења.
* **Spaces:** Платформа за хостовање и дељење **интерактивних апликација машинског учења** и демонстрација. Омогућава програмерима да **представе** своје моделе у раду, креирају интерфејсе једноставне за коришћење и сарађују са другима делећи демонстрације уживо.

#### <span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Прегледајте јавне евиденције извршавања у Space-у

Код репозиторијума јавног Space-а може да открије које уносе и променљиве окружења његова апликација бележи. Током овлашћене процене, прегледајте ток евиденције **покретања** као засебну површину, независно од корисничког интерфејса апликације. Hugging Face документује SSE крајњу тачку за евиденције Space-а; истраживање је показало да су евиденције јавних Space-ова могле да читају и други корисници Hub-а и да су понекад садржале API кључеве, корисничке упите или приступни токен за Dev Mode забележен у URL-у захтева. Токен у евиденцији је важан само ако одговарајући привилеговани режим остаје омогућен и ако је токен још увек важећи.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Користите токен за свој овлашћени Hub налог; ово **није** захтев за тајном власника Space-а. Одговор је SSE ток (`data:` линије). Упоредите откривене вредности са кодом Space-а и тренутним окружењем извршавања, уместо да претпостављате да назив променљиве доказује да је њена вредност процурила. За [самостално хостовану Gradio или model-runner крајњу тачку](AI-Exposed-Self-Hosted-AI-Services.md), уместо тога пратите ту страницу.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **и** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** је складиште и библиотека поново употребљивих обучених компоненти модела, нарочито модула који се користе преко TensorFlow/Keras-а. **Kaggle** засебно нуди бележнице, скупове података, такмичења и моделе.<sup>[[7]](#references)[[9]](#references)</sup>

* **Модули:** Обимна колекција унапред обучених модела и компоненти модела у којој корисници могу да прегледају, преузимају и интегришу модуле за задатке као што су класификација слика, уграђивање текста и друго.
* **Туторијали:** Водичи и примери корак по корак који помажу корисницима да примене и фино подесе моделе користећи TensorFlow Hub.
* **Документација:** Свеобухватни водичи и референце за API који програмерима помажу да ефикасно користе ресурсе репозиторијума.

## [**Replicate**](https://replicate.com/home)

**Replicate** је хостована платформа за покретање упакованих модела машинског учења преко веб интерфејса или API-ја.<sup>[[8]](#references)</sup>

* **Модели:** Репозиторијум модела машинског учења које је допринела заједница, где корисници могу да прегледају, испробају и интегришу моделе у своје апликације уз минималан напор.
* **Приступ API-ју:** API-ји за позивање модела из апликација без управљања основном инфраструктуром за инференцију.

## <span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Ojačavanje bezbednosti samostalno hostovanog zaključivanja

Za primenu lokalnog servera modela pogledajte [ojačavanje bezbednosti samostalno hostovanog LLM zaključivanja](AI-Self-Hosted-LLM-Inference-Hardening.md) za liste dozvoljenih krajnjih tačaka, kontejnere bez root privilegija sa UNIX utičnicama, dozvole za GPU uređaje i izolaciju pomoću LSM-a.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Napadi na izložene samostalno hostovane AI usluge

Za crno-kutijsku identifikaciju i testiranje samostalno hostovanih izvršnih okruženja modela, alata za izradu agenata, korisničkih interfejsa za ML demonstracije, računarskih klastera i vektorskih baza podataka pogledajte [Izložene samostalno hostovane AI usluge](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Transformeri kompanije Hugging Face](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Dokumentacija za Hugging Face Hub](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Dokumentacija za Replicate](https://replicate.com/docs)
- [9] [Dokumentacija za Kaggle](https://www.kaggle.com/docs)
- [10] [Bezbednosno upozorenje za LangChain o ubacivanju pri serijalizaciji](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [Bezbednosno upozorenje za LangChain o nesigurnom ponovnom kreiranju objekata](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [LangChain API za učitavanje i model pretnji](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [API za evidenciju zapisnika Hugging Face Spaces](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Tvoj Space je moja zona: bezbednosni rizici AI aplikacija na čvorištima modela](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
