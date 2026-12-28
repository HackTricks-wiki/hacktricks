# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>ШІ в кібербезпеці

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Основні алгоритми машинного навчання

Найкращий спосіб почати вивчати ШІ — зрозуміти, як працюють основні алгоритми машинного навчання. Це допоможе вам зрозуміти, як працює ШІ, як ним користуватися та як його атакувати:


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Підготовка даних моделі та оцінювання

Про розбиття наборів даних, класичні метрики й атаки на відповіді під час оцінювання на основі LLM див. [підготовка даних моделі та оцінювання](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Архітектура LLM

На наступній сторінці ви знайдете основи кожного компонента для створення простої LLM на основі трансформерів:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Інструменти та платформи для моделей

Щоб запускати, донавчати, розгортати або випробовувати моделі, скористайтеся [посібником з інструментів і платформ для моделей ШІ](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Безпека ШІ

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Межі довіри шлюзу LLM

Про безпеку шлюзів див.:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Методологія безпеки агентів ШІ

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Фреймворки оцінювання ризиків ШІ

Два корисні фреймворки для початкового оцінювання ризиків систем ШІ — це OWASP Machine Learning Security Top 10 і Secure AI Framework (SAIF) від Google. Вони доповнюють один одного, але не є вичерпним переліком фреймворків оцінювання ризиків ШІ.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Атаки на основі інтерпретованості механізмів

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Межі довіри вбудованого браузера

Про зв’язки браузера з помічниками для настільних систем, підміну адреси вкладки та читання локальних файлів у контексті воркера див. [межі довіри вбудованого браузера помічника ШІ](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Безпека промптів ШІ

За останні роки завдяки LLM використання ШІ стрімко зросло, але вони не ідеальні, і їх можна обдурити зловмисними промптами. Це дуже важлива тема для розуміння того, як безпечно користуватися ШІ та як його атакувати:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>Віддалене виконання коду в моделях ШІ

Розробники й компанії часто запускають моделі, завантажені з інтернету. Однак самого завантаження моделі може бути достатньо для виконання довільного коду в системі. Це дуже важлива тема для розуміння того, як безпечно користуватися ШІ та як його атакувати:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Про ризики завантаження моделей Keras `.keras`/HDF5, шари Lambda й аналіз гаджетів після виправлення див. [десеріалізація моделей Keras і пошук гаджетів](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Обхід KYC за допомогою ШІ

Генеративне відео можна поєднувати з підміною відеопотоку віртуальної камери та маніпуляціями з API камери, щоб обходити ненадійні процедури KYC, перевірки віку та біометричної перевірки активності:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Протокол контексту моделі ШІ

MCP (Model Context Protocol) — це відкритий протокол для підключення застосунків ШІ до інструментів і джерел даних. Оскільки сервери MCP можуть надавати доступ до даних і дій, під час оцінювання потрібно перевіряти авторизацію, згоду, валідацію вхідних даних інструментів і межі довіри.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Щоб дізнатися, як використовувати клієнт MCP для аналізу перехопленого вебтрафіку, див. [Burp MCP: аналіз трафіку за допомогою LLM](../pentesting-web/burp-mcp.md); тестування самого сервера MCP розглядається в розділі про безпеку MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Протокол взаємодії агентів ШІ (A2A)

A2A дає змогу агентам знаходити один одного за допомогою картки агента та надсилати один одному завдання через HTTP. Тестуйте картки агентів, авторизацію завдань, вебхуки push-сповіщень і розширені картки:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Відкриті для доступу локально розгорнуті сервіси ШІ

Визначення типу й тестування відкритих без автентифікації середовищ виконання моделей, конструкторів агентів, демонстраційних інтерфейсів ML, обчислювальних кластерів і векторних баз даних:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Посилення захисту самостійно розгорнутих LLM-систем інференсу

Про засоби контролю локального розгортання див. [посилення захисту самостійно розгорнутих LLM-систем інференсу](AI-Self-Hosted-LLM-Inference-Hardening.md): витік промптів, контейнери без root-доступу, доступ до пристроїв GPU та ізоляція за допомогою LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Фаззинг за допомогою ШІ та автоматизоване виявлення вразливостей


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Перевірка вихідного коду за допомогою ШІ та валідація вразливостей

Для аналізу джерел і приймачів даних, потоків завдань із мобільних точок входу, аудиту шаблонів ядра та валідації з обов’язковим підтвердженням доказами:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Реверс-інжиніринг за допомогою ШІ

[Часткове відновлення коду, виявлення інваріантів MBA, декодування, залежне від середовища, і перевірка автоматизованих засобів вилучення](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Боти для вебпентестингу з використанням ШІ за принципом «чорної скриньки»

Агенти на базі LLM можуть автоматизувати тривалі процеси тестування вебзастосунків методом чорної скриньки за умови наявності засобів спостережуваності, оркестрації, керування автентифікованими сеансами та адверсарної валідації:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Топ-10 питань безпеки машинного навчання OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — фреймворк безпечного ШІ (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — вступ](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
