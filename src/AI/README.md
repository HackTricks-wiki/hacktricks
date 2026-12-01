# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>ШІ в кібербезпеці

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Основні алгоритми машинного навчання

Найкраще почати вивчення ШІ з розуміння того, як працюють основні алгоритми машинного навчання. Це допоможе зрозуміти, як працює ШІ, як його використовувати та як його атакувати:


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

Про розбиття наборів даних, класичні метрики та атаки на основі відповідей проти оцінювання на основі LLM див. [підготовка даних моделі та оцінювання](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Архітектура LLM

На наступній сторінці ви знайдете основи кожного компонента, потрібного для створення базової LLM на основі transformers:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Інструменти та платформи для моделей

Щоб запускати, донавчати, розгортати або випробовувати моделі, скористайтеся [посібником з інструментів і платформ для моделей ШІ](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Безпека ШІ

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Межі довіри шлюзів LLM

Про безпеку шлюзів див. тут:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Методологія безпеки агентів ШІ

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Системи оцінювання ризиків ШІ

Дві корисні відправні точки для оцінювання ризиків систем ШІ — OWASP Machine Learning Security Top 10 і Secure AI Framework (SAIF) від Google. Вони доповнюють одна одну, а не становлять вичерпний перелік систем оцінювання ризиків ШІ.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Атаки зловмисного впливу під керівництвом механістичної інтерпретованості

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Межі довіри вбудованих браузерів

Про мости браузера в асистентах для настільних систем, підміну адреси вкладки та читання локальних файлів із контексту воркера див. [межі довіри вбудованих браузерів асистентів ШІ](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Безпека промптів ШІ

За останні роки LLM значно поширили використання ШІ, але вони не ідеальні, і їх можна обманути зловмисними промптами. Це дуже важлива тема, щоб зрозуміти, як безпечно використовувати ШІ та як його атакувати:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE моделей ШІ

Розробники й компанії дуже часто запускають моделі, завантажені з Інтернету, але самого завантаження моделі може бути достатньо для виконання довільного коду в системі. Це дуже важлива тема, щоб зрозуміти, як безпечно використовувати ШІ та як його атакувати:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Про ризики завантаження моделей Keras `.keras`/HDF5, Lambda-шари та аналіз гаджетів після виправлення див. [десеріалізація моделей Keras і пошук гаджетів](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Обхід KYC за допомогою ШІ

Генеративне відео можна поєднати з ін’єкцією віртуальної камери та маніпуляціями API камери, щоб обходити слабкі процедури KYC, перевірки віку та біометричної перевірки «живості»:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Протокол контексту моделі ШІ

MCP (Model Context Protocol) — це відкритий протокол для підключення застосунків ШІ до інструментів і джерел даних. Оскільки сервери MCP можуть надавати доступ до даних і дій, під час оцінювання необхідно враховувати авторизацію, згоду, перевірку вхідних даних інструментів і аналіз меж довіри.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Про використання клієнта MCP для перегляду перехопленого вебтрафіку див. [Burp MCP: аналіз трафіку за допомогою LLM](../pentesting-web/burp-mcp.md); тестування самого сервера MCP розглядається в розділі про безпеку MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Протокол взаємодії агентів ШІ (A2A)

A2A дає змогу агентам знаходити одне одного через картку агента та надсилати одне одному завдання через HTTP. Перевіряйте картки агентів, авторизацію завдань, вебхуки push-сповіщень і розширені картки:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Відкриті самостійно розміщені сервіси ШІ

Ідентифікація та тестування відкритих засобів запуску моделей, конструкторів агентів, демонстраційних інтерфейсів ML, обчислювальних кластерів і векторних баз даних, що працюють без автентифікації:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Фаззинг за допомогою ШІ та автоматизоване виявлення вразливостей


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Аналіз вихідного коду та перевірка вразливостей за допомогою ШІ

Про аналіз джерел даних і точок їх використання, сценарії завдань для мобільних точок входу, аудит шаблонів ядра та перевірку з вимогою доказів див. тут:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Реверс-інжиніринг за допомогою ШІ

[Часткове відновлення коду, виявлення інваріантів MBA, декодування, залежне від середовища, і перевірка автоматизованих екстракторів](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Боти для пентестингу вебзастосунків методом чорної скриньки на основі ШІ

Агенти на основі LLM можуть автоматизувати тривалі робочі процеси пентестингу вебзастосунків методом чорної скриньки, якщо їм доступні спостережуваність, оркестрація, обробка автентифікованих сеансів і зловмисна перевірка:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [OWASP: десятка найважливіших загроз безпеці машинного навчання](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Secure AI Framework (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — вступ](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
