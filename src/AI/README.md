# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>AI w cyberbezpieczeństwie

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Główne algorytmy uczenia maszynowego

Najlepszym punktem wyjścia do poznawania AI jest zrozumienie działania głównych algorytmów uczenia maszynowego. Pomoże Ci to zrozumieć, jak działa AI, jak z niej korzystać i jak ją atakować:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Przygotowanie i ocena danych modelu

Informacje o podziale zbiorów danych, klasycznych metrykach oraz atakach po stronie odpowiedzi na ocenianie oparte na LLM znajdziesz w artykule [przygotowanie i ocena danych modelu](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Architektura LLM

Na poniższej stronie znajdziesz podstawowe informacje o poszczególnych komponentach potrzebnych do zbudowania podstawowego LLM z użyciem transformerów:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Narzędzia i platformy AI

Aby uruchamiać, dostrajać, udostępniać lub testować modele, skorzystaj z [przewodnika po narzędziach i platformach AI](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Bezpieczeństwo AI

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Granice zaufania bram LLM

Informacje o bezpieczeństwie bram znajdziesz tutaj:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodyka bezpieczeństwa agentów AI

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Ramy oceny ryzyka AI

Dwa przydatne punkty wyjścia do oceny ryzyka systemów AI to OWASP Machine Learning Security Top 10 oraz Secure AI Framework (SAIF) firmy Google. Uzupełniają się one, ale nie stanowią wyczerpującej listy ram oceny ryzyka AI.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Ataki adwersarialne wspomagane interpretowalnością mechanistyczną

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Granice zaufania wbudowanej przeglądarki

Informacje o mostach łączących przeglądarkę z asystentami desktopowymi, podszywaniu się pod adresy kart oraz odczycie lokalnych plików w kontekście workera znajdziesz w artykule [granice zaufania wbudowanej przeglądarki asystenta AI](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Bezpieczeństwo promptów AI

W ostatnich latach LLM doprowadziły do gwałtownego wzrostu wykorzystania AI, ale nie są doskonałe i można je oszukać za pomocą promptów adwersarialnych. To bardzo ważny temat, jeśli chcesz zrozumieć, jak bezpiecznie korzystać z AI i jak ją atakować:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE modeli AI

Deweloperzy i firmy bardzo często uruchamiają modele pobrane z Internetu, jednak samo załadowanie modelu może wystarczyć do wykonania dowolnego kodu w systemie. To bardzo ważny temat, jeśli chcesz zrozumieć, jak bezpiecznie korzystać z AI i jak ją atakować:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Informacje o zagrożeniach związanych z ładowaniem modeli Keras `.keras`/HDF5, warstwach Lambda i analizie gadżetów po poprawce znajdziesz w artykule [deserializacja modeli Keras i poszukiwanie gadżetów](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Omijanie KYC z pomocą AI

Generowanie wideo można połączyć z wstrzykiwaniem wirtualnej kamery i manipulacją API kamery, aby ominąć słabe mechanizmy KYC, weryfikacji wieku i weryfikacji żywotności biometrycznej:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protokół Model Context Protocol w AI

MCP (Model Context Protocol) to otwarty protokół łączenia aplikacji AI z narzędziami i źródłami danych. Ponieważ serwery MCP mogą udostępniać dane i akcje, ocena bezpieczeństwa musi obejmować autoryzację, zgodę, walidację danych wejściowych narzędzi oraz przegląd granic zaufania.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Informacje o korzystaniu z klienta MCP do przeglądania przechwyconego ruchu internetowego znajdziesz w artykule [Burp MCP: przegląd ruchu wspomagany przez LLM](../pentesting-web/burp-mcp.md); testowanie samego serwera MCP nadal jest omawiane w rozdziale poświęconym bezpieczeństwu MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protokół agent-agent (A2A) AI

A2A umożliwia agentom wzajemne odnajdywanie się za pomocą karty agenta oraz przesyłanie sobie zadań przez HTTP. Testuj karty agentów, autoryzację zadań, webhooki powiadomień push i rozszerzone karty:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Ujawnione, samodzielnie hostowane usługi AI

Identyfikowanie i testowanie ujawnionych środowisk uruchomieniowych modeli, narzędzi do tworzenia agentów, interfejsów demonstracyjnych ML, klastrów obliczeniowych i baz danych wektorowych działających bez uwierzytelniania:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing wspomagany przez AI i automatyczne wykrywanie podatności


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Przegląd kodu źródłowego wspomagany przez AI i weryfikacja podatności

Informacje o przeglądzie źródeł i ujść, przepływach zadań dla mobilnych punktów wejścia, audytach wzorców w jądrze oraz weryfikacji opartej na dowodach:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Inżynieria wsteczna wspomagana przez AI

[Częściowe podnoszenie, wykrywanie niezmienników MBA, dekodowanie zależne od środowiska i walidacja automatycznych ekstraktorów](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Boty pentesterskie AI do testów black-box aplikacji webowych

Agenci oparci na LLM mogą automatyzować długotrwałe przepływy pracy związane z pentestingiem black-box aplikacji webowych, jeśli zapewniono im możliwość obserwacji, orkiestrację, obsługę uwierzytelnionych sesji i walidację adwersarialną:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [10 najważniejszych zagadnień bezpieczeństwa uczenia maszynowego OWASP](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Secure AI Framework (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — wprowadzenie](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
