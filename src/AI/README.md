# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>AI w cyberbezpieczeństwie

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Główne algorytmy uczenia maszynowego

Najlepszym punktem wyjścia do nauki o AI jest zrozumienie, jak działają główne algorytmy uczenia maszynowego. Pomoże Ci to zrozumieć, jak działa AI, jak z niej korzystać i jak ją atakować:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Przygotowywanie i ocena danych modelu

Informacje o podziale zbiorów danych, klasycznych metrykach i atakach na odpowiedzi w ocenianiu opartym na LLM znajdziesz w sekcji [przygotowywanie i ocena danych modelu](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Architektura LLM

Na następnej stronie znajdziesz podstawy poszczególnych komponentów potrzebnych do zbudowania podstawowego LLM z użyciem transformerów:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Narzędzia i platformy AI

Aby uruchamiać, dostrajać, udostępniać lub testować modele, skorzystaj z [przewodnika po narzędziach i platformach AI](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Bezpieczeństwo AI

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Granice zaufania bramki LLM

Informacje o bezpieczeństwie bramek znajdziesz tutaj:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodyka bezpieczeństwa agentów AI

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Modele ryzyka AI

Dwa przydatne modele, od których można zacząć ocenę ryzyka systemów AI, to OWASP Machine Learning Security Top 10 i Secure AI Framework (SAIF) firmy Google. Uzupełniają się one, ale nie stanowią wyczerpującej listy modeli ryzyka AI.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Ataki adwersarialne ukierunkowane interpretowalnością mechanistyczną

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Granice zaufania wbudowanej przeglądarki

Informacje o mostach przeglądarkowych asystentów desktopowych, podszywaniu się pod adresy kart i odczycie plików lokalnych w kontekście workera znajdziesz w sekcji [granice zaufania wbudowanej przeglądarki asystenta AI](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Bezpieczeństwo promptów AI

W ostatnich latach LLM przyczyniły się do gwałtownego wzrostu wykorzystania AI, ale nie są doskonałe i można je oszukać za pomocą promptów adwersarialnych. To bardzo ważny temat, jeśli chcesz zrozumieć, jak bezpiecznie korzystać z AI i jak ją atakować:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE w modelach AI

Deweloperzy i firmy bardzo często uruchamiają modele pobrane z Internetu, jednak samo wczytanie modelu może wystarczyć, aby wykonać dowolny kod w systemie. To bardzo ważny temat, jeśli chcesz zrozumieć, jak bezpiecznie korzystać z AI i jak ją atakować:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Informacje o zagrożeniach związanych z wczytywaniem modeli Keras `.keras`/HDF5, warstwach Lambda i analizie gadżetów po poprawce znajdziesz w sekcji [deserializacja modeli Keras i wyszukiwanie gadżetów](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Obejście KYC wspomagane przez AI

Generowanie wideo można łączyć z wstrzykiwaniem obrazu z wirtualnej kamery i manipulowaniem interfejsem API kamery, aby ominąć słabe procedury KYC, weryfikacji wieku i biometrycznego wykrywania żywotności:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protokół kontekstu modelu AI

MCP (Model Context Protocol) to otwarty protokół łączenia aplikacji AI z narzędziami i źródłami danych. Ponieważ serwery MCP mogą udostępniać dane i działania, oceny muszą obejmować autoryzację, zgodę, walidację danych wejściowych narzędzi oraz analizę granic zaufania.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Informacje o używaniu klienta MCP do analizy przechwyconego ruchu sieciowego znajdziesz w [Burp MCP: analiza ruchu wspomagana przez LLM](../pentesting-web/burp-mcp.md); testowanie samego serwera MCP opisano w rozdziale poświęconym bezpieczeństwu MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protokół AI Agent-to-Agent (A2A)

A2A umożliwia agentom wzajemne odnajdywanie się za pomocą karty agenta oraz przesyłanie sobie zadań przez HTTP. Testuj karty agentów, autoryzację zadań, webhooki powiadomień push i rozszerzone karty:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Ujawnione usługi AI hostowane samodzielnie

Rozpoznawanie i testowanie ujawnionych środowisk uruchomieniowych modeli, kreatorów agentów, interfejsów demonstracyjnych ML, klastrów obliczeniowych i baz danych wektorowych działających bez uwierzytelniania:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Zabezpieczanie samodzielnie hostowanego wnioskowania LLM

Informacje o zabezpieczeniach wdrożeń lokalnych znajdziesz w artykule [zabezpieczanie samodzielnie hostowanego wnioskowania LLM](AI-Self-Hosted-LLM-Inference-Hardening.md): wycieki promptów, kontenery bez uprawnień roota, dostęp do urządzeń GPU i izolacja z użyciem LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing wspomagany przez AI i automatyczne wykrywanie podatności


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Wspomagany przez AI przegląd kodu źródłowego i weryfikacja podatności

Analiza źródeł i ujść danych, przepływów zadań dla mobilnych punktów wejścia, audyty wzorców jądra oraz walidacja oparta na dowodach:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Inżynieria wsteczna wspomagana przez AI

[Częściowe podnoszenie poziomu abstrakcji, wykrywanie niezmienników MBA, dekodowanie zależne od środowiska oraz walidacja automatycznych ekstraktorów](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Boty AI do testów penetracyjnych aplikacji webowych metodą czarnej skrzynki

Agenci wykorzystujący LLM mogą automatyzować długotrwałe procesy testów penetracyjnych aplikacji internetowych metodą czarnej skrzynki, jeśli zapewniono im obserwowalność, orkiestrację, obsługę uwierzytelnionych sesji i walidację w warunkach adversarialnych:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [OWASP — 10 najważniejszych zagadnień bezpieczeństwa uczenia maszynowego](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Ramy bezpiecznej sztucznej inteligencji (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — wprowadzenie](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
