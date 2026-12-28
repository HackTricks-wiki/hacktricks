# <span class="translation-source-anchor" id="ai-კიბერუსაფრთხოებაში"></span><span class="translation-source-anchor" id="ai-in-cybersecurity"></span>IA nella sicurezza informatica

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="მანქანური-სწავლების-ძირითადი-ალგორითმები"></span><span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Principali algoritmi di machine learning

Il modo migliore per iniziare a imparare l’IA è capire come funzionano i principali algoritmi di machine learning. Questo ti aiuterà a capire come funziona l’IA, come usarla e come attaccarla:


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

### <span class="translation-source-anchor" id="მოდელის-მონაცემების-მომზადება-და-შეფასება"></span><span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Preparazione e valutazione dei dati del modello

Per suddivisioni dei dataset, metriche classiche e attacchi alle risposte nella valutazione basata su LLM, consulta [la preparazione e la valutazione dei dati del modello](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llm-ების-არქიტექტურა"></span><span class="translation-source-anchor" id="llms-architecture"></span>Architettura degli LLM

Nella pagina seguente troverai le nozioni di base su ciascun componente necessario per creare un LLM di base usando i transformer:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="ai-მოდელების-ხელსაწყოები-და-პლატფორმები"></span><span class="translation-source-anchor" id="model-tools-and-platforms"></span>Strumenti e piattaforme per i modelli

Per eseguire, ottimizzare, distribuire o provare i modelli, consulta la [guida agli strumenti e alle piattaforme per i modelli di IA](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-ის-უსაფრთხოება"></span><span class="translation-source-anchor" id="ai-security"></span>Sicurezza dell’IA

### <span class="translation-source-anchor" id="llm-gateway-ის-ნდობის-საზღვრები"></span><span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Confini di fiducia dei gateway LLM

Per la sicurezza dei gateway, consulta:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-აგენტების-უსაფრთხოების-მეთოდოლოგია"></span><span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologia per la sicurezza degli agenti di IA

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-ის-რისკების-ჩარჩოები"></span><span class="translation-source-anchor" id="ai-risk-frameworks"></span>Framework per i rischi dell’IA

Due framework di riferimento utili per valutare i rischi dei sistemi di IA sono OWASP Machine Learning Security Top 10 e Secure AI Framework (SAIF) di Google. Sono complementari e non costituiscono un elenco esaustivo dei framework per i rischi dell’IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="მექანისტური-ინტერპრეტაციის-საფუძველზე-მიმართული-ადვერსარიული-შეტევები"></span><span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Attacchi avversari guidati dall’interpretabilità meccanicistica

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="ჩაშენებული-ბრაუზერის-ნდობის-საზღვრები"></span><span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Confini di fiducia del browser incorporato

Per i bridge del browser degli assistenti desktop, lo spoofing degli indirizzi delle schede e la lettura di file locali nel contesto dei worker, consulta [i confini di fiducia del browser incorporato negli assistenti di IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-პრომპტების-უსაფრთხოება"></span><span class="translation-source-anchor" id="ai-prompts-security"></span>Sicurezza dei prompt per l’IA

Negli ultimi anni, gli LLM hanno fatto esplodere l’uso dell’IA, ma non sono perfetti e possono essere ingannati da prompt avversari. È un tema molto importante per capire come usare l’IA in sicurezza e come attaccarla:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="rce-ai-მოდელებში"></span><span class="translation-source-anchor" id="ai-models-rce"></span>Esecuzione di codice remoto (RCE) nei modelli di IA

È molto comune che sviluppatori e aziende eseguano modelli scaricati da Internet; tuttavia, il semplice caricamento di un modello può bastare a eseguire codice arbitrario sul sistema. È un tema molto importante per capire come usare l’IA in sicurezza e come attaccarla:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Per i rischi legati al caricamento di modelli Keras `.keras`/HDF5, ai livelli Lambda e all’analisi dei gadget dopo le correzioni, consulta [la deserializzazione dei modelli Keras e la ricerca di gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-ის-დახმარებით-kyc-ის-გვერდის-ავლა"></span><span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Elusione del KYC assistita dall’IA

Il video generativo può essere combinato con l’iniezione di una videocamera virtuale e la manipolazione delle API della videocamera per aggirare procedure KYC, di verifica dell’età e di rilevamento della presenza biometrica poco efficaci:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="protocollo-di-contesto-del-modello-di-ia"></span><span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protocollo Model Context per l’IA

MCP (Model Context Protocol) è un protocollo aperto che consente alle applicazioni di IA di connettersi a strumenti e fonti di dati. Poiché i server MCP possono esporre dati e azioni, le valutazioni devono includere l’autorizzazione, il consenso, la convalida degli input degli strumenti e l’analisi dei confini di fiducia.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Per usare un client MCP per esaminare il traffico web intercettato, consulta [Burp MCP: analisi del traffico assistita da LLM](../pentesting-web/burp-mcp.md); i test del server MCP stesso sono trattati nel capitolo sulla sicurezza MCP.

### <span class="translation-source-anchor" id="protocollo-da-agente-ad-agente-a2a-per-lintelligenza-artificiale"></span><span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocollo AI Agent-to-Agent (A2A)

A2A consente agli agenti di individuarsi tramite una scheda agente e di scambiarsi attività tramite HTTP. Verifica le schede agente, l’autorizzazione delle attività, i webhook per le notifiche push e le schede estese:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="servizi-ai-self-hosted-esposti"></span><span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Servizi di IA self-hosted esposti

Identificazione e test di runner di modelli, strumenti per la creazione di agenti, interfacce utente per demo di ML, cluster di calcolo e database vettoriali esposti e privi di autenticazione:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Rafforzamento dell’inferenza LLM self-hosted

Per i controlli di distribuzione on-premise, consulta [il rafforzamento dell’inferenza LLM self-hosted](AI-Self-Hosted-LLM-Inference-Hardening.md): fuga di prompt, container rootless, accesso ai dispositivi GPU e confinamento LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing assistito dall’IA e individuazione automatizzata delle vulnerabilità


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="revisione-del-codice-sorgente-e-convalida-delle-vulnerabilità-assistite-dallia"></span><span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Analisi del codice sorgente e convalida delle vulnerabilità assistite dall’IA

Per l’analisi di sorgenti e sink, i flussi di lavoro per i punti di ingresso su dispositivi mobili, gli audit dei pattern del kernel e la convalida basata su evidenze:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Reverse engineering assistito dall’IA

[Sollevamento parziale, rilevamento di MBA invarianti, decodifica vincolata all’ambiente e convalida degli estrattori automatizzati](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="bot-di-pentesting-black-box-del-web-con-ia"></span><span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bot pentester IA per test web black-box

Gli agenti basati su LLM possono automatizzare flussi di lavoro di pentesting web black-box di lunga durata, se supportati da osservabilità, orchestrazione, gestione di sessioni autenticate e convalida avversariale:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [OWASP Top 10 sulla sicurezza del machine learning](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Framework per un’intelligenza artificiale sicura (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introduzione](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
