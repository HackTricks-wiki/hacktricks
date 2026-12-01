# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>IA nella cybersicurezza

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>Principali algoritmi di machine learning

Il punto di partenza migliore per imparare l'IA è capire come funzionano i principali algoritmi di machine learning. Questo ti aiuterà a comprendere come funziona l'IA, come usarla e come attaccarla:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>Preparazione e valutazione dei dati dei modelli

Per la suddivisione dei dataset, le metriche classiche e gli attacchi sul lato delle risposte ai sistemi di valutazione basati su LLM, consulta [preparazione e valutazione dei dati dei modelli](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>Architettura degli LLM

Nella pagina seguente troverai le nozioni di base di ciascun componente per creare un LLM di base usando i transformer:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>Strumenti e piattaforme per i modelli

Per eseguire, perfezionare, distribuire o provare i modelli, usa la [guida agli strumenti e alle piattaforme per i modelli di IA](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>Sicurezza dell'IA

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>Confini di fiducia dei gateway LLM

Per la sicurezza dei gateway, consulta:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologia per la sicurezza degli agenti IA

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>Framework per i rischi dell'IA

Due framework utili da cui partire per valutare i rischi dei sistemi di IA sono OWASP Machine Learning Security Top 10 e Secure AI Framework (SAIF) di Google. Sono complementari, ma non costituiscono un elenco esaustivo dei framework per i rischi dell'IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>Attacchi avversari guidati dall'interpretabilità meccanicistica

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>Confini di fiducia dei browser integrati

Per i bridge dei browser degli assistenti desktop, lo spoofing dell'indirizzo delle schede e la lettura di file locali dal contesto dei worker, consulta [confini di fiducia dei browser integrati negli assistenti IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>Sicurezza dei prompt IA

Negli ultimi anni gli LLM hanno fatto esplodere l'uso dell'IA, ma non sono perfetti e possono essere ingannati da prompt avversari. È un argomento molto importante da comprendere per usare l'IA in modo sicuro e per attaccarla:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE dei modelli di IA

È molto comune che sviluppatori e aziende eseguano modelli scaricati da Internet; tuttavia, il semplice caricamento di un modello potrebbe bastare per eseguire codice arbitrario sul sistema. È un argomento molto importante da comprendere per usare l'IA in modo sicuro e per attaccarla:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Per i rischi legati al caricamento di modelli Keras `.keras`/HDF5, ai livelli Lambda e all'analisi dei gadget dopo la correzione, consulta [deserializzazione dei modelli Keras e ricerca di gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>Elusione del KYC assistita dall'IA

I video generativi possono essere combinati con l'iniezione di videocamere virtuali e la manipolazione delle API della fotocamera per eludere procedure KYC deboli e i flussi di verifica dell'età e di rilevamento della vitalità biometrica:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Model Context Protocol dell'IA

MCP (Model Context Protocol) è un protocollo aperto per collegare le applicazioni di IA a strumenti e fonti di dati. Poiché i server MCP possono esporre dati e azioni, le valutazioni devono includere l'autorizzazione, il consenso, la convalida degli input degli strumenti e l'analisi dei confini di fiducia.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Per usare un client MCP per esaminare il traffico web intercettato, consulta [Burp MCP: analisi del traffico assistita da LLM](../pentesting-web/burp-mcp.md); i test del server MCP stesso restano nel capitolo sulla sicurezza di MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocollo IA da agente ad agente (A2A)

A2A consente agli agenti di scoprirsi tramite una scheda agente e di inviarsi attività tramite HTTP. Esamina le schede agente, l'autorizzazione delle attività, i webhook di notifica push e le schede estese:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Servizi di IA self-hosted esposti

Fingerprinting e test di runner di modelli, strumenti per creare agenti, interfacce utente per demo di ML, cluster di calcolo e database vettoriali esposti e privi di autenticazione:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing assistito dall'IA e individuazione automatizzata delle vulnerabilità


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Revisione del codice sorgente e convalida delle vulnerabilità assistite dall'IA

Per l'analisi di sorgenti e sink, i flussi di attività dei punti di ingresso mobile, gli audit dei pattern del kernel e la convalida vincolata dalle evidenze:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Reverse engineering assistito dall'IA

[Sollevamento parziale, rilevamento di MBA invarianti, decodifica vincolata all'ambiente e convalida di estrattori automatizzati](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bot di pentesting web black-box basati sull'IA

Gli agenti basati su LLM possono automatizzare flussi di lavoro di pentesting web black-box di lunga durata se supportati da osservabilità, orchestrazione, gestione di sessioni autenticate e convalida avversaria:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [OWASP Top 10 sulla sicurezza del machine learning](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Framework per un'IA sicura (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introduzione](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
