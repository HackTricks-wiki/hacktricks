# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>AI კიბერუსაფრთხოებაში

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>მანქანური სწავლების ძირითადი ალგორითმები

Il modo migliore per iniziare a conoscere l’IA è capire come funzionano i principali algoritmi di apprendimento automatico. Questo ti aiuterà a capire come funziona l’IA, come usarla e come attaccarla:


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

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>მოდელის მონაცემების მომზადება და შეფასება

Per le suddivisioni dei dataset, le metriche classiche e gli attacchi sul lato delle risposte alla valutazione basata su LLM, consulta [preparazione e valutazione dei dati del modello](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection).

### <span class="translation-source-anchor" id="llms-architecture"></span>LLM-ების არქიტექტურა

შემდეგ გვერდზე გაეცნობით თითოეული კომპონენტის საფუძვლებს, რომლებიც ტრანსფორმერების გამოყენებით საბაზისო LLM-ის შესაქმნელად გჭირდებათ:


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>AI მოდელების ხელსაწყოები და პლატფორმები

მოდელების გასაშვებად, დასაზუსტებლად, სერვისის სახით გამოსაყენებლად ან საცდელად გამოიყენეთ [AI მოდელების ხელსაწყოებისა და პლატფორმების გზამკვლევი](AI-Model-Tools-and-Platforms.md).

## <span class="translation-source-anchor" id="ai-security"></span>AI-ის უსაფრთხოება

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLM Gateway-ის ნდობის საზღვრები

Gateway-ის უსაფრთხოების შესახებ იხილეთ:

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AI აგენტების უსაფრთხოების მეთოდოლოგია

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>AI-ის რისკების ჩარჩოები

Due utili framework di partenza per valutare i rischi dei sistemi di IA sono OWASP Machine Learning Security Top 10 e Secure AI Framework (SAIF) di Google. Sono complementari, non costituiscono un elenco esaustivo dei framework per i rischi dell’IA.<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>მექანისტური ინტერპრეტაციის საფუძველზე მიმართული ადვერსარიული შეტევები

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>ჩაშენებული ბრაუზერის ნდობის საზღვრები

Per i bridge del browser degli assistenti desktop, lo spoofing degli indirizzi delle schede e la lettura di file locali nel contesto worker, consulta [Confini di fiducia del browser incorporato negli assistenti IA](AI-Embedded-Browser-Trust-Boundaries.md).

### <span class="translation-source-anchor" id="ai-prompts-security"></span>AI პრომპტების უსაფრთხოება

Gli LLM hanno fatto esplodere l’uso dell’IA negli ultimi anni, ma non sono perfetti e possono essere ingannati da prompt avversari. Questo è un argomento molto importante per capire come usare l’IA in sicurezza e come attaccarla:


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>RCE AI მოდელებში

È molto comune per gli sviluppatori e le aziende eseguire modelli scaricati da Internet; tuttavia, il semplice caricamento di un modello potrebbe bastare per eseguire codice arbitrario sul sistema. È un argomento molto importante da comprendere per sapere come usare l’IA in sicurezza e come attaccarla:


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Per i rischi legati al caricamento dei modelli Keras `.keras`/HDF5, ai layer Lambda e all’analisi dei gadget dopo la correzione, consulta [Deserializzazione dei modelli Keras e ricerca di gadget](keras-model-deserialization-rce-and-gadget-hunting.md).

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>AI-ის დახმარებით KYC-ის გვერდის ავლა

I video generati possono essere combinati con l’iniezione di una videocamera virtuale e la manipolazione delle API della fotocamera per aggirare procedure deboli di KYC, verifica dell’età e verifica biometrica della vitalità:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>Protocollo di contesto del modello di IA

MCP (Model Context Protocol) è un protocollo aperto per collegare applicazioni di IA a strumenti e fonti di dati. Poiché i server MCP possono esporre dati e azioni, le valutazioni devono includere autorizzazione, consenso, convalida degli input degli strumenti e revisione dei confini di fiducia.<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

Per usare un client MCP per esaminare il traffico web intercettato, consulta [Burp MCP: revisione del traffico assistita da LLM](../pentesting-web/burp-mcp.md); i test del server MCP stesso sono trattati nel capitolo sulla sicurezza MCP.

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>Protocollo da agente ad agente (A2A) per l’intelligenza artificiale

A2A consente agli agenti di scoprirsi a vicenda tramite una scheda agente e di inviarsi attività tramite HTTP. Testa le schede degli agenti, l'autorizzazione delle attività, i webhook per le notifiche push e le schede estese:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>Servizi AI self-hosted esposti

Il fingerprinting e i test hanno rivelato ambienti di esecuzione dei modelli, strumenti per creare agenti, interfacce demo di ML, cluster di calcolo e database vettoriali che non richiedono autenticazione:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Rafforzamento dell’inferenza LLM self-hosted

Per i controlli delle distribuzioni on-premise, consulta [l'irrobustimento dell'inferenza LLM self-hosted](AI-Self-Hosted-LLM-Inference-Hardening.md): fuga dei prompt, container rootless, accesso ai dispositivi GPU e confinamento LSM.

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>Fuzzing assistito dall’IA e individuazione automatizzata delle vulnerabilità


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>Revisione del codice sorgente e convalida delle vulnerabilità assistite dall’IA

Per la revisione di sorgenti/sink, i flussi di attività dei punti di ingresso mobile, gli audit dei pattern del kernel e la convalida basata su evidenze:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>Reverse engineering assistito dall’IA

[Sollevamento parziale, rilevamento di MBA invarianti, decodifica vincolata all'ambiente e convalida dell'estrattore automatico](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Bot di pentesting black-box del web con IA

Gli agenti basati su LLM possono automatizzare flussi di lavoro prolungati di penetration testing web black-box, se supportati da osservabilità, orchestrazione, gestione delle sessioni autenticate e validazione avversaria:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [OWASP Top 10 per la sicurezza del machine learning](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — Framework per l’IA sicura (SAIF)](https://saif.google/)
- [3] [Model Context Protocol — Introduzione](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
