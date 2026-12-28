# <span class="translation-source-anchor" id="strumenti-e-piattaforme-per-modelli-di-ai"></span><span class="translation-source-anchor" id="ai-model-tools-and-platforms"></span>Strumenti e piattaforme per modelli di IA

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="run--train-models-locally"></span>Eseguire e addestrare modelli localmente

### <span class="translation-source-anchor" id="hugging-face-transformers"></span>[**Transformers di Hugging Face**](https://github.com/huggingface/transformers)

Hugging Face Transformers è una libreria open source per caricare, addestrare e distribuire modelli preaddestrati per attività di testo, visione, audio, video e multimodali. L'hosting di modelli e dataset è fornito separatamente da Hugging Face Hub.<sup>[[1]](#references)</sup>

### [**LangChain**](https://github.com/langchain-ai/langchain)

LangChain è un framework per creare applicazioni e agenti basati su modelli, con funzionalità per la costruzione di prompt, la gestione della cronologia e dello stato delle conversazioni, strumenti, recupero delle informazioni e integrazioni con modelli, API e database.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="verificare-la-ricostruzione-di-oggetti-serializzati-in-langchain"></span><span class="translation-source-anchor" id="test-langchain-serialized-object-revival"></span>Verificare il ripristino degli oggetti serializzati di LangChain

Quando un'applicazione accetta input utente o output del modello **strutturati**, verifica se i dizionari annidati sopravvivono in `metadata`, `additional_kwargs`, `response_metadata`, nella cronologia delle chat salvata o in uno stream di esecuzione. LangChain usa dizionari contrassegnati con `lc` come oggetti serializzati. Nei cicli vulnerabili `dumps()`/`dumpd()` → `load()`/`loads()`, un dizionario controllato dall'attaccante poteva essere ripristinato come oggetto del framework anziché rimanere semplice dato. Anche caricare direttamente un manifesto non attendibile è pericoloso; un semplice input testuale che non viene mai interpretato come dizionario non soddisfa questo prerequisito.<sup>[[10]](#references)[[11]](#references)</sup>

Per un test autorizzato, invia un canarino innocuo con la struttura di un costruttore **come oggetto JSON annidato**, non come stringa, e verifica se la cronologia o lo stream a valle contiene un oggetto `AIMessage` anziché il dizionario originale:<sup>[[11]](#references)</sup>

```json
{"lc":1,"type":"constructor","id":["langchain_core","messages","ai","AIMessage"],"kwargs":{"content":"serialization-canary"}}
```

Verifica `RunnableWithMessageHistory`, `astream_log()` e `astream_events(version="v1")` quando vengono effettivamente utilizzati. Il ripristino riuscito di un oggetto può compromettere la cronologia delle chat successive; le allowlist più ampie possono istanziare altre classi attendibili i cui costruttori hanno effetti collaterali. Non confondere questo problema con l’esecuzione senza restrizioni di pickle. La vulnerabilità originale di escaping è stata corretta in `langchain-core` 0.3.81/1.2.5, mentre una successiva correzione relativa all’allowlist estesa e ai marcatori di segreto è stata introdotta nelle versioni 0.3.85/1.3.3. Per i manifesti non attendibili, usa una versione aggiornata e limita `allowed_objects` alle classi dei messaggi o a un elenco esplicito di oggetti sicuri, con `secrets_from_env=False`.<sup>[[10]](#references)[[11]](#references)[[12]](#references)</sup> Nella [mappatura dei confini di fiducia degli agenti](AI-Agent-Security-Methodology.md), distingui questo problema dalla [RCE dovuta al caricamento di file di modello](AI-Models-RCE.md).

### [**LitGPT**](https://github.com/Lightning-AI/litgpt)

LitGPT offre implementazioni leggibili e flussi di lavoro da riga di comando per preaddestrare, perfezionare, valutare e distribuire i modelli linguistici supportati.<sup>[[3]](#references)</sup>

### [**LitServe**](https://github.com/Lightning-AI/LitServe)

**Descrizione:**\
LitServe è un framework di serving dei modelli di Lightning AI per esporre API di inferenza con batching, streaming, accelerazione e funzionalità di scalabilità.<sup>[[4]](#references)</sup>

### [**Axolotl**](https://github.com/axolotl-ai-cloud/axolotl)

Axolotl è un framework open source per il post-training e il fine-tuning, gestito tramite configurazione YAML. Supporta tecniche come il fine-tuning completo, LoRA/QLoRA, l’ottimizzazione delle preferenze e l’addestramento multi-GPU; non è di per sé una piattaforma di deployment cloud.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prova-i-modelli-online"></span><span class="translation-source-anchor" id="try-models-online"></span>Provare i modelli online

### [**Hugging Face**](https://huggingface.co/)

**Hugging Face** è una piattaforma e una comunità leader nel campo dell’apprendimento automatico, particolarmente nota per il suo lavoro nell’elaborazione del linguaggio naturale (NLP). Fornisce strumenti, librerie e risorse che semplificano lo sviluppo, la condivisione e la distribuzione di modelli di machine learning.\
L’Hub offre diverse sezioni pertinenti:<sup>[[6]](#references)</sup>

* **Modelli**: Un vasto archivio di **modelli di apprendimento automatico preaddestrati** in cui gli utenti possono sfogliare, scaricare e integrare modelli per varie attività, come la generazione di testo, la traduzione, il riconoscimento di immagini e altro.
* **Dataset:** Una **raccolta completa di dataset** utilizzati per addestrare e valutare i modelli. Facilita l'accesso a diverse fonti di dati, consentendo agli utenti di trovare e utilizzare i dati per i propri progetti specifici di machine learning.
* **Spaces:** Una piattaforma per ospitare e condividere **applicazioni interattive di machine learning** e demo. Consente agli sviluppatori di **presentare** i propri modelli in azione, creare interfacce intuitive e collaborare con altri condividendo demo interattive.

#### <span class="translation-source-anchor" id="esamina-i-log-di-runtime-pubblici-di-space"></span><span class="translation-source-anchor" id="inspect-public-space-runtime-logs"></span>Esamina i log pubblici del runtime di Space

Il codice del repository di uno Space pubblico può rivelare quali input e variabili di ambiente registra la sua app. In una valutazione autorizzata, esamina il flusso dei log di **esecuzione** come superficie separata dall'interfaccia utente dell'app. Hugging Face documenta l’endpoint SSE dei log degli Space; la ricerca ha rilevato che i log pubblici degli Space potevano essere letti da altri utenti di Hub e talvolta contenevano chiavi API, prompt degli utenti o un token di accesso Dev Mode registrato nell’URL di una richiesta. Un token in un log è rilevante solo se la modalità privilegiata corrispondente rimane abilitata e il token è ancora valido.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
SPACE='owner/space-name'
curl -NsS -H "Authorization: Bearer $HF_TOKEN" \
  "https://huggingface.co/api/spaces/$SPACE/logs/run?tail=100"
```

Usa un token per il tuo account Hub autorizzato; questa **non** è una richiesta del segreto del proprietario dello Space. La risposta è un flusso SSE (righe `data:`). Correlate i valori esposti con il codice Space e il runtime corrente, anziché presumere che il nome di una variabile dimostri che il suo valore sia trapelato. Per un [endpoint Gradio o model-runner ospitato autonomamente](AI-Exposed-Self-Hosted-AI-Services.md), segui invece quella pagina.<sup>[[13]](#references)[[14]](#references)</sup>

## <span class="translation-source-anchor" id="tensorflow-hub--kaggle"></span>[**TensorFlow Hub**](https://www.tensorflow.org/hub) **e** [**Kaggle**](https://www.kaggle.com/)

**TensorFlow Hub** è un archivio e una libreria di componenti di modelli addestrati riutilizzabili, in particolare moduli utilizzati tramite TensorFlow/Keras. **Kaggle** offre separatamente notebook, set di dati, competizioni e modelli.<sup>[[7]](#references)[[9]](#references)</sup>

* **Moduli:** Una vasta raccolta di modelli e componenti di modelli preaddestrati, in cui gli utenti possono esplorare, scaricare e integrare moduli per attività come la classificazione delle immagini, l'embedding di testo e altro ancora.
* **Tutorial:** Guide passo passo ed esempi che aiutano gli utenti a implementare e perfezionare i modelli usando TensorFlow Hub.
* **Documentazione:** Guide complete e riferimenti API che aiutano gli sviluppatori a utilizzare efficacemente le risorse del repository.

## [**Replicate**](https://replicate.com/home)

**Replicate** è una piattaforma ospitata per eseguire modelli di machine learning preconfezionati tramite un'interfaccia web o un'API.<sup>[[8]](#references)</sup>

* **Modelli:** Un archivio di modelli di machine learning forniti dalla community, che gli utenti possono esplorare e provare, e integrare nelle proprie applicazioni con il minimo sforzo.
* **Accesso API:** API per richiamare modelli dalle applicazioni senza gestire l'infrastruttura di inferenza sottostante.

## <span class="translation-source-anchor" id="attaccare-servizi-ai-self-hosted-esposti"></span><span class="translation-source-anchor" id="self-hosted-inference-hardening"></span>Rafforzamento dell'inferenza ospitata autonomamente

Per distribuire un server di modelli on-premise, consulta [l'irrigidimento dell'inferenza LLM self-hosted](AI-Self-Hosted-LLM-Inference-Hardening.md) per le allowlist degli endpoint, i container con socket UNIX rootless, le autorizzazioni per i dispositivi GPU e il confinamento LSM.

## <span class="translation-source-anchor" id="attacking-exposed-self-hosted-ai-services"></span>Attaccare servizi di IA autogestiti esposti

Per il fingerprinting black-box e il test di ambienti di esecuzione di modelli autogestiti, strumenti per creare agenti, interfacce demo per il machine learning, cluster di calcolo e database vettoriali, consulta [Servizi di IA autogestiti esposti](AI-Exposed-Self-Hosted-AI-Services.md).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Transformers di Hugging Face](https://github.com/huggingface/transformers)
- [2] [LangChain](https://github.com/langchain-ai/langchain)
- [3] [LitGPT](https://github.com/Lightning-AI/litgpt)
- [4] [LitServe](https://github.com/Lightning-AI/LitServe)
- [5] [Axolotl](https://github.com/axolotl-ai-cloud/axolotl)
- [6] [Documentazione di Hugging Face Hub](https://huggingface.co/docs/hub/index)
- [7] [TensorFlow Hub](https://www.tensorflow.org/hub)
- [8] [Documentazione di Replicate](https://replicate.com/docs)
- [9] [Documentazione di Kaggle](https://www.kaggle.com/docs)
- [10] [Avviso di sicurezza sull'iniezione nella serializzazione di LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-c67j-w6g6-q2cm)
- [11] [Avviso di sicurezza sul ripristino non sicuro degli oggetti in LangChain](https://github.com/langchain-ai/langchain/security/advisories/GHSA-pjwx-r37v-7724)
- [12] [API di caricamento e modello delle minacce di LangChain](https://github.com/langchain-ai/langchain/blob/master/libs/core/langchain_core/load/load.py)
- [13] [API dei log di Hugging Face Spaces](https://huggingface.co/docs/hub/main/en/spaces-gpus#streaming-logs-events-and-metrics)
- [14] [Il tuo Space, il mio dominio: rischi di sicurezza delle applicazioni di IA negli hub di modelli](https://arxiv.org/abs/2606.30373)
{{#include ../banners/hacktricks-training.md}}
