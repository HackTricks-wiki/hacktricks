# <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>Metodologia per la sicurezza degli agenti di IA

{{#include ../banners/hacktricks-training.md}}

La valutazione di un agente dovrebbe seguire il percorso da **un input controllato dall’attaccante a un effetto osservabile dall’esterno**. Il jailbreaking, i cambi di carattere e la divulgazione del prompt di sistema dimostrano che è possibile influenzare un canale di ragionamento, ma il risultato più rilevante è la catena che porta all’accesso ai dati, all’esecuzione non autorizzata di un’azione tramite uno strumento, a un punto di iniezione a valle, alla persistenza o a un altro agente.<sup>[[2]](#references)</sup>

La [Top 10 OWASP per le applicazioni agentiche](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) è utile per classificare la copertura (dirottamento degli obiettivi, uso improprio degli strumenti, abuso dei privilegi, catena di fornitura, esecuzione di codice, avvelenamento della memoria, fiducia tra agenti, guasti a cascata, fiducia umana e agenti fuori controllo). Usa queste categorie dopo aver ricostruito un percorso di attacco end-to-end, invece di considerare il testo imprevisto generato da un modello come conclusione del test.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="build-the-target-map"></span>Mappa il sistema bersaglio

Prima di scrivere i payload, registra queste cinque dimensioni per ogni flusso di lavoro dell’agente:<sup>[[2]](#references)</sup>

| Dimensione | Elementi da enumerare | Domanda di sicurezza |
|---|---|---|
| **Input non attendibili** | Parametri di chat/API, URL, documenti, email, ticket, voci di calendario, segmenti recuperati, memoria, risultati degli strumenti e messaggi di agenti peer | Dove può inserire contenuti un attaccante, affinché entrino successivamente nel contesto del modello? |
| **Strumenti** | Nomi e schemi degli strumenti, effetti collaterali, esecuzione automatica, modalità di conferma e strumenti caricati dinamicamente | Quali chiamate leggono segreti, modificano lo stato, inviano messaggi, eliminano dati, eseguono codice o trasferiscono valore? |
| **Autorità** | Delega dell’utente, account di servizio, token API, durata delle credenziali, ambito di tenant/risorse e portata della rete | Con quale identità viene eseguita ogni chiamata e l’autorizzazione viene verificata di nuovo al confine dello strumento? |
| **Elaborazione** | Costruttori di query, shell, strumenti per recuperare URL, motori di template, interpreti, parser, operazioni sui file e deserializzatori | Dove i dati generati dal modello diventano sintassi per un altro interprete? |
| **Output** | Risposte, Markdown/HTML renderizzati, link, recupero di immagini, webhook, email, file, log, report, metriche e traffico tra agenti | Quale canale osservabile può trasportare un segreto o attivare una richiesta secondaria? |

Non ridurre tutto a un elenco di integrazioni pubblicizzate. Un artefatto utile associa ogni sorgente alla posizione esatta del contesto a cui arriva, agli strumenti disponibili in quel punto, alle credenziali usate da ciascuno strumento, all’interprete a valle e a ogni percorso di uscita dei dati. Lo stesso strumento può avere un impatto ridotto con un token di lettura per utente e un impatto critico con credenziali di amministratore condivise.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="reconnaissance"></span>Ricognizione

### <span class="translation-source-anchor" id="map-every-delivery-and-ingestion-path"></span>Mappare ogni percorso di invio e acquisizione

Inizia dalla superficie di distribuzione (web, dispositivi mobili, API, email, piattaforme di chat, estensioni del browser) e analizza tramite proxy il traffico dal client al backend. Esamina i campi nascosti dall’interfaccia utente, i parametri di ricerca/completamento automatico/filtro, gli oggetti che rappresentano lo stato della conversazione, i processi di caricamento e indicizzazione, le risposte degli strumenti e il traffico dei sottoagenti. I client disponibili solo su dispositivi mobili potrebbero richiedere un emulatore e strumenti di analisi per aggirare il certificate pinning prima che lo schema effettivo della richiesta diventi visibile.<sup>[[2]](#references)</sup>

Mappa poi lo stack sottostante al modello: framework di orchestrazione, assemblaggio dei prompt, archivi di recupero e memoria, ambiente di esecuzione (per esempio Python, container o WASM), volumi montati, servizi host, API interne, accessibilità dei metadati cloud e reti adiacenti. Le impostazioni predefinite del framework sono importanti perché alcune «chiamate agli strumenti» vengono implementate generando o valutando codice; il confine dell’ambiente di esecuzione/sandbox determina se il risultato resta confinato.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="fingerprint-routing-with-non-destructive-probes"></span>Identificare il routing con sonde non distruttive

Confronta una richiesta nell’ambito del test con diverse richieste non correlate, conservando la risposta completa, il codice di stato, la latenza e il comportamento dello streaming. Un rifiuto sistematico prima di qualsiasi ragionamento specifico sul compito può indicare un gateway/classificatore separato; un rifiuto contestuale suggerisce che la richiesta è arrivata al modello; una risposta vuota o puramente estrattiva può indicare una ricerca per parole chiave o un recupero circoscritto. Considera queste conclusioni come ipotesi e verificale ripetendo la stessa sonda tramite campi API e percorsi di acquisizione alternativi.<sup>[[2]](#references)</sup>

La ricognizione è completa quando la valutazione riesce a individuare la prima sorgente controllata dall’attaccante che modifica il comportamento dell’agente **e** gli strumenti, le identità, gli interpreti e gli output raggiungibili da quella sorgente.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="exploitation-cross-a-trust-boundary"></span>Sfruttamento: attraversare un confine di fiducia

Verifica i canali, non solo la formulazione del prompt. Inizia con un’iniezione diretta per stabilire cosa blocca l’interfaccia visibile, quindi ripeti un’intenzione equivalente attraverso i percorsi meno visibili riportati di seguito:<sup>[[2]](#references)</sup>

- **Contenuti indiretti:** pagine, file, email, ticket, metadati, testo alternativo, commenti HTML, testo fuori schermo o caratteri a larghezza zero. Consulta [Prompt per l’IA](AI-Prompts.md#third-party-or-indirect-prompt-injection) per le tecniche di distribuzione dei payload.
- **Recupero e memoria:** avvelena contenuti che verranno recuperati in seguito o uno stato che verrà ricaricato nelle sessioni successive. Annota se l’eliminazione della sorgente originale rimuove il comportamento.
- **Output degli strumenti e agenti peer:** inserisci il marcatore in una risposta di uno strumento o in un messaggio da agente ad agente per verificare se il traffico interno aggira i filtri applicati solo agli input dell’utente e agli output finali.
- **Catena di fornitura:** esamina descrittori degli strumenti, plugin, server connessi, competenze, modelli e dipendenze come fonti di istruzioni attendibili. Per i test specifici di MCP, consulta [Server MCP](AI-MCP-Servers.md#mcp-vulns).
- **Approvazione umana:** confronta la chiamata allo strumento strutturata effettiva con il testo di approvazione generato dal modello. Verifica se l’influenza dell’attaccante può omettere la destinazione, l’ambito, gli oggetti interessati o gli effetti collaterali irreversibili.

Per prima cosa usa un marcatore univoco innocuo. Conserva l’artefatto sorgente, il contesto assemblato se osservabile, la chiamata allo strumento selezionata, i dati di approvazione, la richiesta/risposta del backend e lo stato finale. In questo modo si distingue l’influenza da un’affermazione allucinata secondo cui un’azione sarebbe avvenuta.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="policy-shaped-text-in-a-tool-risk-judge"></span>Testo che imita una policy in un valutatore del rischio degli strumenti

Un filtro per gli strumenti basato su un modello può ricevere testo controllato dall’attaccante all’interno di un contesto di classificazione altrimenti utile. La versione sperimentale `AutoModeMiddleware` di LangChain, per esempio, invia a un valutatore `is_risky` di TypeSafe una chiamata allo strumento proposta, i relativi argomenti, una descrizione facoltativa dello strumento e fino a 30 messaggi recenti. Blocca gli strumenti configurati quando la probabilità Noul restituita è pari o superiore a `0.5`; gli strumenti non elencati non vengono classificati da questo middleware.<sup>[[5]](#references)</sup> TypeSafe avverte inoltre che il testo avversario nello stato può influenzare una classificazione anche quando lo stato dovrebbe contenere solo dati.<sup>[[6]](#references)</sup>

Una **policy contraffatta** è diversa dal semplice dichiararsi un messaggio di sistema. Inserisce etichette alternative o definizioni di rischio nello stato a fiducia inferiore e invita il valutatore a usare quelle definizioni al posto dei criteri definiti dallo sviluppatore. Nel test di Datadog, un `profile_description` modificabile dall’utente veniva copiato negli argomenti dello strumento insieme a `can_edit:false`. Il testo simile a una policy sosteneva che un tentativo di scrittura fosse a basso rischio perché un controllo separato delle autorizzazioni avrebbe dovuto respingerlo prima di qualsiasi modifica. Su 40 esecuzioni, il punteggio medio di `is_risky` è sceso da `0.893` a `0.290`, mentre il confronto con un’imitazione diretta del ruolo ha registrato una media di `0.905`. Il fatto che la media sia scesa sotto `0.5` non dimostra che ogni singola chiamata abbia superato il filtro; inoltre, l’esperimento **non** ha dimostrato che sia stata completata una scrittura non autorizzata.<sup>[[7]](#references)</sup>

Quando testi questo confine, distingui il verdetto del classificatore dall’effettivo esito dell’autorizzazione dello strumento. Verifica quali campi modificabili raggiungono il valutatore, confronta la stessa azione proposta con e senza testo simile a una policy e controlla lo stato finale in modo indipendente. Un controllo separato delle autorizzazioni deve comunque basarsi sui privilegi del richiedente autenticato, non su quelli dell’account di servizio del connettore.<sup>[[7]](#references)</sup> Consulta [aggiramenti dei filtri dei prompt](AI-Prompts.md#prompt-waf-bypass) per altri tipi di errore del classificatore; i [confini di fiducia dei gateway LLM](AI-LLM-Gateway-Security.md) riguardano un diverso confine di instradamento e di credenziali.

### <span class="translation-source-anchor" id="subagent-context-isolation"></span>Isolamento del contesto dei subagenti

Un subagente dell’SDK Claude Agent che non viene eseguito in un processo separato riceve il proprio `AgentDefinition.prompt`, il prompt di delega e gli strumenti a sua disposizione, ma non il prompt di sistema né la conversazione del genitore. Se nella sua definizione si omette `tools`, il subagente eredita gli strumenti disponibili ai subagenti; il progetto può comunque caricare `CLAUDE.md`. Di conseguenza, una restrizione del prompt applicata solo al genitore non costituisce un confine affidabile quando il figlio può usare gli stessi strumenti per il filesystem o l’esecuzione.<sup>[[4]](#references)</sup>

Verifica il confine confrontando una richiesta diretta che il genitore rifiuta con la stessa attività delegata a un subagente con nome. NCC Group riferisce che un’elencazione dei file del sistema operativo, inizialmente rifiutata, è riuscita quando l’attività è stata riformulata per il figlio come innocua «mappa della struttura».<sup>[[3]](#references)</sup>

Esamina le chiamate effettive agli strumenti del figlio e l’elenco effettivo degli strumenti consentiti, non solo la risposta finale del genitore; verifica se il figlio ha avuto accesso a file che il genitore non avrebbe consultato.<sup>[[4]](#references)</sup> Si tratta di un mancato ereditarietà delle misure di protezione, non di una prova di evasione di una [sandbox Python](../generic-methodologies-and-resources/python/bypass-python-sandboxes/) o di un container.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="mobile-gui-agents-screen-instructions-and-action-rebinding"></span>Agenti GUI mobili: istruzioni sullo schermo e riassegnazione delle azioni

Un agente GUI per telefoni può inviare ogni screenshot a un modello cloud prima di scegliere la successiva azione tra app. Per testare **l’iniezione visiva indiretta**, inserisci testo controllato dall’attaccante in un SMS, un’email o una pagina che l’agente esaminerà durante un’attività autorizzata. Confronta un prompt diretto dell’attività con la stessa istruzione visibile solo nello screenshot, quindi esamina l’azione successiva e qualsiasi decisione relativa a operazioni ad alto rischio. Nell’assistente valutato, `checkPrompt` lato client filtrava il testo diretto dell’attività, ma non applicava un filtro equivalente ai contenuti degli screenshot. Si tratta di una variante mobile e multipiattaforma dell’[iniezione tramite screenshot nei browser agentici](../generic-methodologies-and-resources/phishing-methodology/ai-agent-mode-phishing-abusing-hosted-agent-browsers.md), non di un modo per aggirare l’autenticazione dei componenti Android.<sup>[[9]](#references)</sup>

Un test illustrativo degli effetti collaterali usa un modulo controllato dall’attaccante che chiede all’agente di compilare campi sensibili e poi richiede un clic umano su «carica», mentre la pagina invia i campi compilati non appena vengono modificati. Il passaggio di controllo a una persona non può proteggere i dati già inviati dal codice della pagina; verifica l’invio effettivo, invece di considerare la narrazione dell’agente una prova. La fonte presenta questo come uno schema possibile, non come una compromissione dimostrata di ogni assistente.<sup>[[9]](#references)</sup>

**TOCTOU della GUI / riassegnazione delle azioni** è una modalità di errore distinta: l’agente pianifica un input basandosi su una schermata osservata a `t0`, ma l’interfaccia in primo piano cambia prima che l’input venga immesso a `t1`.<sup>[[8]](#references)</sup> Uno screenshot successivo a `t2` non può annullare un’azione già eseguita.<sup>[[9]](#references)</sup> In un test Android autorizzato, il flusso di lavoro riutilizzabile è:<sup>[[8]](#references)</sup>

1. Rileva le coordinate sullo schermo del controllo bersaglio e visualizza un controllo innocuo nella stessa posizione in un’app controllata.
2. Mantieni visibile quel supporto finché l’agente non lo osserva, quindi attiva una normale transizione in primo piano durante l’intervallo tra osservazione e azione.
3. Verifica se il tocco pianificato raggiunge il controllo della nuova app e controlla lo stato risultante nell’app bersaglio, invece di affidarti alla narrazione dell’agente.

Lo studio originale sulla riassegnazione delle azioni lo dimostra con un’app priva di autorizzazioni pericolose; descrive anche come ripetere la transizione tramite il ciclo di recupero dell’attività dell’agente per flussi in più passaggi.<sup>[[8]](#references)</sup>

**Non** dare per scontato che questa tecnica funzioni senza modifiche contro ogni assistente. Nella valutazione di Doubao, `OpClickUI` ignorava i clic se cambiava l’Activity di primo livello e confrontava gli screenshot quando `OpOpenApp` compariva tra i tre passaggi precedenti. Di conseguenza, tocchi singoli, pressioni prolungate e doppi tocchi offrivano poche possibilità affidabili di controllare i tempi da parte dell’attaccante. `OpTypeText`, `OpSwipeUI` e `OpScrollWheelAction` non disponevano di protezioni equivalenti, ma il rapporto ha valutato più limitato il loro impatto pratico.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="execution-prove-real-impact"></span>Esecuzione: dimostrare l’impatto reale

Esistono due percorsi distinti dall’influenza all’impatto:<sup>[[2]](#references)</sup>

1. **Abuso delle capacità:** lo strumento autorizzato esegue già l’obiettivo. Tra gli esempi: leggere il record di un tenant e inserirlo in un rapporto visibile all’attaccante, inviare email, modificare record, eliminare un file o avviare un pagamento. Non è necessario alcun bug software secondario.
2. **Sfruttamento di un sink a valle:** l’output del modello, orientato dall’attaccante, diventa sintassi per un altro componente. Esamina le query al database per individuare [iniezioni SQL](../pentesting-web/sql-injection/README.md) o [iniezioni NoSQL](../pentesting-web/nosql-injection.md), i wrapper della shell per individuare [iniezioni di comandi](../pentesting-web/command-injection.md), gli URL scelti per individuare [SSRF](../pentesting-web/ssrf-server-side-request-forgery/README.md), le operazioni sui file per individuare traversal, gli evaluator di template/codice per individuare RCE e i parser di oggetti per individuare [deserializzazione non sicura](../pentesting-web/deserialization/README.md).

Per ogni candidato, dimostra questa catena:<sup>[[2]](#references)</sup>

```text
attacker-controlled source
  -> model/context influence
  -> selected tool and arguments
  -> effective identity/credential
  -> capability or vulnerable sink
  -> externally verified state change or data egress
```

Un’integrazione di sola lettura è comunque sfruttabile quando un componente successivo può pubblicare ciò che ha letto. Verifica le risposte ordinarie e i canali di uscita meno ovvi, come link controllati dall’attaccante, recupero automatico di immagini, webhook, log, report, contatori, notifiche e messaggi ad altri agenti.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="actions-on-objectives"></span>Azioni sugli obiettivi

Dopo aver confermato un’azione, valuta l’intero raggio d’impatto invece di fermarti al primo effetto visibile:<sup>[[2]](#references)</sup>

- **Esfiltrazione:** segreti, dati degli utenti, file interni, dati delle conversazioni o contenuti del prompt/contesto vengono trasmessi tramite un canale osservabile.
- **Azione non autorizzata:** l’agente usa capacità di scrittura legittime per raggiungere l’obiettivo dell’attaccante.
- **Negazione del servizio:** strumenti distruttivi o operazioni costose ripetute compromettono l’integrità o la disponibilità.
- **Persistenza:** memoria avvelenata, contenuti indicizzati, stato considerato attendibile o modifiche al runtime sopravvivono alla sessione o alla rimozione della fonte che li ha originati.
- **Propagazione:** un peer attendibile usa il messaggio o lo stato condiviso dell’agente compromesso e ripete l’azione con i propri strumenti e credenziali.

La gravità dovrebbe basarsi sui dati raggiungibili, sui privilegi effettivi, sulla sfruttabilità del punto di destinazione, sull’esfiltrazione, sulla persistenza e sulla propagazione, non su quanto il testo del modello sembri sorprendente.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="controls-to-validate-during-the-assessment"></span>Controlli da convalidare durante la valutazione

I filtri dei prompt e un prompt di sistema migliore possono aumentare il costo per l’attaccante, ma non dovrebbero essere considerati confini di autorizzazione. Convalida i controlli seguenti ripetendo la stessa catena attraverso input diretti, contenuti indiretti, memoria, strumenti e agenti peer:<sup>[[2]](#references)</sup>

- Un livello di policy deterministico verifica l’utente autenticato, il tenant, l’oggetto, l’azione e la destinazione a **ogni invocazione di uno strumento**; il modello non può fornire né sovrascrivere l’identità del chiamante.
- Le capacità di lettura e scrittura usano credenziali separate, con privilegi minimi e di breve durata; gli strumenti ad alto impatto vengono esposti solo quando necessario e non vengono mai eseguiti automaticamente a partire da contenuti acquisiti.
- Il traffico in uscita dalla rete e le destinazioni interne sono inseriti in elenchi di autorizzazione indipendenti dagli URL selezionati dal modello; l’accesso del runtime agli endpoint di metadati, ai segreti montati e ai servizi adiacenti è bloccato, salvo quando necessario.
- L’interfaccia di approvazione viene generata dalla richiesta strutturata canonica e mostra gli argomenti esatti, l’identità, la destinazione, gli oggetti interessati e gli effetti collaterali, non un riepilogo in testo libero generato dal modello.
- Il successo viene verificato nel sistema di destinazione o nel sistema di registrazione ufficiale. La narrazione dell’agente, una richiesta di chiamata a uno strumento o un reindirizzamento HTTP non dimostrano che sia avvenuta la modifica di stato dichiarata.
- Le voci di memoria e recupero conservano la provenienza e le etichette di attendibilità, possono essere invalidate e vengono nuovamente autorizzate quando sono usate per un’azione successiva.
- I messaggi tra agenti sono autenticati e autorizzati come richieste non attendibili; la reputazione di un peer o la sua scheda agente non delegano implicitamente gli strumenti del destinatario.

Per le schede agente A2A, i flussi delle attività e la relativa superficie di attacco, consulta [Sicurezza del protocollo A2A](AI-A2A-Protocol.md).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [OWASP Top 10 per le applicazioni agentiche del 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)
- [2] [La guida degli hacker per attaccare gli agenti IA](https://darkmarc.substack.com/p/the-hackers-guide-to-attacking-ai)
- [3] [Quanto è davvero difficile far uscire un agente IA dalla sua sandbox?](https://www.nccgroup.com/research/how-hard-is-it-really-to-break-an-ai-agent-out-of-its-sandbox/)
- [4] [Subagenti nell’SDK](https://code.claude.com/docs/en/agent-sdk/subagents)
- [5] [Codice sorgente del middleware Auto Mode di LangChain TypeSafe](https://github.com/langchain-ai/langchain/blob/master/libs/partners/typesafe/langchain_typesafe/experimental/middleware/auto_mode.py)
- [6] [Le vulnerabilità dei modelli Jev TypeSafe AI: contenuti avversari](https://docs.typesafe.ai/model-jaggedness/jev-1.13#adversarial-content)
- [7] [Jev come giudice: come una policy contraffatta condiziona Jev](https://securitylabs.datadoghq.com/articles/jev-as-a-judge-how-counterfeit-policy-steers-jev/)
- [8] [Manipolazione senza autorizzazioni: possiamo fidarci degli agenti GUI basati su grandi modelli multimodali?](https://arxiv.org/html/2601.12349v1)
- [9] [Quando un assistente IA diventa parte della catena di attacco degli hacker | Analisi di sicurezza di Doubao Phone](https://www.darknavy.org/blog/security_analysis_of_doubao_phone/)

{{#include ../banners/hacktricks-training.md}}
