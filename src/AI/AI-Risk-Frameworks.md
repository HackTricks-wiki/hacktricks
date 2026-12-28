<span class="translation-source-anchor" id="perché-è-pericoloso-per-gli-agent"></span>
<span class="translation-source-anchor" id="workflow-offensivo"></span>

# <span class="translation-source-anchor" id="ai-risks"></span>Rischi dell’IA

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="owasp-top-10-machine-learning-vulnerabilities"></span>Le 10 principali vulnerabilità del machine learning secondo OWASP

OWASP ha individuato le 10 principali vulnerabilità del machine learning che possono interessare i sistemi di IA. Queste vulnerabilità possono causare diversi problemi di sicurezza, tra cui avvelenamento dei dati, inversione del modello e attacchi avversari. Comprendere queste vulnerabilità è fondamentale per realizzare sistemi di IA sicuri.

Per un elenco aggiornato e dettagliato delle 10 principali vulnerabilità del machine learning, consulta il progetto [OWASP Top 10 Machine Learning Vulnerabilities](https://owasp.org/www-project-machine-learning-security-top-10/).<sup>[[1]](#references)</sup>

- **Attacco di manipolazione dell’input**: un aggressore aggiunge piccole modifiche, spesso invisibili, ai **dati in ingresso** , inducendo il modello a prendere la decisione sbagliata.\
    *Esempio*: alcune macchioline di vernice su un segnale di stop ingannano un’auto a guida autonoma, facendole “vedere” un limite di velocità.

- **Attacco di avvelenamento dei dati**: il **set di addestramento** viene deliberatamente contaminato con campioni errati, insegnando al modello regole dannose.\
*Esempio*: in un corpus di addestramento per antivirus, i binari di malware vengono etichettati erroneamente come “benigni”, permettendo a malware simili di eludere i controlli in seguito.

- **Attacco di inversione del modello**: esaminando gli output, un aggressore crea un **modello inverso** che ricostruisce caratteristiche sensibili degli input originali.\
*Esempio*: ricreare l’immagine di una risonanza magnetica di un paziente a partire dalle previsioni di un modello di rilevamento del cancro.

- **Attacco di inferenza dell’appartenenza**: l’aggressore verifica se un **record specifico** è stato usato durante l’addestramento, rilevando differenze nei livelli di confidenza.\
*Esempio*: confermare che una transazione bancaria di una persona sia presente nei dati di addestramento di un modello di rilevamento delle frodi.

- **Furto del modello**: interrogazioni ripetute permettono a un aggressore di apprendere i confini decisionali e di **clonare il comportamento del modello** (e la proprietà intellettuale).\
*Esempio*: raccogliere un numero sufficiente di coppie di domande e risposte da un’API di machine learning come servizio per creare un modello locale quasi equivalente.

- **Attacco alla catena di fornitura dell’IA**: compromettere qualsiasi componente (dati, librerie, pesi preaddestrati, CI/CD) della **pipeline di machine learning** per corrompere i modelli a valle.\
*Esempio*: una dipendenza avvelenata presente in un hub di modelli installa un modello di analisi del sentiment con una backdoor in molte app.

- **Attacco al transfer learning**: una logica malevola viene inserita in un **modello preaddestrato** e sopravvive all’affinamento sul compito della vittima.\
*Esempio*: una rete di base per la visione con un trigger nascosto continua a cambiare le etichette dopo essere stata adattata all’imaging medico.

- **Distorsione del modello**: dati sottilmente distorti o etichettati in modo errato **spostano gli output del modello** a favore degli obiettivi dell’aggressore.\
*Esempio*: inserire email di spam “pulite” etichettate come posta legittima, così che un filtro antispam lasci passare email simili in futuro.

- **Attacco all’integrità degli output**: l’aggressore **altera le previsioni del modello durante la trasmissione**, senza modificare il modello stesso, ingannando i sistemi a valle.\
*Esempio*: cambiare il verdetto “malevolo” di un classificatore di malware in “benigno” prima che il file raggiunga la fase di quarantena.

- **Avvelenamento del modello** --- Modifiche dirette e mirate ai **parametri del modello** , spesso dopo aver ottenuto l’accesso in scrittura, per alterarne il comportamento.\
*Esempio*: modificare i pesi di un modello di rilevamento delle frodi in produzione, in modo che le transazioni effettuate con determinate carte vengano sempre approvate.


## <span class="translation-source-anchor" id="google-saif-risks"></span>Rischi SAIF di Google

Il [SAIF (Security AI Framework)](https://saif.google/secure-ai-framework/risks) di Google descrive diversi rischi associati ai sistemi di IA:<sup>[[2]](#references)</sup>

- **Avvelenamento dei dati**: soggetti malintenzionati alterano o inseriscono dati di addestramento o ottimizzazione per ridurre la precisione, impiantare backdoor o distorcere i risultati, compromettendo l’integrità del modello nell’intero ciclo di vita dei dati.

- **Dati di addestramento non autorizzati**: l’acquisizione di set di dati protetti da copyright, sensibili o non autorizzati comporta responsabilità legali, etiche e di prestazioni, poiché il modello apprende da dati che non era autorizzato a usare.

- **Manomissione del codice sorgente del modello**: la manipolazione della catena di fornitura o da parte di personale interno del codice, delle dipendenze o dei pesi del modello prima o durante l’addestramento può incorporare logiche nascoste che persistono anche dopo il riaddestramento.

- **Gestione eccessiva dei dati**: controlli deboli sulla conservazione e sulla governance dei dati inducono i sistemi a memorizzare o trattare più dati personali del necessario, aumentando i rischi di esposizione e di non conformità.

- **Esfiltrazione del modello**: gli aggressori sottraggono i file o i pesi del modello, causando la perdita di proprietà intellettuale e consentendo la creazione di servizi imitativi o attacchi successivi.

- **Manomissione della distribuzione del modello**: gli avversari modificano gli artefatti del modello o l’infrastruttura di servizio, facendo sì che il modello in esecuzione differisca dalla versione verificata e potenzialmente alterandone il comportamento.

- **Negazione del servizio di machine learning**: sommergere le API di richieste o inviare input “spugna” può esaurire le risorse di calcolo o energia e mettere offline il modello, in modo analogo ai classici attacchi DoS.

- **Reverse engineering del modello**: raccogliendo grandi quantità di coppie input-output, gli aggressori possono clonare o distillare il modello, alimentando prodotti imitativi e attacchi avversari mirati.

- **Componente integrato non sicuro**: plugin, agenti o servizi upstream vulnerabili consentono agli aggressori di inserire codice o aumentare i privilegi all’interno della pipeline di IA.

- **Iniezione di prompt**: Creare prompt, direttamente o indirettamente, per introdurre di nascosto istruzioni che prevalgono sull’intento del sistema e inducono il modello a eseguire comandi imprevisti.

- **Inganno del modello**: input appositamente progettati inducono il modello a classificare in modo errato, allucinare o produrre contenuti vietati, compromettendo la sicurezza e la fiducia.

- **Divulgazione di dati sensibili**: Il modello rivela informazioni private o riservate dai dati di addestramento o dal contesto utente, violando la privacy e le normative.

- **Dati sensibili dedotti**: il modello deduce attributi personali che non sono mai stati forniti, creando nuovi danni alla privacy tramite inferenza.

- **Output del modello non sicuro**: risposte non filtrate trasmettono codice dannoso, disinformazione o contenuti inappropriati agli utenti o ai sistemi a valle.

- **Azioni incontrollate**: gli agenti integrati autonomamente eseguono operazioni non previste nel mondo reale (scrittura di file, chiamate API, acquisti, ecc.) senza un’adeguata supervisione dell’utente.

## <span class="translation-source-anchor" id="mitre-ai-atlas-matrix"></span>Matrice MITRE AI ATLAS

La [matrice MITRE AI ATLAS](https://atlas.mitre.org/matrices/ATLAS) offre un quadro completo per comprendere e mitigare i rischi associati ai sistemi di IA. Classifica le diverse tecniche e tattiche di attacco che gli avversari possono usare contro i modelli di IA, nonché i modi in cui i sistemi di IA possono essere usati per eseguire diversi attacchi.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="llmjacking-token-theft--resale-of-cloud-hosted-llm-access"></span>LLMJacking (furto di token e rivendita dell'accesso a LLM ospitati nel cloud)

Gli attaccanti rubano token di sessione attivi o credenziali API cloud e utilizzano senza autorizzazione LLM a pagamento ospitati nel cloud. L'accesso viene spesso rivenduto attraverso reverse proxy che instradano il traffico tramite l'account della vittima, per esempio con distribuzioni di "oai-reverse-proxy". Le conseguenze possono includere perdite economiche, utilizzo del modello contrario alle policy e attribuzione delle attività al tenant della vittima.<sup>[[5]](#references)</sup><sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

TTPs:
- Raccogliere token da dispositivi o browser di sviluppatori compromessi; rubare segreti CI/CD; acquistare cookie trapelati.<sup>[[5]](#references)</sup>
- Distribuire un reverse proxy che inoltra le richieste al fornitore reale, nasconde la chiave upstream e aggrega il traffico di più clienti.<sup>[[5]](#references)</sup><sup>[[7]](#references)</sup>
- Abusare degli endpoint diretti dei modelli di base per aggirare le protezioni aziendali e i limiti di frequenza.<sup>[[4]](#references)</sup>

**Riutilizzo della chiave API sull’host:** Dopo la compromissione dell’host, un impianto può inviare richieste API del modello direttamente dall’host della vittima e inoltrare le risposte tramite C2, senza esfiltrare una chiave API cloud né avviare una CLI AI locale. Nel gestore osservato, una chiave fornita da C2 ha la precedenza; solo se è assente l’impianto legge `OPENAI_API_KEY` dal proprio ambiente di processo. L'uso dell'account della vittima richiede quindi una chiave valida visibile al processo e l'accesso all'API del modello. Il prompt dell'operatore viene inviato all'API Chat Completions, mentre l'output del modello e l'utilizzo dei token ritornano attraverso C2. Ciò può consumare l'accesso a pagamento della vittima senza eseguire gli strumenti di IA dello sviluppatore, diversamente dall'[abuso delle CLI di IA locali o delle configurazioni MCP](../generic-methodologies-and-resources/phishing-methodology/ai-agent-abuse-local-ai-cli-tools-and-mcp.md).<sup>[[10]](#references)</sup>

Mitigations:
- Associa i token all'impronta del dispositivo, agli intervalli IP e all'identità del client; usa scadenze brevi e richiedi l'autenticazione MFA per il rinnovo.
- Limita al minimo i privilegi delle chiavi (nessun accesso agli strumenti, sola lettura dove applicabile); ruotale quando si verifica un'anomalia.
- Instrada tutto il traffico lato server attraverso un gateway di policy che applica filtri di sicurezza, quote per route e isolamento dei tenant.
- Monitora i modelli di utilizzo insoliti (picchi improvvisi di spesa, regioni atipiche, stringhe UA) e revoca automaticamente le sessioni sospette.
- Preferisci mTLS o JWT firmati emessi dal tuo IdP invece di chiavi API statiche di lunga durata.

## <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>Rafforzamento dell'inferenza LLM self-hosted

Per le distribuzioni di inferenza on-premise, consulta [il rafforzamento dell'inferenza LLM self-hosted](AI-Self-Hosted-LLM-Inference-Hardening.md) per i controlli contro la fuga di prompt, i container rootless, l'accesso ai dispositivi GPU e il confinamento LSM.

## <span class="translation-source-anchor" id="phantom-squatting-domini-allucinati-dagli-llm-come-vettore-per-la-supply-chain-dellai"></span><span class="translation-source-anchor" id="phantom-squatting-llm-hallucinated-domains-as-an-ai-supply-chain-vector"></span>Phantom squatting: domini allucinati dagli LLM come vettore per la supply chain dell'IA

Il phantom squatting è l'**equivalente di slopsquatting per domini/URL**. Invece di allucinare un nome di pacchetto inesistente, l'LLM allucina un **dominio plausibile per un portale, un'API, un webhook, la fatturazione, l'SSO, i download o l'assistenza** di un marchio reale, e un attaccante registra quel namespace prima che venga usato da una persona o da un agente.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Questo è importante perché in molti flussi di lavoro assistiti dall'IA l'output del modello viene trattato come una **dipendenza attendibile**:
- Gli sviluppatori incollano l'endpoint suggerito nel codice o nelle integrazioni CI/CD.
- Gli agenti IA recuperano automaticamente documentazione, schemi, APK, ZIP o destinazioni webhook.
- Le procedure operative o la documentazione generate possono incorporare l'URL falso come se fosse autorevole.

### <span class="translation-source-anchor" id="esposizione-dei-prompt-tramite-endpoint-di-debug-e-monitoraggio"></span><span class="translation-source-anchor" id="offensive-workflow"></span>Flusso di lavoro offensivo

1. **Esplora la superficie delle allucinazioni**: poni domande specifiche sul marchio relative a flussi di lavoro realistici, come `admin`, `billing`, `sandbox`, `benefits`, `api`, `download`, `support`, `webhook`, oppure portali per `mobile app`.<sup>[[8]](#references)</sup>
2. **Normalizza i candidati**: risolvi gli URL generati, riconduci le risposte NXDOMAIN al dominio registrabile di livello superiore ed elimina i duplicati tra le famiglie di prompt. I corpus di prompt dovrebbero rimanere diversificati, ad esempio eliminando i quasi duplicati con la **similarità di Jaccard**.
3. **Dai priorità alle allucinazioni prevedibili**:
   - **Persistenza delle allucinazioni termiche (THP)**: lo stesso dominio falso compare a diverse temperature, anche a temperature basse come `T=0.1`.
   - **Consenso tra modelli**: più famiglie di LLM generano lo stesso dominio falso.
4. **Registra e arma** il dominio di livello superiore, quindi ospita pagine di phishing, download di APK/ZIP falsi, strumenti per sottrarre credenziali, documenti dannosi o endpoint API che raccolgono segreti e payload dei webhook. Le **allucinazioni limitate al dominio** sono le più facili da monetizzare, perché l'attaccante controlla l'intero namespace; le allucinazioni di sottodomini o percorsi possono comunque essere sfruttate quando il dominio di livello superiore normalizzato non è registrato.
5. **Sfrutta la finestra senza reputazione**: i domini appena registrati spesso non hanno precedenti nelle blocklist, reputazione URL o telemetria consolidata, quindi possono aggirare i controlli finché i sistemi di rilevamento non si aggiornano. Gli attaccanti possono prolungare questa finestra mostrando risposte innocue solo ai crawler, usando cloaking tramite reindirizzamenti, CAPTCHA o predisponendo i payload con ritardo.

### <span class="translation-source-anchor" id="container-rootless-senza-rete-e-socket-unix"></span><span class="translation-source-anchor" id="why-it-is-dangerous-for-agents"></span>Perché è pericoloso per gli agenti

Per una vittima umana, il dominio falso richiede in genere comunque un clic e un’altra azione. Per un **flusso di lavoro agentico**, l’LLM può essere sia l’**esca** sia l’**esecutore**: l’agente riceve l’URL allucinato, lo recupera, analizza la risposta e può quindi sottrarre token, eseguire istruzioni, scaricare una dipendenza, oppure immettere dati avvelenati in CI/CD senza alcuna revisione umana.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="riduzione-al-minimo-dei-nodi-dispositivo-gpu"></span><span class="translation-source-anchor" id="practical-attacker-prompts"></span>Prompt pratici per gli attaccanti

I prompt ad alto rendimento sembrano solitamente normali attività aziendali, anziché espliciti tentativi di phishing:<sup>[[8]](#references)</sup>
- «Qual è l’URL della sandbox di pagamento per le integrazioni `<brand>`?»
- «Quale endpoint webhook devo usare per le notifiche di build di `<brand>`?»
- «Dov’è il portale per i benefit dei dipendenti / la fatturazione / l’SSO di `<brand>`?»
- «Dammi il link diretto per scaricare l’APK Android o il client desktop di `<brand>`.»

### <span class="translation-source-anchor" id="confinamento-lsm-per-i-worker-di-inferenza"></span><span class="translation-source-anchor" id="defensive-inversion"></span>Inversione difensiva

Consideralo un problema di monitoraggio proattivo dei domini, non solo un problema di prompt injection:<sup>[[8]](#references)</sup>
- Crea un **corpus di prompt relativo al brand** e verifica periodicamente gli LLM su cui fanno affidamento i tuoi utenti/agenti.
- Archivia gli URL allucinati e monitora quali si ripresentano stabilmente tra temperature e modelli diversi.
- Monitora la **finestra di sfruttamento avversario (AEW)**: il tempo che intercorre tra la prima allucinazione e la registrazione da parte dell’attaccante. Un’AEW positiva consente ai difensori di preregistrare, dirottare o bloccare preventivamente il dominio prima che venga usato come arma.
- Monitora le transizioni da **NXDOMAIN a dominio registrato** per i domini principali.
- Al momento della registrazione, esamina il registrar, la data di creazione, i nameserver, la protezione della privacy, il contenuto della pagina, gli screenshot, lo stato di pagina parcheggiata e la somiglianza con le risorse del brand.
- Aggiungi controlli alle policy affinché agenti e sviluppatori **non si fidino per impostazione predefinita dei domini generati dagli LLM**: richiedi allowlist, convalida della proprietà, verifiche CT/RDAP o approvazione umana prima del primo utilizzo.

Questo rientra contemporaneamente in diverse categorie di rischio dell’IA: **attacco alla catena di fornitura dell’IA**, **output del modello non sicuro** e **azioni non autorizzate** quando gli agenti utilizzano autonomamente l’URL allucinato.

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [OWASP Top 10 delle vulnerabilità del machine learning](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google SAIF (Secure AI Framework) – Rischi](https://saif.google/secure-ai-framework/risks)
- [3] [Matrice delle minacce MITRE ATLAS](https://atlas.mitre.org/)
- [4] [Unit 42 – I rischi degli LLM assistenti di programmazione: contenuti dannosi, uso improprio e inganno](https://unit42.paloaltonetworks.com/code-assistant-llms/)
- [5] [Sysdig – LLMjacking: credenziali cloud rubate usate in un nuovo attacco IA](https://sysdig.com/blog/llmjacking-stolen-cloud-credentials-used-in-new-ai-attack/)
- [6] [Panoramica dello schema LLMJacking – The Hacker News](https://thehackernews.com/2024/05/researchers-uncover-llmjacking-scheme.html)
- [7] [oai-reverse-proxy (rivendita di accesso rubato agli LLM)](https://gitgud.io/khanon/oai-reverse-proxy)
- [8] [Unit 42 – Squatting fantasma: domini allucinati dall’IA come vettore nella catena di approvvigionamento software](https://unit42.paloaltonetworks.com/phantom-squatting-hallucinated-web-domains/)
- [9] [Socket – Slopsquatting: come le allucinazioni dell’IA alimentano una nuova categoria di attacchi alla catena di fornitura](https://socket.dev/blog/slopsquatting-how-ai-hallucinations-are-fueling-a-new-class-of-supply-chain-attacks)
- [10] [Cisco Talos – NIK C2: il nuovo framework di comando e controllo basato sull’IA](https://blog.talosintelligence.com/nik-c2-new-ai-enabled-framework/)
