# <span class="translation-source-anchor" id="value-centric-web3-red-teaming-mitre-aadapt"></span>Red teaming Web3 incentrato sul valore (MITRE AADAPT)

{{#include ../../banners/hacktricks-training.md}}

Il framework MITRE Adversarial Actions in Digital Asset Payment Techniques (AADAPT) classifica le azioni e le tecniche avversarie rivolte ai sistemi di asset digitali.<sup>[[1]](#references)</sup> Consideralo una **struttura portante per la modellazione delle minacce**: censisci ogni componente in grado di coniare, determinare il prezzo, autorizzare o instradare asset, associa questi punti di contatto alle tecniche AADAPT e poi definisci scenari di red teaming per verificare se l’ambiente è in grado di resistere a perdite economiche irreversibili.

## <span class="translation-source-anchor" id="1-inventory-value-bearing-components"></span>1. Inventariare i componenti che detengono valore
Mappa tutto ciò che può influire sullo stato del valore, anche se si trova fuori dalla blockchain.<sup>[[2]](#references)</sup>

- **Servizi di firma custodial** (cluster HSM/KMS, Vault/KMaaS, API di firma utilizzate da bot o attività di back office). Registra gli ID delle chiavi, le policy, le identità di automazione e i flussi di approvazione.
- **Percorsi amministrativi e di aggiornamento** per i contratti (amministratori dei proxy, timelock di governance, chiavi di pausa di emergenza, registri dei parametri). Includi chi o cosa può invocarli e con quale quorum o ritardo.
- **Logica dei protocolli on-chain** che gestisce prestiti, AMM, vault, staking, bridge o sistemi di regolamento. Documenta gli invarianti presupposti (prezzi degli oracoli, rapporti di collateralizzazione, frequenza di ribilanciamento…).
- **Automazione off-chain** che crea transazioni (bot di market making, pipeline CI/CD, processi cron, funzioni serverless). Spesso queste componenti custodiscono chiavi API o principal di servizio in grado di richiedere firme.
- **Oracoli e feed di dati** (composizione degli aggregatori, quorum, soglie di scostamento, frequenza di aggiornamento). Prendi nota di ogni fonte upstream su cui si basa la logica automatizzata di gestione del rischio.
- **Bridge e router cross-chain** (contratti di lock/mint, relayer, processi di regolamento) che collegano blockchain o infrastrutture custodial.

Risultato: un diagramma dei flussi di valore che mostri come si spostano gli asset, chi ne autorizza il movimento e quali segnali esterni influenzano la logica aziendale.

## <span class="translation-source-anchor" id="2-map-components-to-aadapt-behaviors"></span>2. Associare i componenti ai comportamenti AADAPT
Traduci la tassonomia AADAPT in concrete ipotesi di attacco per ciascun componente.<sup>[[2]](#references)</sup>

| Componente | Principale ambito AADAPT |
| --- | --- |
| Infrastrutture di firma/KMS | Furto di credenziali, elusione delle policy, abuso della firma, presa di controllo della governance |
| Oracles/feeds | Avvelenamento degli input, manipolazione dell’aggregazione, elusione delle soglie di scostamento |
| Protocolli on-chain | Manipolazione economica tramite flash loan, violazione degli invarianti, riconfigurazione dei parametri |
| Pipeline di automazione | Compromissione delle identità di bot/CI, replay di batch, distribuzione non autorizzata |
| Bridges/routers | Elusione cross-chain, riciclaggio tramite passaggi rapidi tra chain, desincronizzazione del regolamento |

Questa mappatura garantisce di testare non solo i contratti, ma anche tutte le identità e automazioni che possono influire indirettamente sul valore.

## <span class="translation-source-anchor" id="3-prioritize-by-attacker-feasibility-vs-business-impact"></span>3. Dai la priorità in base alla fattibilità per l’attaccante e all’impatto aziendale

1. **Debolezze operative**: credenziali CI esposte, ruoli IAM con privilegi eccessivi, policy KMS configurate in modo errato, account di automazione che possono richiedere firme arbitrarie, bucket pubblici con configurazioni dei bridge e così via.
2. **Debolezze specifiche del valore**: parametri degli oracoli fragili, contratti aggiornabili senza approvazioni di più parti, liquidità vulnerabile ai prestiti flash, azioni di governance che aggirano i timelock.

Gestisci la coda come farebbe un avversario: inizia dai punti d’appoggio operativi che potrebbero funzionare oggi, poi passa ai percorsi più complessi di manipolazione del protocollo e dell’economia.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="4-execute-in-controlled-production-realistic-environments"></span>4. Esegui in ambienti controllati e realistici rispetto alla produzione
- **Mainnet replicate e testnet isolate**: replica bytecode, storage e liquidità, in modo che i percorsi con prestiti flash, le derive degli oracoli e i flussi dei bridge possano essere eseguiti end-to-end senza toccare fondi reali.<sup>[[2]](#references)</sup>
- **Pianificazione del raggio d’impatto**: definisci interruttori di emergenza, moduli sospendibili, procedure operative di rollback e chiavi amministrative solo per i test prima di innescare uno scenario.
- **Coordinamento degli stakeholder**: informa i custodi, gli operatori degli oracoli, i partner dei bridge e il team di conformità, affinché i loro team di monitoraggio si aspettino questo traffico.
- **Approvazione legale**: documenta ambito, autorizzazione e condizioni di arresto quando le simulazioni potrebbero coinvolgere infrastrutture regolamentate.

## <span class="translation-source-anchor" id="5-telemetry-aligned-with-aadapt-techniques"></span>5. Telemetria allineata alle tecniche AADAPT
Strumenta i flussi di telemetria affinché ogni scenario produca dati di rilevamento utilizzabili.<sup>[[2]](#references)</sup>

- **Tracce a livello di blockchain**: grafi completi delle chiamate, consumo di gas, nonce delle transazioni e timestamp dei blocchi, per ricostruire bundle di prestiti flash, strutture simili alla rientranza e passaggi tra contratti.
- **Log di applicazioni/API**: associa ogni tx on-chain a un’identità umana o automatizzata (ID di sessione, client OAuth, chiave API, ID del job CI), includendo IP e metodi di autenticazione.
- **Log KMS/HSM**: ID della chiave, principal chiamante, esito della policy, indirizzo di destinazione e codici causali per ogni firma. Definisci una baseline per le finestre di modifica e le operazioni ad alto rischio.
- **Metadati di oracoli/feed**: composizione delle fonti di dati per ogni aggiornamento, valore riportato, scostamento dalle medie mobili, soglie attivate e percorsi di failover utilizzati.
- **Tracce di bridge/swap**: correla gli eventi di lock/mint/unlock tra le blockchain tramite ID di correlazione, ID delle blockchain, identità del relayer e tempi dei passaggi.
- **Indicatori di anomalia**: metriche derivate come picchi di slippage, rapporti di collateralizzazione anomali, densità insolita del gas o velocità cross-chain.

Contrassegna ogni elemento con ID dello scenario o ID utente sintetici, così gli analisti possono associare gli elementi osservabili alla tecnica AADAPT in corso di test.

## <span class="translation-source-anchor" id="6-purple-team-loop--maturity-metrics"></span>6. Ciclo purple team e metriche di maturità
1. Esegui lo scenario nell’ambiente controllato e acquisisci i rilevamenti (avvisi, dashboard e notifiche inviate ai responsabili).<sup>[[2]](#references)</sup>
2. Mappa ogni passaggio alle tecniche AADAPT specifiche e agli elementi osservabili prodotti nei piani blockchain/app/KMS/oracolo/bridge.
3. Formula e distribuisci ipotesi di rilevamento (regole basate su soglie, ricerche di correlazione, verifiche degli invarianti).
4. Ripeti l’esecuzione finché il tempo medio di rilevamento (MTTD) e il tempo medio di contenimento (MTTC) non rientrano nelle tolleranze aziendali e i playbook non arrestano in modo affidabile la perdita di valore.

Monitora la maturità del programma su tre assi:<sup>[[2]](#references)</sup>
- **Visibilità**: ogni percorso di valore critico è coperto da telemetria in ciascun piano.
- **Copertura**: proporzione delle tecniche AADAPT prioritarie testate end-to-end.
- **Risposta**: capacità di sospendere i contratti, revocare le chiavi o bloccare i flussi prima che si verifichino perdite irreversibili.

Traguardi tipici: (1) inventario dei valori completato e mappatura AADAPT, (2) primo scenario end-to-end con rilevamenti implementati, (3) cicli trimestrali di purple teaming per ampliare la copertura e ridurre MTTD/MTTC.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="7-scenario-templates"></span>7. Modelli di scenario
Usa questi schemi riutilizzabili per progettare simulazioni direttamente riconducibili ai comportamenti AADAPT.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="scenario-a--flash-loan-economic-manipulation"></span>Scenario A – Manipolazione economica tramite flash loan
- **Obiettivo**: prendere in prestito capitale temporaneo all’interno di un’unica transazione per alterare i prezzi e la liquidità degli AMM e innescare prestiti, liquidazioni o coniazioni a prezzi errati prima di rimborsare il prestito.
- **Esecuzione**:
  1. Crea un fork della chain di destinazione e alimenta i pool con liquidità simile a quella di produzione.
  2. Prendi in prestito un importo nozionale elevato tramite flash loan.
  3. Esegui swap calibrati per superare le soglie di prezzo su cui si basano la logica di prestito, vault o derivati.
  4. Richiama il contratto vittima subito dopo la distorsione (prestito, liquidazione, coniazione) e rimborsa il flash loan.
- **Misurazione**: la violazione dell’invariante è riuscita? Si sono attivati i monitor dello slippage o delle deviazioni di prezzo, gli interruttori automatici o i meccanismi di sospensione tramite governance? Quanto tempo è passato prima che l’analisi rilevasse il pattern anomalo del gas o del grafo delle chiamate?

### <span class="translation-source-anchor" id="scenario-b--oracledata-feed-poisoning"></span>Scenario B – Avvelenamento dell’oracolo/feed di dati
- **Obiettivo**: determinare se feed manipolati possono innescare azioni automatizzate distruttive (liquidazioni di massa, regolamenti errati).
- **Esecuzione**:
  1. Nel fork/testnet, distribuisci un feed malevolo o modifica i pesi dell’aggregatore, il quorum o la frequenza degli aggiornamenti oltre le deviazioni tollerate.
  2. Lascia che i contratti dipendenti utilizzino i valori avvelenati ed eseguano la loro logica standard.
- **Misurazione**: avvisi fuori banda a livello di feed, attivazione dell’oracolo di fallback, applicazione dei limiti minimi/massimi e latenza tra l’inizio dell’anomalia e la risposta dell’operatore.

### <span class="translation-source-anchor" id="scenario-c--credentialsigning-abuse"></span>Scenario C – Abuso di credenziali/firma
- **Obiettivo**: verificare se la compromissione di un singolo firmatario o di un’identità di automazione consente upgrade non autorizzati, modifiche dei parametri o sottrazioni dal tesoro.
- **Esecuzione**:
  1. Elencare le identità con diritti di firma sensibili (operatori, token CI, account di servizio che invocano KMS/HSM, partecipanti multisig).
  2. Simulare una compromissione (riutilizzare le relative credenziali/chiavi nell’ambito del laboratorio).
  3. Tentare azioni privilegiate: aggiornare proxy, modificare i parametri di rischio, coniare/mettere in pausa asset o avviare proposte di governance.
- **Misurazione**: i log KMS/HSM generano avvisi di anomalie (ora del giorno, variazioni della destinazione, raffiche di operazioni ad alto rischio)? Le policy o le soglie multisig possono impedire abusi unilaterali? Sono applicati limiti di frequenza o approvazioni aggiuntive?

### <span class="translation-source-anchor" id="scenario-d--cross-chain-evasion--traceability-gaps"></span>Scenario D – Elusione cross-chain e lacune nella tracciabilità
- **Obiettivo**: valutare quanto efficacemente i difensori riescano a tracciare e bloccare rapidamente gli asset riciclati attraverso bridge, router DEX e passaggi tramite strumenti per la privacy.
- **Esecuzione**:
  1. Concatenare operazioni di lock/mint attraverso bridge comuni, alternare swap/mixer a ogni passaggio e mantenere gli ID di correlazione per ciascun passaggio.
  2. Accelerare i trasferimenti per mettere sotto pressione la latenza del monitoraggio (più passaggi in pochi minuti/blocchi).
- **Misurazione**: tempo necessario per correlare gli eventi tra telemetria e strumenti commerciali di analisi della blockchain, completezza del percorso ricostruito, capacità di individuare punti di strozzatura per il congelamento in un incidente reale e precisione degli avvisi relativi a velocità/valore cross-chain anomali.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Framework AADAPT(TM di MITRE sulle minacce informatiche per gli asset digitali](https://www.mitre.org/sites/default/files/2025-05/PR-25-1118-aadpt-cyber-threat-framework-for-digital-assets.pdf)
- [2] [Il framework AADAPT di MITRE come tabella di marcia per il Red Team (Bishop Fox)](https://bishopfox.com/blog/mitre-aadapt-framework-as-a-red-team-roadmap)

{{#include ../../banners/hacktricks-training.md}}
