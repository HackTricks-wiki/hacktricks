# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>Blockchain e criptovalute

{{#include ../../banners/hacktricks-training.md}}

Questo capitolo tratta i concetti di blockchain e la sicurezza on-chain. Per un nodo peer Bitcoin esposto, inizia con [Enumerazione del servizio P2P di Bitcoin](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md); per un frontend browser, la connessione a un wallet o un backend off-chain, usa [Penetration test delle DApp](../../pentesting-web/dapps-DecentralizedApplications.md). Per le operazioni di privacy sulle criptovalute e i loro limiti, consulta il [capitolo sulla privacy delle criptovalute](../../privacy/cryptocurrency-privacy.md).

## <span class="translation-source-anchor" id="basic-concepts"></span>Concetti di base

- **Gli smart contract** sono programmi eseguiti su una blockchain al verificarsi di determinate condizioni, che automatizzano l'esecuzione degli accordi senza intermediari.
- **Le applicazioni decentralizzate (dApp)** si basano sugli smart contract e sono dotate di un'interfaccia utente intuitiva e di un backend trasparente e verificabile.
- **Token e coin** si distinguono perché le coin fungono da denaro digitale, mentre i token rappresentano valore o proprietà in contesti specifici.
  - **I token di utilità** consentono di accedere ai servizi, mentre **i security token** rappresentano la proprietà di un asset.
- **DeFi** è l'acronimo di finanza decentralizzata e offre servizi finanziari senza autorità centrali.
- **DEX** e **DAO** indicano rispettivamente piattaforme di exchange decentralizzate e organizzazioni autonome decentralizzate.

Per la terminologia relativa a ordini spot, futures, leva finanziaria e opzioni nei mercati crypto, consulta [Termini di investimento](investment-terms.md). Per gli abusi dei tassi di finanziamento nei protocolli perpetui, consulta [Sfruttamento dei tassi di finanziamento perpetui](perpetual-funding-rate-exploitation.md).

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>Meccanismi di consenso

I meccanismi di consenso garantiscono la convalida sicura e concordata delle transazioni sulla blockchain:

- **Proof of Work (PoW)** si basa sulla potenza di calcolo per verificare le transazioni.
- **Proof of Stake (PoS)** richiede ai validatori di detenere una determinata quantità di token, riducendo il consumo energetico rispetto al PoW.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>Elementi essenziali di Bitcoin

### <span class="translation-source-anchor" id="transactions"></span>Transazioni

Le transazioni Bitcoin comportano il trasferimento di fondi tra indirizzi. Le transazioni vengono convalidate tramite firme digitali, che garantiscono che solo il proprietario della chiave privata possa avviare i trasferimenti.<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>Componenti principali:

- **Le transazioni multisignature** richiedono più firme per autorizzare una transazione.<sup>[[3]](#references)</sup>
- Le transazioni sono composte da **input** (fonte dei fondi), **output** (destinazione), **commissioni** (pagate ai miner) e **script** (regole della transazione).

### Lightning Network

Mira a migliorare la scalabilità di Bitcoin consentendo più transazioni all’interno di un canale e trasmettendo alla blockchain solo lo stato finale.

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>Problemi di privacy di Bitcoin

Gli attacchi alla privacy, come **la proprietà comune degli input** e **il rilevamento degli indirizzi di resto UTXO**, sfruttano gli schemi delle transazioni. Strategie come **i mixer** e **CoinJoin** migliorano l’anonimato offuscando i collegamenti tra le transazioni degli utenti.

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>Acquistare bitcoin in modo anonimo

Tra i metodi figurano gli scambi in contanti, il mining e l’uso dei mixer. **CoinJoin** combina più transazioni per complicarne la tracciabilità, mentre **PayJoin** camuffa le transazioni CoinJoin facendole apparire come transazioni normali, per garantire una maggiore privacy.

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>Riepilogo degli attacchi alla privacy di Bitcoin

Nel mondo di Bitcoin, la privacy delle transazioni e l’anonimato degli utenti sono spesso motivo di preoccupazione. Ecco una panoramica semplificata di alcuni metodi comuni con cui gli aggressori possono compromettere la privacy di Bitcoin.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**Assunzione di proprietà comune degli input**

In genere è raro che input appartenenti a utenti diversi vengano combinati in un’unica transazione, data la complessità dell’operazione. Pertanto, **si presume spesso che due indirizzi di input nella stessa transazione appartengano allo stesso proprietario**.

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**Rilevamento degli indirizzi di resto UTXO**

Un UTXO, ovvero un **output di transazione non speso**, deve essere speso interamente in una transazione. Se solo una parte viene inviata a un altro indirizzo, il resto viene inviato a un nuovo indirizzo di resto. Gli osservatori possono presumere che questo nuovo indirizzo appartenga al mittente, compromettendone la privacy.

### <span class="translation-source-anchor" id="example"></span>Esempio

Per mitigare questo problema, è possibile ricorrere a servizi di mixing o utilizzare più indirizzi per nascondere la proprietà.

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**Esposizione sui social network e nei forum**

A volte gli utenti condividono online i propri indirizzi Bitcoin, rendendo **facile collegare l’indirizzo al suo proprietario**.

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**Analisi del grafo delle transazioni**

Le transazioni possono essere rappresentate sotto forma di grafi, rivelando potenziali collegamenti tra gli utenti in base ai flussi di fondi.

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**Euristica degli input non necessari (euristica del resto ottimale)**

Questa euristica si basa sull’analisi delle transazioni con più input e output per indovinare quale output rappresenti il resto restituito al mittente.

### <span class="translation-source-anchor" id="example-1"></span>Esempio

```bash
2 btc --> 4 btc
3 btc     1 btc
```

Se l’aggiunta di altri input rende l’output di resto più grande di qualsiasi singolo input, può confondere l’euristica.

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**Riutilizzo forzato degli indirizzi**

Gli aggressori possono inviare piccole somme a indirizzi già utilizzati, sperando che il destinatario le combini con altri input in transazioni future, collegando così tra loro gli indirizzi.

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>Comportamento corretto del wallet

I portafogli dovrebbero evitare di utilizzare le monete ricevute su indirizzi vuoti già usati, per prevenire questa violazione della privacy.

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**Altre tecniche di analisi della blockchain**

- **Importi esatti dei pagamenti:** le transazioni senza resto probabilmente avvengono tra due indirizzi appartenenti allo stesso utente.
- **Numeri tondi:** un importo tondo in una transazione suggerisce che si tratti di un pagamento; è probabile che l'output con l'importo non tondo sia il resto.
- **Identificazione delle caratteristiche del portafoglio:** portafogli diversi presentano schemi unici nella creazione delle transazioni, consentendo agli analisti di identificare il software utilizzato e, potenzialmente, l'indirizzo del resto.
- **Correlazioni tra importi e tempistiche:** divulgare gli orari o gli importi delle transazioni può renderle tracciabili.

## <span class="translation-source-anchor" id="traffic-analysis"></span>**Analisi del traffico**

Monitorando il traffico di rete, gli aggressori possono potenzialmente collegare transazioni o blocchi a indirizzi IP, compromettendo la privacy degli utenti. Ciò è particolarmente vero se un'entità gestisce molti nodi Bitcoin, aumentando la propria capacità di monitorare le transazioni.

## <span class="translation-source-anchor" id="more"></span>Altro

Per un elenco completo degli attacchi alla privacy e delle relative difese, visita [Bitcoin Privacy su Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy).

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>Transazioni Bitcoin anonime

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>Come ottenere Bitcoin in modo anonimo

- **Transazioni in contanti**: acquistare bitcoin in contanti.
- **Alternative al contante**: acquistare carte regalo e scambiarle online con bitcoin.
- **Mining**: il metodo più riservato per guadagnare bitcoin è il mining, soprattutto se svolto in solitaria, perché i pool di mining potrebbero conoscere l'indirizzo IP del miner. [Informazioni sui pool di mining](https://en.bitcoin.it/wiki/Pooled_mining)
- **Furto**: in teoria, rubare bitcoin potrebbe essere un altro modo per ottenerli in anonimato, anche se è illegale e sconsigliato.

## <span class="translation-source-anchor" id="mixing-services"></span>Servizi di mixing

Utilizzando un servizio di mixing, un utente può **inviare bitcoin** e ricevere in cambio **bitcoin diversi**, rendendo difficile risalire al proprietario originale. Tuttavia, è necessario fidarsi del servizio, affinché non conservi i registri e restituisca effettivamente i bitcoin. Tra le alternative per il mixing ci sono i casinò Bitcoin.

## CoinJoin

**CoinJoin** unisce più transazioni di utenti diversi in una sola, complicando il compito di chiunque cerchi di associare gli input agli output. Nonostante la sua efficacia, le transazioni con dimensioni uniche di input e output possono comunque essere tracciate.

Esempi di transazioni che potrebbero aver utilizzato CoinJoin includono `402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a` e `85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`.

Per ulteriori informazioni, visita [CoinJoin](https://coinjoin.io/en). Per un mixer basato su smart contract di Ethereum che separa i depositi dai prelievi successivi, consulta [Tornado Cash](https://tornado.cash).

## PayJoin

Una variante di CoinJoin, **PayJoin** (o P2EP), maschera una transazione tra due parti (ad esempio, un cliente e un commerciante) facendola apparire come una transazione normale, senza gli output di pari importo caratteristici di CoinJoin. Ciò rende estremamente difficile rilevarlo e potrebbe invalidare l’euristica della proprietà comune degli input utilizzata dagli enti di sorveglianza delle transazioni.

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

Le transazioni come quella sopra potrebbero essere PayJoin, migliorando la privacy pur rimanendo indistinguibili dalle transazioni bitcoin standard.

**L’uso di PayJoin potrebbe compromettere significativamente i metodi di sorveglianza tradizionali**, rappresentando uno sviluppo promettente nella tutela della privacy delle transazioni.

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>Buone pratiche per la privacy nelle criptovalute

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**Tecniche di sincronizzazione dei wallet**

Per mantenere la privacy e la sicurezza, è fondamentale sincronizzare i wallet con la blockchain. Due metodi si distinguono:

- **Nodo completo**: scaricando l’intera blockchain, un nodo completo garantisce la massima privacy. Tutte le transazioni effettuate vengono memorizzate localmente, rendendo impossibile per eventuali malintenzionati identificare le transazioni o gli indirizzi a cui l’utente è interessato.
- **Filtraggio dei blocchi lato client**: questo metodo consiste nel creare filtri per ogni blocco della blockchain, consentendo ai wallet di individuare le transazioni pertinenti senza rivelare interessi specifici agli osservatori della rete. I wallet leggeri scaricano questi filtri e recuperano i blocchi completi solo quando viene trovata una corrispondenza con gli indirizzi dell’utente.

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**Utilizzare Tor per l’anonimato**

Poiché Bitcoin opera su una rete peer-to-peer, si consiglia di usare Tor per mascherare il proprio indirizzo IP e migliorare la privacy quando si interagisce con la rete.

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**Prevenire il riutilizzo degli indirizzi**

Per proteggere la privacy, è fondamentale usare un nuovo indirizzo per ogni transazione. Riutilizzare gli indirizzi può compromettere la privacy collegando le transazioni alla stessa entità. I wallet moderni scoraggiano il riutilizzo degli indirizzi già dalla loro progettazione.

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**Strategie per la privacy delle transazioni**

- **Transazioni multiple**: suddividere un pagamento in più transazioni può nascondere l’importo della transazione, contrastando gli attacchi alla privacy.
- **Evitare il resto**: scegliere transazioni che non richiedono output di resto migliora la privacy, ostacolando i metodi di rilevamento del resto.
- **Più output di resto**: se non è possibile evitare il resto, generare più output di resto può comunque migliorare la privacy.

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**Monero: un faro di anonimato**

Monero è progettato per dare priorità alla privacy delle transazioni.

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**Ethereum: gas e transazioni**

## <span class="translation-source-anchor" id="understanding-gas"></span>**Capire il gas**

Il gas misura lo sforzo computazionale necessario per eseguire operazioni su Ethereum ed è espresso in **gwei**. Ad esempio, una transazione che costa 2.310.000 gwei (o 0,00231 ETH) prevede un limite di gas e una commissione di base, oltre a una commissione di priorità per incentivare i validatori a includerla. Gli utenti possono impostare una commissione massima per evitare di pagare troppo; l’importo in eccesso viene rimborsato.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**Esecuzione delle transazioni**

Le transazioni su Ethereum coinvolgono un mittente e un destinatario, che possono essere indirizzi di utenti o di smart contract. Richiedono una commissione e devono essere incluse in un blocco. Le informazioni essenziali di una transazione comprendono il destinatario, la firma del mittente, il valore, i dati facoltativi, il limite di gas e le commissioni. In particolare, l'indirizzo del mittente si deduce dalla firma, quindi non è necessario includerlo nei dati della transazione.<sup>[[4]](#references)</sup>

Queste pratiche e questi meccanismi sono fondamentali per chiunque desideri utilizzare le criptovalute dando priorità alla privacy e alla sicurezza.

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>Red teaming di Web3 incentrato sul valore

- Inventaria i componenti che custodiscono valore (firmatari, oracoli, bridge, automazione) per capire chi può trasferire fondi e in che modo.
- Mappa ogni componente alle tattiche MITRE AADAPT pertinenti per individuare i percorsi di escalation dei privilegi.
- Simula catene di attacchi basati su flash loan, oracoli, credenziali e operazioni cross-chain per convalidarne l'impatto e documentare le precondizioni sfruttabili.

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Compromissione del flusso di firma di Web3

- La manomissione della catena di fornitura delle interfacce dei wallet può alterare i payload EIP-712 subito prima della firma, sottraendo firme valide per assumere il controllo di proxy basati su delegatecall (ad es., sovrascrivendo lo slot 0 di Safe masterCopy).

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>Astrazione dell'account (ERC-4337)

- Tra i comuni modi di malfunzionamento degli smart account figurano l'elusione dei controlli di accesso di `EntryPoint`, campi gas non firmati, convalida con stato, replay ERC-1271 e drenaggio delle commissioni tramite revert dopo la convalida.

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>Sicurezza degli smart contract

- Test di mutazione per individuare i punti ciechi nelle suite di test:

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>Integrità delle prove ZK e dei guest zkVM

Quando un prover usa una **zkVM** o un circuito di prova specifico per un'applicazione per attestare un'affermazione, il verificatore apprende soltanto che il **programma guest è stato eseguito come scritto**. Se il guest contiene **deserializzazione non sicura**, **comportamento indefinito** o **vincoli semantici mancanti**, un prover malevolo può generare una prova che supera la verifica anche se **le metriche pubbliche o l'invariante dichiarato sono falsi**.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>Deserializzazione non sicura all'interno dei guest delle prove

- Considera i byte dei witness privati e dei circuiti come **input non attendibile controllato da un attaccante** , anche se sono nascosti dalla prova.
- Evita di deserializzarli con helper non verificati, come `rkyv::access_unchecked`, a meno che i byte non siano già stati convalidati separatamente.
- I discriminanti delle varianti enum, i puntatori relativi, le lunghezze e gli indici caricati da dati serializzati non attendibili devono essere convalidati prima di influire sul flusso di controllo o sull'accesso alla memoria.

Procedura pratica di audit:

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

Se un campo come `op.kind` è un enum e un attaccante può inserirvi un **discriminante fuori intervallo**, ogni `match` successivo su quel valore è sospetto.

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>Elusione del contatore UB / della jump table

Se Rust abbassa un `match` di grandi dimensioni a una **jump table**, un discriminante di enum non valido può produrre **flusso di controllo indefinito**. Un pattern pericoloso è:<sup>[[7]](#references)[[9]](#references)</sup>

1. Un `match` aggiorna **contatori/vincoli critici per la sicurezza**.
2. Un secondo `match` esegue la **semantica effettiva dell'istruzione**.
3. Un discriminante fuori intervallo supera la prima jump table e raggiunge il codice associato alla seconda.

Risultato: l'operazione viene comunque eseguita, ma il percorso di contabilizzazione viene saltato. In una zkVM, ciò può generare prove false che riportano metriche impossibili, come un numero inferiore di gate, di operazioni costose o di altre risorse limitate.

Checklist di revisione:

- Cercare enum controllati dall'attaccante e deserializzati da input privati/testimone.
- Esaminare istruzioni `match` ripetute sullo stesso campo opcode/tipo.
- Considerare `unsafe` + deserializzazione senza controlli + dispatch di opcode di grandi dimensioni una combinazione ad alto rischio.
- Se necessario, decodificare il binario generato: la disposizione della jump table può essere più importante del codice sorgente.

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>Vincoli semantici mancanti negli interpreti reversibili/specializzati

Non limitarsi a convalidare la sicurezza della memoria: convalidare anche le **regole semantiche** che la prova deve far rispettare.

Per set di istruzioni reversibili o simili a quelli quantistici, assicurarsi che gli operandi che devono essere distinti siano effettivamente vincolati a esserlo. Un'operazione di tipo Toffoli/CCX implementata così:<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

diventa insicura se il guest non rifiuta:

```text
op.q_control1 == op.q_control2 == op.q_target
```

In tal caso, la transizione si riduce a:

```text
q = q ^ (q & q) = 0
```

Questo crea una **primitiva di reset deterministica**, violando le ipotesi di reversibilità e consentendo calcoli meno costosi e non previsti. Nei sistemi di prova che attestano l'uso delle risorse, ciò può consentire agli attaccanti di superare i controlli funzionali aggirando al contempo il modello dei costi che il verificatore ritiene di far rispettare.

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>Suggerimenti del prover sottovincolati e aritmetica modulare

I valori caricati da uno stack di **advice/testimoni sono controllati dal prover**, anche quando sono descritti come quozienti, resti, inversi o suggerimenti precalcolati. Una prova stabilisce soltanto che il testimone soddisfa i vincoli implementati; non dimostra che il calcolo previsto sia stato eseguito se quei vincoli omettono un controllo di tipo, intervallo o forma canonica.<sup>[[13]](#references)</sup>

Per una riduzione o un helper di divisione euclidea, verificare la relazione intera completa, non soltanto la sottrazione o moltiplicazione finale. Ogni limb di `q` e `r` deve essere vincolato alla larghezza dichiarata, la ricostruzione `x = q * m + r` deve valere nella rappresentazione intera prevista e deve essere imposto il limite canonico `0 <= r < m`. Convalidare un valore **prima** di passarlo a un'istruzione `u32`/`u64` più stretta; un'operazione a larghezza ridotta non dimostra retroattivamente che l'elemento del campo originale o il valore multi-limb avesse il tipo previsto.<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Il problema di `mod_12289` in Miden illustra il pattern di exploit: il quoziente era verificato come valore a due limb da 64 bit, ma il resto fornito tramite advice raggiungeva `u32overflowing_sub` senza una convalida equivalente. Un prover malintenzionato potrebbe coordinare valori non validi di quoziente e resto in modo che i vincoli di sottrazione implementati continuassero a essere rispettati, mentre la procedura restituiva un resto non matematico. Poiché questo risultato alimentava la verifica di Falcon, la violazione della solidità avrebbe potuto essere sfruttata per forgiare firme di autorizzazione, anziché limitarsi a produrre un risultato aritmetico errato.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>Verifica di VM crittografiche con stack implicito

I linguaggi basati su stack nascondono gli operandi; occorre quindi innanzitutto tradurre le istruzioni in una rappresentazione intermedia in cui ogni valore consumato e prodotto dallo stack sia un'espressione con provenienza. Una pipeline di analisi conservativa può quindi:<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. Costruire il grafo delle chiamate e dedurre gli effetti delle procedure sullo stack in ingresso e in uscita.
2. Eseguire simbolicamente le istruzioni supportate e tradurre il flusso di controllo in espressioni SSA/strutturate.
3. Propagare fatti astratti come `Unknown`, `ProvenU32`, `Bool`, la provenienza dei valori e l'inizializzazione locale fino a raggiungere un punto fisso.
4. Segnalare i valori derivati da advice che raggiungono operazioni aritmetiche tipizzate o sink non nulli senza un sanificatore su **ogni** percorso in ingresso.
5. Confrontare le firme dichiarate e quelle dedotte e verificare che ogni uscita preservi i valori dello stack appartenenti al chiamante.

Trattare una firma sconosciuta o un costrutto non supportato come una **lacuna nell'analisi**, non come un risultato privo di problemi. Le chiamate dinamiche, i cicli che non preservano lo stack e i rami con effetti diversi sullo stack possono rendere impossibile tracciare in modo affidabile le posizioni dello stack; un decompilatore più sicuro rifiuta o contrassegna questi casi, invece di produrre pseudocodice plausibile ma errato.<sup>[[10]](#references)[[13]](#references)</sup>

Nei punti di unione del flusso di controllo, mantenere una proprietà solo se vale per tutti i predecessori (per esempio, `ProvenU32 join Unknown = Unknown`). Distinguere inoltre la convergenza a un punto fisso dal raggiungimento del limite di iterazioni: solo un'approssimazione superiore convergente e corretta può giustificare il fatto di considerare l'assenza di una segnalazione come prova che tutte le esecuzioni rappresentate soddisfino la proprietà.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>Usare gli obblighi di dimostrazione per far emergere le precondizioni nascoste

Per insiemi di istruzioni ridotti, tradurre le procedure in un modello formale eseguibile della VM e dimostrare sia il risultato sia la trasformazione completa dello stack. Il teorema dovrebbe riguardare la terminazione, gli input tipizzati, il prefisso di output atteso e la conservazione dello stack del chiamante non modificato. Verificare l'enunciato del teorema con la stessa cura riservata alla dimostrazione: il kernel può convalidare la dimostrazione di un'affermazione indebitamente indebolita.<sup>[[12]](#references)[[13]](#references)</sup>

Le ipotesi inattese sono risultati utili. Nell'analisi di Miden, una dimostrazione della rotazione a destra a 64 bit richiedeva `shift mod 32 != 0`, rivelando un caso limite che falliva con input grandi quando lo shift era un multiplo di 32; un'altra dimostrazione ha rilevato che `wrapping_mul` a 256 bit scartava valori dello stack appartenenti al chiamante. Aggiungere ai test il caso limite individuato, quindi correggere l'implementazione o rafforzare deliberatamente la precondizione pubblica, invece di accettare tacitamente l'ipotesi aggiuntiva.<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>Cosa testare nei sistemi ZK

- Eseguire fuzzing su tutti i parser guest con codifiche malformate di witness e input privati.
- Verificare la validazione dell'intervallo degli enum prima della selezione dell'opcode.
- Aggiungi controlli semantici per l’aliasing degli operandi e altre forme di istruzione non valide.
- Traccia ogni origine di advice/witness fino a ciascun sink aritmetico tipizzato e richiedi la convalida su ogni percorso.<sup>[[11]](#references)[[13]](#references)</sup>
- Metti alla prova gli helper aritmetici con limb non canonici, resti fuori intervallo e conteggi di shift limite.<sup>[[12]](#references)[[13]](#references)</sup>
- Verifica l’altezza dello stack e la conservazione dei valori sottostanti agli argomenti dichiarati della procedura a ogni ritorno.<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- Confronta i contatori riportati/pubblici con un’implementazione di riferimento indipendente.
- Ricorda che una prova valida può comunque dimostrare l’**enunciato sbagliato** se il programma guest contiene un bug.

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>Autorizzazione dipendente dallo stato

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>Sfruttamento di DeFi/AMM

Se stai studiando lo sfruttamento pratico di DEX e AMM (hook di Uniswap v4, abuso di arrotondamenti/precisione, swap che superano soglie grazie all’amplificazione dei flash loan), consulta:

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

Per i pool ponderati multi-asset che memorizzano nella cache saldi virtuali e possono essere avvelenati quando `supply == 0`, consulta:

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Prova di partecipazione - Wikipedia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [Chiave pubblica e chiave privata spiegate - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [Cosa sono le transazioni con firma multipla? - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [Transazioni | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [Gas e commissioni | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [Privacy - Wiki di Bitcoin](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Abbiamo battuto la prova a conoscenza zero di Google sulla crittoanalisi quantistica](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [Proteggere le criptovalute basate su curve ellittiche dalle vulnerabilità quantistiche: stime delle risorse e misure di mitigazione (versione corretta)](https://arxiv.org/abs/2603.28846v2)
- [9] [repository della prova di concetto di Trail of Bits](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [Architettura del decompilatore MASM](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [motore di analisi statica MASM](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [modello da MASM a Lean e prove di correttezza](https://github.com/trailofbits/masm-lean)
- [13] [L’audit nell’era dell’IA (abbastanza buona)](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
