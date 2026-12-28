# <span class="translation-source-anchor" id="anonymous-payment-technique-catalog"></span>Catalogo delle tecniche di pagamento anonimo

{{#include ../banners/hacktricks-training.md}}

Questo catalogo tratta le **famiglie** di pagamento, dal contante ordinario fino alla moneta elettronica con firma cieca e all’offuscamento delle blockchain pubbliche. «Anonimo» significa sempre anonimo rispetto a un osservatore specifico. Un commerciante, un emittente, una zecca, un exchange, un analista di blockchain, un fornitore di rete, un datore di lavoro e un osservatore fisico vedono fatti diversi.

Le procedure descritte di seguito riguardano fondi leciti, dichiarazioni veritiere e acquisti autorizzati. Le tecniche il cui scopo nei casi citati era il riciclaggio, l’elusione delle sanzioni o la frode d’identità vengono spiegate e individuate, ma la procedura è un’esercitazione forense simulata, non un’istruzione per commettere il reato.

## <span class="translation-source-anchor" id="coverage-matrix"></span>Matrice di copertura

| Famiglia | Principale proprietà di privacy | Principale osservatore/rapporto di fiducia | Trattamento |
|---|---|---|---|
| Contanti e mezzi equivalenti | nessuna registrazione remota nella rete di pagamento | destinatario e ambiente fisico | procedura lecita |
| Valore prepagato/in buoni o voucher | separa il riscatto dalla carta principale | venditore, emittente e servizio di riscatto | procedura lecita, variabile a seconda della giurisdizione |
| Carta virtuale/tokenizzata | nasconde il PAN riutilizzabile o separa i commercianti | emittente/rete/wallet identificano comunque il pagatore | procedura lecita |
| App di pagamento/intermediario | il commerciante può vedere un alias o un intermediario | l’app raccoglie dati sull’identità, sul dispositivo e sulle transazioni | riferimento per il confronto |
| Igiene di Bitcoin/Pagamenti silenziosi | pseudonimi e non collegabilità del destinatario | grafo pubblico e confine tra portafoglio e rete | implementabile |
| PayJoin/CoinJoin | indebolisce le euristiche di proprietà comune/collegamento | partecipanti/coordinatore/rete/grafo pubblico | implementabile ove supportato; revisione legale |
| Lightning/BOLT 12 | instradamento off-chain e riduzione del percorso del destinatario | endpoint, hop, servizi e grafo dei canali | implementabile ove supportato |
| Monero/Zcash/MWEB | riservatezza on-chain a livello di protocollo | acquisizione, endpoint, rete e confini restano esposti | implementabile dove legale/supportato |
| applicazione ZK su Ethereum | nasconde il collegamento tra una dichiarazione/azione specifica | input pubblici, RPC, relayer e app | specifico dell’applicazione |
| Cashu/Fedimint/Taler | privacy del pagatore con firma cieca | custodia e confini di conio/federazione/exchange | emerging/deployment-specific |
| Stablecoin | regolamento digitale pratico | catena trasparente più congelamento/controllo dell’emittente | non è una base anonima |
| Swaps/bridges/DEX | trasferisce valore tra asset e blockchain | entrambi i grafi, contratti e provider | meccanismi forensi; solo normali scambi leciti |
| Mixers/peel/structuring | aumenta l’ambiguità/la complessità del grafo | grafo di entrata/uscita e registri del servizio | solo esercizio di rilevamento sintetico |
| Nominees/mules/OTC/fronts | inserisce intermediari umani/commerciali | facilitatori, banche, comunicazioni | solo analisi dell’abuso criminale |
| Indirizzi di pagamento riutilizzabili/occulti | un nuovo indirizzo del destinatario per ogni pagamento | annuncio/notifica pubblica e confini del wallet | implementabile se supportato |
| Sidechain/canale di stato riservato | nasconde importo/asset o aggiornamenti intermedi | peer, bridge/federazione e regolamento del ciclo di vita | specifico del protocollo |
| Fatturazione tramite operatore, open banking o piattaforma | nasconde al commerciante la carta principale | l’operatore, la banca/PISP o la piattaforma identifica il cliente | normale pagamento identificato |
| Credito reciproco/regolamento netto | meno registrazioni di regolamento esterno | l’operatore del registro privato dispone della mappatura completa | solo partecipanti identificati |

## <span class="translation-source-anchor" id="cash"></span>Contanti

**Meccanismi:** il valore fisico al portatore passa di mano senza autorizzazione online dell’emittente né registro pubblico.

**Vantaggi:** il commerciante non deve conoscere l’identità bancaria o della carta; nessuna cronologia delle transazioni a distanza; modalità ampiamente comprensibile e definitiva.

**Svantaggi:** solo di persona; furto o smarrimento; controlli su resto, ricevute, numeri di serie o segnalazioni; prelievo, telecamere, testimoni e luogo possono comunque collegare il pagante.

**Procedura:** (1) verificare che il contante sia legale/accettato e controllare eventuali limiti d’importo o obblighi di segnalazione; (2) prelevarlo o riceverlo legalmente e conservare registrazioni contabili private; (3) pagare un commerciante normale senza fornire inutilmente dati di programmi fedeltà o identificativi di account; (4) richiedere solo la ricevuta necessaria; (5) evitare di fornire dati di spedizione/account se non sono necessari per l’acquisto; (6) registrare internamente la legittima finalità aziendale.

**Rilevamento:** riconciliare cassa, ricevute e inventario, nonché telecamere e registri degli accessi, secondo le policy applicabili; verificare rimborsi in contanti insoliti o importi ripetuti appena inferiori alle soglie di controllo, senza considerare di per sé sospetto il normale uso del contante.

## <span class="translation-source-anchor" id="money-order-postal-order-cashier-instrument-and-cash-on-delivery"></span>Vaglia, vaglia postale, titolo di pagamento circolare e pagamento alla consegna

**Meccanismi:** un emittente regolamentato converte contanti o fondi di un conto in un titolo numerato intestato a un beneficiario; il pagamento alla consegna posticipa l’incasso al momento della consegna.

**Vantaggi:** il destinatario potrebbe non ricevere il numero del conto bancario o della carta principale del pagante; utilizzabile quando non è possibile inviare contanti a distanza; ricevuta chiara.

**Svantaggi:** l’emittente/rivenditore conserva i dati di acquisto e identità nei casi previsti; tracciamento tramite numero di serie; destinatario/indirizzo di consegna; rischio di smarrimento/frode e restrizioni regionali; in genere non è anonimo.

**Procedura:** (1) verificare le regole dell’emittente, i limiti, i requisiti d’identificazione e l’accettazione da parte del destinatario; (2) acquistare con informazioni veritiere e fondi legali; (3) compilare subito beneficiario e importo; (4) conservare numero di serie e ricevuta; (5) usare una modalità di consegna tracciata adeguata al valore; (6) riconciliare incasso/rimborso.

**Rilevamento:** registrazioni di acquisto/incasso dell’emittente, numero di serie del titolo, rivenditore/telecamera, spedizione e account del destinatario; segnalare alterazioni, numeri di serie duplicati e incassi rapidi in luoghi geograficamente incoerenti.

## <span class="translation-source-anchor" id="open-loop-prepaid-card"></span>Carta prepagata a circuito aperto

**Meccanismi:** una credenziale di valore memorizzato con marchio di un circuito autorizza le transazioni attingendo a un saldo prepagato anziché a un conto di credito principale.

**Vantaggi:** limita l’esposizione e le perdite del commerciante; separa il commerciante dal PAN principale; utilizzabile online dove accettata.

**Svantaggi:** registrazioni di acquisto/attivazione/ricarica/registrazione e del dispositivo; KYC e limiti variabili; problemi con l’indirizzo di fatturazione; restrizioni su prelievi/rimborsi; «senza nome» non significa senza registrazioni dell’emittente.

**Procedura:** (1) verificare l’identità attuale dell’emittente, le commissioni, i requisiti KYC, l’area geografica e il supporto per acquisti online/ricorrenti; (2) acquistare tramite un venditore autorizzato con fondi legali; (3) registrare dati veritieri quando richiesto; (4) usare per un solo ambito/finalità; (5) non suddividere le ricariche per eludere i controlli né dichiarare una residenza falsa; (6) conservare le prove di acquisto/spesa e chiudere o smaltire la carta secondo i termini dell’emittente.

**Rilevamento:** correlare venditore/attivazione, finanziamento, dispositivo/IP, autorizzazione del commerciante, verifiche del saldo e incasso/rimborso. Contano più gli schemi di comportamento che l’etichetta «prepagata».

## <span class="translation-source-anchor" id="closed-loop-gift-card-voucher-and-transferable-service-credit"></span>Carta regalo a circuito chiuso, buono e credito di servizio trasferibile

**Meccanismi:** il valore numerato è riscattabile solo presso un singolo commerciante/servizio o ecosistema. I crediti per ricariche telefoniche, giochi o negozi sono varianti.

**Vantaggi:** il commerciante destinatario potrebbe vedere solo il codice/saldo; impatto limitato in caso di compromissione; facile da regalare e da separare dal budget.

**Contro:** venditore e servizio registrano acquisto/attivazione/riscatto; account/dispositivo/consegna restano collegabili; truffe, sconti sulla rivendita e limiti di scadenza/area geografica; scarsi diritti al rimborso.

**Procedura:** (1) acquistare solo tramite canali autorizzati; (2) annotare il valore del codice senza esporre il segreto; (3) evitare di associare un account fedeltà identificativo se non necessario; (4) riscattare tramite un account/contesto separato e legittimo del commerciante; (5) conservare la ricevuta finché l'accettazione non è confermata; (6) non acquistare mai codici in risposta a richieste indesiderate di «tasse/assistenza/riscatto».

**Rilevamento:** orario di emissione/riscatto del codice, convergenza di dispositivi/account, acquisti in blocco o con schemi basati su soglie, un dispositivo che controlla molti saldi e riscatti rapidi da località distanti.

## <span class="translation-source-anchor" id="cryptocurrency-funded-card-or-gift-code-broker"></span>Intermediario di carte o codici regalo finanziati con criptovalute

**Meccanismo:** un intermediario accetta criptovalute ed emette una carta, un voucher o un codice del commerciante. Si tratta di una conversione tra circuiti: il commerciante vede un normale valore su carta/regalo, mentre l'intermediario collega il deposito on-chain all'emissione e alla consegna.

**Pro:** il commerciante non riceve l'indirizzo del wallet usato per il finanziamento; utile presso commercianti legittimi che non accettano criptovalute; valore memorizzato limitato.

**Contro:** non è anonimo nei confronti dell'intermediario/emittente; requisiti KYC, sanzioni, regole di cambio e del programma della carta; grafico pubblico dei depositi; account/dispositivo/email e riscatto del codice ricollegano le due parti; rischio di truffa/insolvenza.

**Procedura:** (1) verificare la persona giuridica, l'emittente della carta, le giurisdizioni supportate, i requisiti KYC, le commissioni e la politica di rimborso; (2) usare solo fondi leciti e documentati; (3) provare il taglio più piccolo; (4) verificare le restrizioni di circuito/commerciante prima dell'acquisto; (5) conservare sia la transazione blockchain sia la ricevuta dell'intermediario ai fini contabili; (6) non usare mai un intermediario che prometta frodi d'identità, elusione delle sanzioni o prelievi «non tracciabili».

**Rilevamento:** correlare gli indirizzi di deposito dell'intermediario, importo/orario univoci, account/dispositivo e autorizzazione della carta emessa o riscatto del codice regalo; i registri dell'emittente e dell'intermediario collegano la blockchain pubblica al commerciante.

## <span class="translation-source-anchor" id="virtual-or-merchant-locked-card"></span>Carta virtuale o vincolata a un commerciante

**Meccanismo:** l'emittente associa un PAN/token generato all'account reale, spesso imponendo limiti al commerciante, all'importo o alla scadenza.

**Pro:** impedisce di divulgare un PAN riutilizzabile; compartimentazione per commerciante; limiti di spesa e revoca semplice; controlli antifrode consolidati.

**Contro:** l'emittente conosce comunque il pagatore, i fondi, il commerciante, il dispositivo/IP e l'orario; il commerciante vede l'account/la consegna; alcuni rimborsi/addebiti ricorrenti non vanno a buon fine; non è anonima.

**Procedura:** (1) usare la funzione ufficiale dell'emittente regolamentato; (2) creare una carta per un singolo commerciante/rapporto; (3) impostare il limite minimo utile e la scadenza; (4) fornire dati di fatturazione corretti ove richiesto; (5) verificare la causale sull'estratto conto e le modalità di rimborso; (6) bloccare/eliminare la carta dopo il saldo finale, conservando le prove di verifica.

**Rilevamento:** corrispondenza tra token e account presso l'emittente, autorizzazione del commerciante, dispositivo e consegna. I responsabili della difesa usano segnali di riutilizzo specifico per commerciante, frequenza delle operazioni e acquisizione dell'account.

## <span class="translation-source-anchor" id="mobile-wallet-network-token"></span>Token di rete per wallet mobile

**Meccanismo:** la tokenizzazione dei pagamenti EMV sostituisce il PAN con una credenziale vincolata, spesso associata a un dispositivo, un commerciante o uno scenario di pagamento.<sup>[[1]](#references)</sup>

**Pro:** il commerciante non riceve il PAN riutilizzabile; la crittografia del dispositivo/i dati dinamici riducono la clonazione; revocabile senza sostituire la carta.

**Contro:** emittente, servizio di tokenizzazione, piattaforma del wallet e circuito conservano associazioni e transazioni; l'account della piattaforma/dispositivo e la posizione possono identificare il pagatore.

**Procedura:** (1) registrare una carta legittima nel wallet ufficiale; (2) proteggere l'account della piattaforma/il dispositivo con un'autenticazione forte; (3) verificare il token del dispositivo/le ultime cifre al momento dell'acquisto; (4) disattivare la geolocalizzazione/l'analisi non necessarie, ove supportato; (5) rimuovere immediatamente i dispositivi persi e i relativi token; (6) controllare i registri dell'emittente e del wallet.

**Rilevamento:** richiedente del token/criptogramma del dispositivo e associazione presso l'emittente, telemetria del wallet/account, terminale del commerciante e prove fisiche.

## <span class="translation-source-anchor" id="payment-app-marketplace-wallet-and-centralized-intermediary"></span>App di pagamento, portafoglio di marketplace e intermediario centralizzato

**Meccanismo:** il servizio gestisce account e trasferimenti al proprio interno o tramite circuiti bancari e di carte; l’esercente può vedere un alias, mentre il servizio vede entrambe le parti.

**Vantaggi:** praticità, procedure di contestazione/rimborso; il destinatario non vede necessariamente i dati bancari o della carta.

**Svantaggi:** grafico centralizzato di identità, relazioni sociali, transazioni e dispositivi; blocchi e richieste delle autorità; le controparti possono esporre il profilo; l’uso dei dati può andare oltre quanto necessario per il pagamento.<sup>[[2]](#references)</sup>

**Procedura:** (1) leggere le condizioni su identità, privacy, conservazione dei dati e protezione degli acquirenti; (2) ridurre al minimo la sincronizzazione facoltativa di profilo e contatti; (3) usare un account separato e veritiero solo se consentito dalle condizioni; (4) attivare l’autenticazione a più fattori e gli avvisi; (5) verificare il destinatario e la privacy della causale e del profilo; (6) esportare i dati e scollegare gli account non più utilizzati.

**Rilevabilità:** account presso il fornitore, dispositivo/IP, rete dei contatti, versamenti/prelievi, causali e dati dell’esercente. Un alias garantisce pseudonimato nei confronti della controparte, non anonimato nei confronti della piattaforma.

## <span class="translation-source-anchor" id="bank-transfer-ach-wire-and-instant-account-payment"></span>Bonifico bancario, ACH, bonifico internazionale e pagamento istantaneo da conto

**Meccanismo:** gli istituti regolamentati trasferiscono valore tra conti identificati e si scambiano i dati di pagamento richiesti.

**Vantaggi:** rapidità, tracciabilità, reversibilità in casi limitati, registrazioni dettagliate; i numeri di conto virtuali possono ridurre i dati comunicati all’esercente.

**Svantaggi:** banche e gestori dei pagamenti conoscono entrambe le parti; estratti conto e causali; non è anonimo; dati transfrontalieri e requisiti AML/Travel Rule.

**Procedura:** usare solo quando la tracciabilità è accettabile: verificare autonomamente il beneficiario, ridurre al minimo i dati facoltativi nella causale, usare un conto o riferimento virtuale fornito dalla banca, se disponibile, attivare gli avvisi, conservare la fattura e riconciliare i movimenti.

**Rilevabilità:** registrazioni bancarie e di pagamento deterministiche, beneficiario/proprietà del conto, dispositivo/sessione e controlli antifrode. È una configurazione di base, non una tecnica di anonimato.

## <span class="translation-source-anchor" id="account-and-merchant-compartmentation"></span>Separazione di account ed esercenti

**Meccanismo:** identità/account legittimi, alias e-mail, carte e contesti di consegna separati impediscono agli esercenti non correlati di collegare facilmente le attività, mentre l’emittente o il soggetto che li gestisce mantiene la corrispondenza tra essi.

**Vantaggi:** riduce i rischi derivanti da violazioni e collegamenti tra esercenti; è facile da verificare; è compatibile con i pagamenti regolamentati.

**Svantaggi:** il fornitore continua a collegare i compartimenti; telefono o dispositivo di recupero, IP e spedizione possono ricondurli alla stessa persona; le condizioni potrebbero vietare più account.

**Procedura:** (1) definire un unico scopo; (2) creare solo alias/sottoconti conformi alle condizioni; (3) usare un token o una carta specifici per l’esercente; (4) disattivare la personalizzazione di contatti e annunci tra account; (5) tenere un registro cifrato dei collegamenti, accessibile al responsabile; (6) dismettere gli identificativi una volta terminati i periodi necessari per rimborsi e conservazione.

**Rilevabilità:** i fornitori collegano dati di recupero, dispositivo, finanziamento e IP; gli esercenti collegano consegna, browser e comportamento dell’account. Chi si occupa di difesa dovrebbe distinguere la legittima separazione dei compartimenti dalla frode basata su identità sintetiche.

## <span class="translation-source-anchor" id="controlled-red-team-procurement"></span>Acquisti controllati per esercitazioni red team

**Meccanismo:** il SOC non è a conoscenza di un acquisto, mentre il responsabile dell’esercitazione conserva la corrispondenza con l’entità legale, l’operatore e l’infrastruttura.

**Vantaggi:** esercitazione realistica di rilevamento; nessuna esposizione personale; immediata deconfliction e verifica.

**Svantaggi:** non è anonimo nei confronti dell’organizzazione o del fornitore; comporta un onere di governance; rischio di fuga di informazioni se il registro dei collegamenti è gestito in modo improprio.

**Procedura:** (1) assegnare una carta/un portafoglio/un budget dell’organizzazione dedicato all’incarico; (2) separare i ruoli di acquirente e operatore; (3) registrare risorsa, importo, servizio, scopo e data di cessazione; (4) conservare la corrispondenza per l’attribuzione, limitando l’accesso al responsabile; (5) non usare mai identità false, prestanome o fondi rubati; (6) comunicare e riconciliare gli indicatori e i rimborsi alla chiusura.

**Rilevamento:** il controller associa la fattura del provider all’asset; il SOC verifica la possibilità di individuare l’asset in modo indipendente tramite dominio, certificato, hosting e traffico, anziché tramite i dati dei titolari di carta.

## <span class="translation-source-anchor" id="bitcoin-address-hygiene-and-coin-control"></span>Igiene degli indirizzi Bitcoin e controllo delle monete

**Meccanismi:** indirizzi di ricezione nuovi, etichettatura locale e spesa selettiva degli UTXO riducono il riutilizzo degli indirizzi e la fusione accidentale di compartimenti su un registro pubblico.

**Vantaggi:** ampiamente supportato; con custodia autonoma; evita i collegamenti pubblici più semplici.

**Svantaggi:** tutte le transazioni e gli importi restano pubblici; input condivisi, resto e tempistiche possono collegare le attività, così come il consolidamento successivo; restano tracce di acquisizione, RPC e rete.

**Procedura:** (1) installare/verificare un wallet aggiornato; (2) eseguire il backup e testare il recupero del seed; (3) usare un nuovo indirizzo per ogni fattura; (4) etichettare localmente la fonte e lo scopo; (5) usare il controllo delle monete per evitare di fondere i contesti; (6) preferire un nodo locale o una connessione attenta alla privacy; (7) controllare il resto e le commissioni e conservare la documentazione contabile prevista dalla legge.<sup>[[3]](#references)</sup>

**Rilevamento:** grafo degli indirizzi, euristiche sugli input condivisi e sul resto con margine d’incertezza, importi e orari esatti, consolidamento, depositi presso servizi, tempistiche di trasmissione tramite nodo/RPC e registri off-chain.

## <span class="translation-source-anchor" id="bitcoin-silent-payments"></span>Pagamenti silenziosi Bitcoin

**Meccanismi:** BIP 352 consente al destinatario di pubblicare un codice statico, mentre i mittenti derivano output Taproot univoci tramite ECDH; gli osservatori esterni non possono collegare direttamente gli output al codice.<sup>[[4]](#references)</sup>

**Vantaggi:** identificativo pubblico riutilizzabile senza riutilizzare gli indirizzi; nessuna richiesta interattiva di indirizzo o output di notifica; si confonde con gli output Taproot.

**Svantaggi:** costo di scansione per il destinatario; supporto variabile nei wallet; grafo degli importi e dei mittenti e spese restano pubblici; il server d’indicizzazione può osservare le scansioni.

**Procedura:** (1) selezionare un wallet aggiornato compatibile con BIP 352; (2) eseguire il backup e testare il recupero del descriptor e della scansione; (3) generare un codice etichettato, se supportato; (4) autenticare il codice pubblicato; (5) il mittente verifica gli input e invia una piccola transazione di prova; (6) il destinatario esegue la scansione, preferibilmente tramite il proprio nodo; (7) mantenere separati gli UTXO ricevuti.

**Rilevamento:** per progettazione, non è possibile identificarli in modo affidabile dal solo output; gli analisti si basano sugli input del mittente, su importo e orario, sulle spese successive e sui registri di wallet, rete, indicizzazione e controparte.

## PayJoin

**Meccanismi:** pagante e beneficiario contribuiscono con i propri input a un’unica transazione di pagamento, mettendo in discussione l’assunto che tutti gli input appartengano allo stesso proprietario.<sup>[[5]](#references)</sup>

**Vantaggi:** pagamento ordinario con maggiore privacy; offre vantaggi al grafo più ampio indebolendo un’euristica comune; non richiede partecipanti con output di pari importo.

**Svantaggi:** richiede interazione e supporto; disponibilità dell’endpoint del destinatario; importo e transazione finale pubblici; metadati d’implementazione e di fallback.

**Procedura:** (1) verificare che entrambi i wallet aggiornati supportino la stessa versione di PayJoin; (2) autenticare la fattura e l’endpoint; (3) iniziare dalla URI di pagamento del wallet abilitata per PayJoin; (4) controllare l’importo finale e la commissione e firmare solo gli input previsti; (5) evitare modifiche manuali alla transazione; (6) verificare la trasmissione e la ricezione; (7) annotare la procedura di fallback in caso di mancata negoziazione.

**Rilevamento:** gli analisti della blockchain non devono applicare il clustering degli input condivisi; l’endpoint o il provider potrebbero registrare la negoziazione; usare evidenze del wallet e della rete e delle spese successive, non la sola struttura della transazione.

## CoinJoin

**Meccanismi:** più partecipanti creano collaborativamente una transazione con numerosi input e output, spesso di taglio uguale, aumentando l’ambiguità sulla corrispondenza tra input e output.

**Vantaggi:** maggiore ambiguità on-chain; esistono soluzioni con custodia autonoma; struttura dei round misurabile.

**Svantaggi:** metadati di coordinatore/peer/rete; commissioni/liquidità; schema delle transazioni identificabile; il resto potenzialmente tossico e il consolidamento successivo annullano i vantaggi; disponibilità legale e dei provider variabile.

**Procedura:** (1) verificare la disponibilità attuale del wallet/coordinatore e la legalità; (2) installare il wallet ufficiale ed eseguire un backup; (3) usare solo UTXO leciti; (4) comprendere il modello di denominazioni, commissioni e coordinatore; (5) mantenere resto e output misti etichettati e separati; (6) non consolidarli mai insieme; (7) instradare il traffico di rete secondo quanto supportato ufficialmente e conservare la contabilità.

**Rilevamento:** identificare la struttura collaborativa senza presumere un reato; calcolare le possibili corrispondenze e l'insieme di anonimato, quindi osservare resto/consolidamento, confini dei servizi e registri di rete/coordinatore.

## Lightning Network

**Meccanismi:** i pagamenti HTLC attraversano canali instradati tramite onion routing; la maggior parte dei dettagli dei pagamenti non viene pubblicata sulla blockchain, mentre lo sono i finanziamenti/le chiusure e le informazioni pubbliche sui canali.

**Vantaggi:** rapido, commissioni basse; normalmente gli intermediari vedono solo le tratte adiacenti; i dettagli dei pagamenti ordinari restano fuori dalla blockchain.

**Svantaggi:** mittente/destinatario e prima/ultima tratta sanno di più; probing, tempistiche, grafo dei canali, liquidità/registri di wallet e LSP; i wallet custodial identificano gli utenti.

**Procedura:** (1) scegliere consapevolmente tra self-custody e custodia; (2) verificare il ripristino di wallet/seed/canali; (3) usare una fattura per l'importo esatto del pagamento; (4) preferire canali privati/funzionalità LSP solo dopo aver valutato i compromessi; (5) proteggere l'IP del nodo con Tor supportato, se necessario; (6) evitare di riutilizzare fatture che identificano l'utente; (7) tenere la contabilità dei canali e dei pagamenti.<sup>[[6]](#references)</sup>

**Rilevamento:** registri di nodi/LSP/custodi, grafo dei canali/probing, errori e tempistiche dei pagamenti, finanziamento/chiusura on-chain; l'assenza di transazioni pubbliche non significa assenza di registri.

## <span class="translation-source-anchor" id="bolt-12-offers-and-route-blinding"></span>Offerte BOLT 12 e offuscamento del percorso

**Meccanismi:** un'offerta riutilizzabile genera nuove fatture e può pubblicizzare percorsi offuscati, così che chi paga non debba conoscere il nodo o il percorso non offuscato del destinatario.

**Vantaggi:** privacy del destinatario; punto di ricezione riutilizzabile per donazioni/pagamenti, senza fattura statica; si integra con l'onion routing di Lightning.

**Svantaggi:** il supporto varia da wallet a wallet; endpoint, tratte selezionate e finanziamento restano visibili; un contatto pubblico o un endpoint di rete possono reidentificare il destinatario.

**Procedura:** (1) confermare il supporto BOLT 12 compatibile; (2) autenticare l'offerta; (3) richiedere una nuova fattura; (4) controllare importo/emittente/ricorrenza; (5) pagare tramite il wallet; (6) verificare il comportamento di ricezione/rimborso; (7) ridurre al minimo alias del nodo e contatti e conservare la contabilità.<sup>[[7]](#references)</sup>

**Rilevamento:** telemetria di wallet/LSP e della prima/ultima tratta, account di distribuzione dell'offerta, tempistiche/importo e grafo dei finanziamenti; l'offuscamento del percorso limita intenzionalmente ciò che vede chi paga.

## Monero

**Meccanismi:** gli indirizzi stealth monouso nascondono il collegamento al destinatario, RingCT nasconde gli importi e le firme ad anello offrono ambiguità sul mittente.

**Vantaggi:** la privacy è predefinita sulla blockchain; riservatezza di mittente/destinatario/importo; ecosistema maturo di wallet e nodi dedicati.

**Svantaggi:** registri di acquisto/conversione in valuta fiat ed endpoint/rete/controparti; il nodo remoto vede le richieste e l'IP; supporto degli exchange e trattamento giuridico variabili; piccoli errori operativi possono comunque collegare i contesti.

**Procedura:** (1) acquistare legalmente e conservare la documentazione di costo/origine; (2) installare/verificare un wallet ufficiale mantenuto; (3) fare un backup e testare il seed; (4) usare un nodo locale o un percorso documentato per nodi remoti tramite Tor/I2P; (5) usare un nuovo sottoindirizzo per ogni pagante/fattura; (6) etichettare i contesti localmente; (7) divulgare prove di transazione/accesso di visualizzazione solo consapevolmente.<sup>[[8]](#references)</sup>

**Rilevamento:** concentrarsi su prove provenienti da exchange/esercente/dispositivo/rete e wallet sequestrati; l'uso del protocollo da solo non è sospetto e la blockchain pubblica espone intenzionalmente meno informazioni.

## <span class="translation-source-anchor" id="zcash-fully-shielded-orchard"></span>Orchard con schermatura completa di Zcash

**Meccanismo:** le prove a conoscenza zero convalidano i trasferimenti schermati mentre mittente, destinatario e importo sono cifrati; i pool trasparenti e i passaggi tra pool restano pubblici.

**Vantaggi:** forte riservatezza on-chain per i trasferimenti schermati; le chiavi di visualizzazione possono consentire audit con ambito limitato; validità imposta dal protocollo.

**Svantaggi:** il supporto di wallet ed exchange e la scelta effettiva del pool variano; la tempistica e il valore dei passaggi attraverso i confini sono correlabili; restano esposti rete/RPC ed endpoint.

**Procedura:** (1) scegli un wallet Orchard aggiornato, con schermatura predefinita; (2) verifica ed esegui il backup; (3) procurati ZEC legalmente; (4) ricevi su un Unified Address supportato e verifica il pool; (5) preferisci trasferimenti da schermato a schermato; (6) usa una soluzione di privacy di rete supportata; (7) prova la divulgazione della chiave di visualizzazione con un wallet di piccolo importo prima dell'audit.<sup>[[9]](#references)</sup>

**Rilevamento:** confini trasparenti e registri dei servizi, metadati del wallet e della rete e chiavi di visualizzazione, se fornite legalmente; non presumere che tutti i pagamenti tramite Unified Address siano stati schermati.

## <span class="translation-source-anchor" id="mimblewimble-and-litecoin-mweb"></span>Mimblewimble e MWEB di Litecoin

**Meccanismo:** le transazioni riservate nascondono gli importi e l'aggregazione in stile Mimblewimble elimina la cronologia convenzionale ricca di indirizzi; Litecoin implementa un blocco di estensione opzionale accanto alla propria catena trasparente.

**Vantaggi:** importi riservati e maggiore fungibilità nel dominio privato; potatura/aggregazione efficiente.

**Svantaggi:** il passaggio facoltativo dentro o fuori dal peg è pubblico e correlabile; supporto di wallet ed exchange; differenze nel modello interattivo e degli indirizzi; dati di rete e di acquisizione.

**Procedura:** (1) scegli un wallet aggiornato con supporto esplicito per MWEB; (2) verifica ed esegui il backup, quindi prova con un piccolo importo; (3) procurati i fondi legalmente; (4) trasferiscili in MWEB e verifica il dominio del saldo; (5) effettua transazioni solo con un destinatario compatibile; (6) evita di uscire subito dal peg in modo riconoscibile; (7) conserva registri privati per l'audit.<sup>[[10]](#references)</sup>

**Rilevamento:** tempistica e valore pubblici delle operazioni in entrata e in uscita dal peg, dati di exchange/wallet/nodo e spese trasparenti successive; i dettagli dei trasferimenti riservati interni sono intenzionalmente limitati.

## <span class="translation-source-anchor" id="ethereum-zero-knowledge-privacy-applications"></span>Applicazioni per la privacy a conoscenza zero su Ethereum

**Meccanismo:** un circuito dimostra un'affermazione — appartenenza, titolarità valida di una nota o autorizzazione — senza rivelare il segreto; un contratto verificatore controlla la prova. Depositi, prelievi, input pubblici, eventi e gas possono comunque rivelare collegamenti.

**Vantaggi:** divulgazione selettiva programmabile; applicazioni con insiemi anonimi; regole verificabili senza rivelare tutti i dati.

**Svantaggi:** bug nei contratti o nei circuiti; insieme di anonimato ridotto; confini pubblici; RPC/IP/sessione/analisi/finanziamento del gas; rischi legali e relativi a sanzioni e applicazioni.

**Procedura:** (1) definisci con precisione cosa nasconde la prova; (2) usa un'applicazione sottoposta ad audit e aggiornata, ove legale; (3) esamina gli input e gli eventi pubblici, nonché le regole per depositi e prelievi; (4) separa il wallet operativo dalla sponsorizzazione del gas secondo quanto previsto dal protocollo; (5) usa un percorso RPC/di rete attento alla privacy; (6) prova con un importo ridotto; (7) conserva la documentazione di conformità.<sup>[[11]](#references)</sup>

**Rilevamento:** eventi dei contratti, tempistica/valore di depositi e prelievi, relayer/paymaster, RPC/sessione, archiviazione/analisi del frontend e successivo passaggio attraverso exchange o commercianti. Non affermare che la prova ZK nasconda campi dichiarati pubblici.

## <span class="translation-source-anchor" id="stablecoins"></span>Stablecoin

**Meccanismo:** i token vengono trasferiti su una blockchain pubblica; gli emittenti centralizzati possono congelarli/inserirli in una lista nera o riscattarli da conti identificati.

**Vantaggi:** stabilità dei prezzi, liquidità e supporto dei commercianti; regolamento rapido; contabilità semplice.

**Contro:** grafo trasparente di indirizzi/importi/contratti; fondi per il gas; identità/controllo dell’emittente e dell’exchange; verifica delle sanzioni; anonimato generalmente scarso.

**Procedura:** trattarlo come un pagamento identificato: usare un nuovo indirizzo aziendale solo per compartimentare, verificare il contratto e la rete del token, provare con un piccolo importo, proteggere il wallet, usare un RPC affidabile o un nodo locale, conservare documentazione su giustificazione e provenienza e verificare le parti richieste.

**Rilevamento:** grafo completo degli eventi del token, elenco/azioni di congelamento dell’emittente, relazioni tra exchange, RPC, dispositivi e finanziamento del gas.

## <span class="translation-source-anchor" id="cashu-chaumian-e-cash"></span>E-cash Chaumiano Cashu

**Meccanismo:** una zecca firma alla cieca segreti al portatore generati dal client, coperti dalle riserve Bitcoin/Lightning della zecca; può impedire la doppia spesa senza collegare direttamente l’emissione al riscatto successivo.

**Pro:** token al portatore senza account; trasferimento peer-to-peer istantaneo; la zecca non può collegare direttamente il prelievo con firma cieca alla spesa; i token possono essere trasferiti come dati o QR.

**Contro:** custodia/solvibilità/censura da parte della zecca; perdita/furto dei dati al portatore; limiti di taglio, tempistica e Lightning; metadati di rete; ecosistema software ancora agli inizi.<sup>[[12]](#references)</sup>

**Procedura:** (1) usare prima una zecca di test ufficiale o un importo minimo sacrificabile; (2) installare un wallet mantenuto e provare i limiti del backup/ripristino; (3) autenticare la zecca e verificare custodia/commissioni; (4) coniare un piccolo importo; (5) inviare il token tramite un canale privato autenticato o QR; (6) il destinatario scambia il token prima di considerarlo definitivo; (7) riscattare e riconciliare. Non conservare mai importi significativi presso una zecca non affidabile.

**Rilevamento:** la zecca vede rete, limiti di emissione/riscatto/Lightning e insieme dei token spesi, ma la firma cieca elimina il collegamento diretto ai token; endpoint/messaggi e importi o tempistiche distintivi possono ripristinare i collegamenti.

## <span class="translation-source-anchor" id="fedimint-federated-e-cash"></span>E-cash federato Fedimint

**Meccanismo:** un quorum di custodi detiene le riserve e firma alla cieca l’e-cash; i trasferimenti interni al portatore sono privati rispetto ai custodi, mentre i gateway Lightning fanno da ponte per i pagamenti esterni.

**Pro:** custodia distribuita; trasferimenti interni privati; governance comunitaria; nessun singolo custode controlla le riserve sotto la soglia.

**Contro:** rischi legati a quorum dei custodi/custodia/software; il gateway osserva fatture e tempistiche; limiti di deposito/prelievo; complessità nel recupero dello stato del client.

**Procedura:** (1) verificare l’invito alla federazione, i custodi, il quorum e la giurisdizione; (2) installare un client mantenuto e provare il ripristino; (3) depositare un piccolo importo lecito; (4) usare nuove richieste di pagamento interne; (5) considerare il gateway un osservatore per Lightning; (6) provare il riscatto; (7) conservare la documentazione sulla provenienza e fiscale al di fuori dei dati pubblici di pagamento.<sup>[[13]](#references)</sup>

**Rilevamento:** la federazione vede emissioni e riscatti aggregati, i gateway vedono le fatture esterne, Bitcoin/Lightning mostrano i limiti e le prove relative a endpoint/comunicazioni possono collegare i trasferimenti interni.

## GNU Taler

**Meccanismo:** l’e-cash con firma cieca integrato con le banche mira a mantenere anonimo il pagatore nei confronti dei commercianti, rendendo al contempo responsabili i commercianti e tracciabili i redditi.

**Pro:** privacy del pagatore integrata nella progettazione; valuta ordinaria; responsabilità dei commercianti/rimborsi; nessun token speculativo necessario.

**Contro:** disponibilità limitata; l’exchange/la banca vede il finanziamento; il commerciante vede ordine/consegna; rischi relativi al token al portatore del wallet e al ripristino; operatori regolamentati.

**Procedura:** (1) individuare un exchange/commerciante attivo per la giurisdizione/valuta; (2) leggere le informazioni su KYC/commissioni/privacy; (3) installare il wallet ufficiale; (4) prelevare legalmente da una banca/exchange supportati; (5) esaminare il contratto del commerciante; (6) pagare e conservare ricevuta/dati per i rimborsi; (7) evitare identificativi di sessione del commerciante non necessari.<sup>[[14]](#references)</sup>

**Rilevamento:** prelievi da banche/exchange e depositi presso esercenti sono punti di controllo identificabili; ordine, dispositivo e consegna dell’esercente, oltre alla tempistica, possono essere correlati anche quando le monete sono offuscate.

## <span class="translation-source-anchor" id="cross-chain-bridge-atomic-swap-and-decentralized-exchange"></span>Bridge cross-chain, atomic swap ed exchange decentralizzato

**Meccanismi:** un contratto/servizio blocca o brucia un asset e ne rilascia/conia un altro, oppure le controparti effettuano uno scambio atomico. Questo interrompe la visione di un singolo registro, ma non la continuità economica.

**Vantaggi:** interoperabilità tra asset e reti; può evitare un custode centralizzato; normale utilizzo per portafogli/liquidità.

**Svantaggi:** entrambe le blockchain sono pubbliche; importi/valori, commissioni, liquidità e contratti consentono correlazioni; registri di bridge/relayer/frontend/RPC; rischi legati a smart contract/controparti e rischi normativi.

**Procedura per gli swap leciti:** (1) verificare il contratto/servizio ufficiale e la disponibilità legale; (2) esaminare custodia/audit/commissioni/slippage; (3) effettuare una piccola transazione di prova; (4) annotare entrambi gli ID delle transazioni e il tasso; (5) proteggere le autorizzazioni; (6) verificare l’asset di destinazione e revocare le autorizzazioni non necessarie. Non usare gli swap per mascherare la provenienza dei fondi.

**Rilevamento:** eventi di deposito/prelievo del bridge, importi univoci al netto delle commissioni, sequenza temporale, liquidità, relayer/RPC/frontend e successivi depositi presso servizi.

## <span class="translation-source-anchor" id="centralized-mixer-or-tumbler"></span>Mixer o tumbler centralizzato

**Meccanismi:** un servizio riceve depositi in un pool e in seguito restituisce unità diverse, nel tentativo di oscurare la corrispondenza diretta tra input e output.

**Vantaggi:** in teoria, può aumentare l’ambiguità delle transazioni.

**Svantaggi:** l’operatore può rubare i fondi o registrare i dati; analisi di tempi e valori in entrata/uscita; rischio di violazioni delle sanzioni, di attività di trasmissione di denaro e di responsabilità penale; i sequestri possono rivelare le corrispondenze; rischio di segnalazione o rifiuto dei fondi.

**Procedura:** non viene fornita alcuna guida operativa per il mixing. Riprodurre il grafo in sicurezza estendendo [Lab 6](authorized-adversary-emulation-labs.md#lab-6-synthetic-peel-chain-and-bridge-graph): creare depositi sintetici, output aggregati, commissioni e ritardi; fornire agli analisti corrispondenze incomplete; misurare quali euristiche funzionano, quindi rivelare la verità di riferimento.

**Rilevamento:** identificazione di wallet/contratti del servizio, insiemi di candidati per entrate e uscite, importi/commissioni/tempistiche, riutilizzo degli indirizzi di deposito, registri sequestrati o forniti dal provider e consolidamento successivo. Indicare quando l’attribuzione è probabilistica.

## <span class="translation-source-anchor" id="peel-chains-fan-outfan-in-and-structuring"></span>Catene peel, fan-out/fan-in e strutturazione

**Meccanismi:** transazioni ripetute prelevano piccoli pagamenti dal resto, suddividono il valore tra molti indirizzi, riconvergono verso indirizzi raccoglitori oppure frazionano gli importi per evitare controlli.

**Vantaggi:** aumentano il carico di lavoro per gli analisti meno esperti e il numero di indirizzi.

**Svantaggi:** continuità riconoscibile di valore/ritmo/transazioni; consolidamento e punti di accesso ai servizi; la strutturazione può essere di per sé illegale; commissioni ed errori operativi.

**Procedura:** usare solo dati sintetici in formato CSV o su testnet: generare una fonte di grandi dimensioni, archi ripetuti di pagamento/resto, rami paralleli e un unico raccoglitore; aggiungere esempi simili a quelli di exchange legittimi; calibrare il rilevamento e documentare i falsi positivi.

**Rilevamento:** continuità del grafo, schemi ripetuti di resto, ritmo, importi appena inferiori alle soglie di controllo, punti di accesso comuni ai servizi e registri off-chain. I wallet hot degli exchange possono presentare schemi simili, quindi il contesto è indispensabile.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="nominee-money-mule-otc-broker-and-front-company"></span>Prestafronte, money mule, broker OTC e società di comodo

**Meccanismi:** un’altra persona, account o società riceve, converte o spende i fondi, inserendo livelli legali e operativi tra chi li controlla e la transazione.

**Vantaggi per un avversario:** il titolare indicato dell’account non identifica subito chi lo controlla; può fare da tramite tra contanti, criptovalute, beni e giurisdizioni.

**Contro:** esposizione a frodi d’identità e riciclaggio di denaro; ogni partecipante aggiunge comunicazioni, dati bancari/aziendali/fiscali/di spedizione, commissioni, incongruenze e testimoni; il riutilizzo dei facilitatori crea nodi centrali.

**Procedura:** non replicare con persone o account reali. Crea un grafo sintetico con controllore, reclutatore, prestanome, operatore OTC, società di comodo e beneficiario; inserisci collegamenti tra dispositivi, IP, messaggi e conti bancari; chiedi agli investigatori di distinguere il titolare dell’account dal controllore e di registrare il livello di affidabilità delle prove.

**Rilevamento:** dispositivo/IP/dati di recupero condivisi, beneficiario o velocità delle transazioni insoliti, molti mittenti non correlati, trasferimenti immediati a valle, incongruenze tra società, amministratore e fatture, comunicazioni e consegna di contanti o beni.

## <span class="translation-source-anchor" id="nfts-gambling-merchant-goods-and-refund-loops"></span>NFT, gioco d’azzardo, beni commerciali e cicli di rimborso

**Meccanismi:** il valore viene convertito in un bene con prezzo autodeterminato, saldo di gioco, beni rivendibili o rimborsi, per creare una narrazione diversa della transazione.

**Vantaggi per un avversario:** cambia la forma del bene e introduce intermediari di marketplace o commercianti.

**Contro:** grafi di marketplace/account/dispositivi e di operazioni di wash trading; registri di quote/giocate e rimborsi; prove di consegna/rivendita; commissioni/perdite; responsabilità per frode/riciclaggio.

**Procedura:** nessun flusso operativo di occultamento. Usa dati sintetici di marketplace con scambi tra wallet correlati, prezzi implausibili, gioco minimo, strumenti di rimborso non corrispondenti e spedizioni in comune; convalida il rilevamento anche rispetto a collezionisti e clienti legittimi.

**Rilevamento:** scambi circolari/finanziati da sé, proprietà o finanziamenti comuni, prezzi anomali, rivendita/rimborso immediati, attività economica minima, dispositivi/consegne condivisi e riconvergenza dei proventi.

## <span class="translation-source-anchor" id="physical-bearer-wallet-or-offline-token-transfer"></span>Wallet fisico al portatore o trasferimento offline di token

**Meccanismi:** un dispositivo, supporto cartaceo/QR, strumento fisico al portatore o token di moneta elettronica trasferisce il controllo di un segreto, anziché trasmettere un pagamento al momento della consegna.

**Vantaggi:** nessun evento di rete in tempo reale durante lo scambio; utile offline; custodia fisica simile al contante.

**Contro:** rischio di copia/furto/smarrimento ed esclusività incerta; collegamenti al successivo riscatto/trasmissione; incontro o spedizione fisici; rischio di contraffazione/manomissione.

**Procedura:** (1) usa solo uno strumento/protocollo sottoposto a verifica; (2) inizializzalo/verificane l’autenticità in privato; (3) carica solo un importo legale ridotto; (4) trasferiscilo in un contesto autorizzato e documentato; (5) il destinatario verifica o trasferisce prontamente i fondi, secondo quanto previsto dal protocollo; (6) non presumere mai che il mittente non abbia conservato una copia; (7) registra privatamente le prove di proprietà/fiscali.

**Rilevamento:** acquisto/finanziamento e successivo trasferimento/riscatto, numero di serie del dispositivo/prove di manomissione, registri di consegna/incontro e degli endpoint.

## <span class="translation-source-anchor" id="merchant-scoped-invoice-or-one-time-payment-request"></span>Fattura associata a uno specifico commerciante o richiesta di pagamento monouso

**Meccanismi:** il commerciante crea una richiesta monouso con importo, scadenza e riferimento dell’ordine. Il pagante la salda tramite un circuito supportato senza esporre direttamente al commerciante una credenziale riutilizzabile; l’emittente o il gestore dei pagamenti può comunque identificare entrambe le parti.

**Vantaggi:** limita il riutilizzo delle credenziali e gli identificatori condivisi accidentalmente tra commercianti; importo esatto e scadenza riducono gli errori; compatibile con contabilità e rimborsi ordinari.

**Contro:** fattura, consegna, browser, gestore dei pagamenti ed emittente continuano a collegare l’ordine; un importo/orario univoco può rafforzare la correlazione; i link di pagamento malevoli sono comuni.

**Procedura:** (1) autentica il commerciante in modo indipendente; (2) richiedi una fattura aggiornata con importo, asset/rete e scadenza esatti; (3) controlla la destinazione e le regole di rimborso; (4) paga dal compartimento approvato per l’operazione; (5) verifica che il commerciante riconosca la stessa fattura; (6) conserva la ricevuta e il riferimento della transazione; (7) lascia scadere la richiesta invece di riutilizzarla.

**Rilevamento:** commerciante e gestore dei pagamenti collegano fattura, sessione e regolamento; importi/orari univoci e consegna identificano il pagante. **Wallet/dispositivo acquisito:** la cronologia delle fatture rivela le controparti e lo scopo; riduci al minimo i dati superflui nei memo, cifra il dispositivo e mantieni la contabilità ufficiale nel sistema finanziario controllato.

## <span class="translation-source-anchor" id="prepaid-service-credit-and-capability-token"></span>Credito prepagato per servizi e token di autorizzazione

**Meccanismo:** un servizio converte un pagamento tradizionale in crediti interni con limiti prestabiliti o in una credenziale bearer. L’uso successivo di API o risorse può evitare di presentare la carta originale a ogni richiesta, ma spesso il servizio può associare l’emissione al riscatto.

**Vantaggi:** limita la spesa e le perdite in caso di compromissione; separa gli operatori quotidiani dalla credenziale di pagamento; consente budget e revoche per progetto.

**Svantaggi:** di solito è pseudonimo, non anonimo; il database del servizio, l’IP al momento del riscatto e i modelli d’uso univoci collegano le attività; i token bearer possono essere rubati; per i rimborsi potrebbe essere necessario il pagatore originale.

**Procedura:** (1) acquistare crediti tramite un account dell’organizzazione; (2) creare un progetto e un budget; (3) emettere un token con ambito ristretto e vincoli relativi a servizio, importo e scadenza; (4) conservarlo esclusivamente nel gestore di segreti approvato o nel percorso di identità del carico di lavoro; (5) verificare che venga rifiutato fuori dall’ambito previsto e dopo la scadenza; (6) monitorare i consumi; (7) revocarlo e riconciliare il valore inutilizzato.

**Rilevamento:** il provider può correlare l’account di pagamento, il progetto, l’emissione dei token e il loro utilizzo; i difensori attivano avvisi per cambiamenti geografici o di processo e consumi anomali. **Nodo acquisito:** presumere che il valore residuo della credenziale possa essere speso; usare una scadenza breve, un saldo basso, il vincolo al destinatario e la revoca immediata lato server.

## <span class="translation-source-anchor" id="privacy-pass-or-blinded-authorization-token"></span>Privacy Pass o token di autorizzazione cieco

**Meccanismo:** un emittente produce un token di autorizzazione che tutela la privacy e che un origin può convalidare senza collegare il riscatto all’emissione. Può rappresentare un diritto d’accesso acquistato o un accesso soggetto a limiti di frequenza, ma non è di per sé una valuta generica. L’architettura separa i ruoli di client, attestatore, emittente e origin e avverte che correlazione o collusione basate su IP e tempi possono annullare l’assenza di collegabilità.<sup>[[18]](#references)</sup>

**Vantaggi:** riscatto non collegabile per i servizi supportati; nessun cookie di account riutilizzabile presso l’origin; i token memorizzati nella cache possono separare nel tempo emissione e uso.

**Svantaggi:** specifico per l’applicazione; fiducia nell’emittente/attestatore e suddivisione dell’insieme di anonimato; IP e metadati del browser restano visibili; il furto dei token o tempi di emissione distintivi possono consentire di correlare l’uso.

**Procedura:** (1) usare un’implementazione conforme al tipo di token Privacy Pass pertinente; (2) definire con precisione quale diritto dimostra il token; (3) separare l’amministrazione di emittente e origin quando lo richiede il modello di minaccia; (4) ridurre al minimo i metadati delle challenge; (5) emettere diversi token di prova e riscattarli una sola volta ciascuno presso origin di propria gestione; (6) confrontare i log per individuare identificatori stabili non ammessi; (7) verificare le misure contro replay, scadenza, revoca e abusi.

**Rilevamento:** gli origin vedono l’IP e l’ora del riscatto e la validità del token; emittenti/attestatori vedono il contesto di emissione; gli analisti verificano tempi e partizioni dei metadati senza presumere una violazione crittografica. **Client acquisito:** i token bearer non ancora spesi potrebbero essere utilizzabili; limitarne valore, durata e destinatari e non memorizzare mai insieme a essi la credenziale di pagamento.

## <span class="translation-source-anchor" id="delegated-organization-procurement-or-fiscal-sponsor"></span>Approvvigionamento delegato dell’organizzazione o sponsor fiscale

**Meccanismo:** un team di approvvigionamento autorizzato, un rivenditore o uno sponsor fiscale stipula il contratto e paga, mentre il team operativo riceve un servizio con limiti definiti. Si tratta di separazione dei ruoli con registrazioni veritiere, non di un prestanome o di un’identità falsa.

**Vantaggi:** i fornitori non devono ricevere l’identità di ogni operatore né i dati di pagamento personali; gestione centralizzata di conformità, imposte e rimborsi; budget e dismissione definiti con chiarezza.

**Svantaggi:** lo sponsor conosce il beneficiario e lo scopo; contratti, approvazioni, consegna e account restano; ritardi e commissioni aggiuntivi; separazione inefficace se la stessa persona amministra ogni livello.

**Procedura:** (1) documentare lo scopo aziendale, il beneficiario e l’autorità approvante; (2) scegliere un intermediario approvato dall’organizzazione; (3) stipulare il contratto fornendo dati veritieri; (4) predisporre un sottoaccount limitato al progetto, senza credenziali di pagamento personali; (5) separare gli amministratori finanziari dagli operatori; (6) riconciliare fatture e accessi; (7) terminare sia il servizio sia l’accesso delegato alla chiusura.

**Rilevamento:** i registri di approvvigionamento, del provider di identità, del fornitore e della consegna consentono di ricostruire la catena. **Dispositivo operativo acquisito:** dovrebbe rivelare il progetto del servizio, ma non le credenziali finanziarie; conservare fatture e identità dei pagatori nel sistema finanziario, non sui nodi sul campo.

## <span class="translation-source-anchor" id="escrow-or-conditional-settlement"></span>Deposito a garanzia o regolamento condizionato

**Meccanismo:** un agente di deposito a garanzia affidabile o uno smart contract trattiene il valore finché non vengono soddisfatte condizioni documentate. Può ridurre la divulgazione diretta tra pagatore e beneficiario, mentre il deposito e i circuiti di pagamento sottostanti mantengono la relazione.

**Vantaggi:** protezione in caso di controversie e mancata consegna; pagatore e commerciante possono esporsi reciprocamente meno credenziali riutilizzabili; condizioni di rilascio verificabili.

**Svantaggi:** rischi legati alla custodia o al contratto, commissioni e obblighi di identificazione; i contratti on-chain sono pubblici; i dati relativi a ordini, spedizioni e controversie restano; non si è anonimi per l'intermediario.

**Procedura:** (1) verificare la persona giuridica, la custodia, le commissioni, il foro competente per le controversie e gli asset supportati; (2) definire per iscritto una milestone precisa e una procedura di rimborso; (3) versare i fondi da un conto dell'organizzazione autorizzato; (4) verificare in modo indipendente la ricezione e l'autorizzazione al rilascio; (5) rilasciare i fondi solo dopo aver ottenuto le prove; (6) conservare la documentazione completa di audit; (7) revocare le autorizzazioni o le approvazioni dei contratti non più utilizzate.

**Rilevamento:** gli eventi del conto o del contratto di deposito, gli orari di versamento e rilascio, il beneficiario e i dati sulle controversie rivelano la transazione. **Dispositivo compromesso:** i token di sessione o le approvazioni del contratto potrebbero consentire il rilascio; richiedere un approvatore separato e l'MFA e revocare le sessioni attive in caso di smarrimento.

## <span class="translation-source-anchor" id="batched-or-pooled-organization-settlement"></span>Regolamento aggregato o collettivo dell'organizzazione

**Meccanismo:** numerose obbligazioni autorizzate vengono aggregate e regolate con un numero minore di transazioni bancarie o blockchain, mentre un registro interno riservato assegna le singole quote. L'aggregazione può ridurre i dettagli pubblici per ciascun acquisto, ma il coordinatore conserva l'attribuzione completa.

**Vantaggi:** commissioni inferiori; meno collegamenti nel grafo pubblico; le singole voci non sono visibili agli osservatori pubblici quando gli importi vengono aggregati; contabilità interna semplice.

**Svantaggi:** il coordinatore può osservare tutto ed è un bersaglio di alto valore; importi e tempistiche insoliti possono essere correlati; rischi di custodia e riconciliazione; se abusata, la pratica può sembrare un frazionamento delle transazioni.

**Procedura:** (1) definire i partecipanti e le obbligazioni legittime nel sistema contabile; (2) stabilire una finestra periodica di aggregazione giustificata da esigenze aziendali, non soglie pensate per eludere i controlli; (3) richiedere la doppia approvazione dell'importo aggregato; (4) regolare i pagamenti verso destinatari autenticati; (5) riconciliare ogni singola voce interna con l'aggregato; (6) gestire i rimborsi come rettifiche collegate; (7) proteggere l'accesso al registro e conservarlo secondo le policy.

**Rilevamento:** il registro del coordinatore e i dati di approvazione e dei beneficiari forniscono un quadro certo; gli analisti pubblici usano con cautela il raggruppamento per input, output, importo e orario. **Dispositivo del pagatore compromesso:** dovrebbe contenere solo la sua richiesta di pagamento, non la chiave di firma del fondo comune né il registro dei partecipanti.

## <span class="translation-source-anchor" id="account-abstraction-paymaster-or-sponsored-gas"></span>Paymaster per l'astrazione dell'account o gas sponsorizzato

**Meccanismo:** un relayer/bundler invia un'operazione dello smart account e un paymaster paga le commissioni di transazione, evitando un collegamento diretto tra il wallet dell'utente e il finanziamento del gas nativo. Migliora una proprietà del grafo; l'operazione, il contratto e la telemetria del servizio restano pubblici o osservabili.<sup>[[19]](#references)</sup>

**Vantaggi:** elimina un comune collegamento di finanziamento del gas; consente sponsorizzazioni con ambito limitato e limiti di frequenza; facilita l'onboarding per applicazioni legittime che tutelano la privacy.

**Svantaggi:** paymaster, bundler, RPC o interfaccia front-end possono correlare le richieste; gli eventi del contratto e gli input pubblici restano visibili; le policy di sponsorizzazione identificano un gruppo di utenti; contratti o approvazioni malevoli possono sottrarre asset.

**Procedura:** (1) usare uno smart account e un paymaster sottoposti ad audit e mantenuti aggiornati sulla rete corretta; (2) verificare quali campi sono pubblici e cosa registra lo sponsor; (3) limitare la sponsorizzazione per contratto, funzione e importo, nonce e scadenza; (4) provare con importi ridotti; (5) inviare tramite il percorso previsto dall'applicazione, attento alla privacy; (6) verificare on-chain l'operazione e il pagatore delle commissioni; (7) revocare allowance e chiavi di sessione e conservare la documentazione di conformità.

**Rilevamento:** correlare i log di UserOperation, EntryPoint, paymaster, bundler/RPC e applicazione; raggruppare con cautela le policy di sponsorizzazione identiche. **Wallet compromesso:** le chiavi di sessione e le approvazioni in sospeso potrebbero essere utilizzabili anche senza gas; limitarne rigorosamente l'ambito e revocarle secondo la procedura di recupero dell'account.

## <span class="translation-source-anchor" id="threshold-or-multisignature-payment-authorization"></span>Autorizzazione dei pagamenti a soglia o con firma multipla

**Meccanismo:** per autorizzare una spesa è necessaria una soglia di firmatari indipendenti. Non nasconde la transazione, ma consente di separare l'autorità di pagamento da qualsiasi laptop compromesso, nodo sul campo o singolo operatore.

**Vantaggi:** elevata resistenza alle compromissioni e alle minacce interne; approvazione tracciabile; nessun singolo dispositivo sul campo detiene l'intera autorità di firma; supporta il recupero.

**Contro:** coordinamento e disponibilità; i metadati relativi a firmatari, dispositivi e account possono correlare i partecipanti; una progettazione inadeguata dei backup causa perdite; gli schemi multisig pubblici possono essere identificabili.

**Procedura:** (1) definire i firmatari, la soglia, i limiti e il recupero prima di depositare fondi; (2) inizializzare su hardware/account supportati separati; (3) verificare in modo indipendente gli indirizzi e i backup; (4) concedere ai carichi di lavoro sul campo solo la possibilità di creare richieste non firmate; (5) richiedere una verifica fuori banda del destinatario, dell'importo e della causale; (6) testare il recupero e la perdita di un firmatario con un importo ridotto; (7) sostituire un firmatario dopo una compromissione.

**Rilevamento:** il sistema di approvazione, il dispositivo del firmatario e lo script/contratto pubblico forniscono prove; i difensori inviano avvisi in caso di modifiche alle policy o all'insieme dei firmatari. **Nodo acquisito:** dovrebbe esporre al massimo una chiave di sessione a bassa autorità o una richiesta non firmata; non memorizzare mai insieme il materiale necessario a raggiungere il quorum.

## <span class="translation-source-anchor" id="closed-loop-community-or-event-currency"></span>Valuta comunitaria o per eventi a circuito chiuso

**Meccanismo:** una cooperativa, una conferenza o un ambiente di test privato emette crediti riscattabili solo tra i partecipanti iscritti. I trasferimenti interni possono ridurre l'esposizione alle reti di pagamento globali, mentre l'operatore controlla l'emissione e il riscatto.

**Vantaggi:** ambito economico circoscritto; possibilità di testare esperienze di pagamento offline o rispettose della privacy; minore esposizione delle carte a soggetti esterni; controlli sperimentali chiari.

**Svantaggi:** insieme di anonimato ristretto; operatore ed esercenti osservano le attività; accettazione e riscatto limitati; possono applicarsi norme su licenze, tutela dei consumatori e fiscalità anche ai valori locali.

**Procedura:** (1) richiedere una verifica legale e di conformità e pubblicare le condizioni dell'emittente; (2) iscrivere partecipanti consenzienti al test; (3) limitare l'emissione e vietare usi impropri assimilabili al contante; (4) usare richieste di pagamento nuove e ridurre al minimo gli identificativi pubblici dei partecipanti; (5) registrare le riserve aggregate e le ricevute individuali in forma privata; (6) testare perdita, rimborso e riscatto; (7) chiudere il registro e restituire il valore residuo come promesso.

**Rilevamento:** i registri dell'emittente, delle iscrizioni, degli esercenti e dei riscatti consentono di ricostruire i flussi; trasferimenti circolari insoliti o prelievi rapidi in contanti richiedono una verifica. **Wallet acquisito:** il saldo locale e le controparti potrebbero essere esposti; limitare il valore, cifrare i dati e supportare il congelamento/la riemissione da parte dell'emittente con una registrazione verificabile.

## <span class="translation-source-anchor" id="bitcoin-reusable-payment-codes-and-private-payment-instructions"></span>Codici di pagamento riutilizzabili di Bitcoin e istruzioni di pagamento private

**Meccanismo:** i codici di pagamento BIP 47 usano un identificativo pubblico riutilizzabile e indirizzi di deposito monouso derivati tramite ECDH; BIP 351 definisce un progetto più recente per istruzioni di pagamento private. Riducono il riutilizzo pubblico degli indirizzi, consentendo al destinatario di pubblicare istruzioni di pagamento stabili. Notifiche, supporto del wallet, finanziamento e selezione successiva delle monete continuano a influire sulla privacy.<sup>[[20]](#references)</sup>

**Vantaggi:** una singola istruzione pubblica può generare indirizzi distinti; il destinatario non deve pubblicare l'indirizzo di ogni fattura; i wallet compatibili possono monitorare i pagamenti derivati; utile per donatori/clienti legittimi abituali.

**Svantaggi:** l'interoperabilità tra wallet varia; le transazioni di notifica o la pubblicazione del codice di pagamento rivelano il contesto della relazione; mittente, destinatario e grafo pubblico vedono comunque le transazioni; un consolidamento o una gestione del resto poco attenti annullano i vantaggi.

**Procedura:** (1) verificare che entrambi i wallet mantenuti supportino esattamente la stessa specifica/versione; (2) fare un backup e testare il recupero su un wallet con pochi fondi; (3) autenticare fuori banda il codice di pagamento del destinatario; (4) inviare un piccolo importo di prova per uno scopo legittimo; (5) verificare che sia stato usato un nuovo indirizzo derivato; (6) etichettare localmente la relazione e applicare il controllo delle monete; (7) testare il recupero e il comportamento dei rimborsi prima di farvi affidamento.

**Rilevamento:** gli analisti esaminano gli schemi delle notifiche, i finanziamenti e il resto, i consolidamenti successivi e i confini tra servizi; la pubblicazione del codice pubblico identifica il contesto del destinatario anche se gli indirizzi di deposito sono diversi. **OPSEC resiliente all'acquisizione:** tenere le chiavi di spesa fuori dai dispositivi sul campo ed esporre al massimo una vista delle relazioni di sola osservazione. **Monitoraggio:** inviare avvisi in caso di transazioni di notifica impreviste, indirizzi derivati riutilizzati, errori nei limiti di derivazione o nel recupero del wallet e consolidamenti non pianificati.

## <span class="translation-source-anchor" id="evm-stealth-addresses-erc-5564"></span>Indirizzi stealth EVM (ERC-5564)

**Meccanismo:** un mittente deriva un account stealth monouso dal meta-indirizzo stealth del destinatario e pubblica un annuncio contenente una chiave pubblica effimera e un tag di visualizzazione. Il destinatario esamina gli annunci con una chiave di visualizzazione e deriva la chiave di spesa corrispondente. Il collegamento con il destinatario migliora, ma mittente, importo/token, gas, annuncio e spesa successiva restano visibili.<sup>[[21]](#references)</sup>

**Vantaggi:** nuovo indirizzo destinatario non interattivo; meta-indirizzo riutilizzabile; ruoli di visualizzazione e spesa separati; compatibile con gli asset e le applicazioni EVM supportati.

**Svantaggi:** scansione degli annunci e spam; finanziare il gas per il nuovo indirizzo può ricollegarlo; il mittente conosce il destinatario; token/importo pubblici e consolidamento successivo restano visibili; il supporto di implementazioni e wallet varia.

**Procedura:** (1) per prima cosa, usa un’implementazione sottoposta ad audit e mantenuta, su una rete di test; (2) genera separatamente i dati di visualizzazione e di spesa e fanne una copia di backup; (3) autentica il meta-indirizzo; (4) invia un test di basso valore e un annuncio; (5) scansiona e deriva l’account stealth; (6) verifica il supporto della sponsorizzazione del gas senza creare un collegamento di finanziamento personale; (7) registra i campi pubblici e conserva una contabilità conforme alla legge.

**Rilevamento:** monitora il chiamante dell’annuncio, token/importo, tempistiche, sponsor del gas, spesa e consolidamento; una chiave di visualizzazione può provare la ricezione senza consentire la spesa. **OPSEC resiliente alla cattura:** se supportato, uno scanner connesso alla rete dovrebbe avere solo il ruolo di visualizzazione; conserva altrove le chiavi di spesa e di recupero. **Monitoraggio:** invia avvisi per annunci malformati o spam, accessi alla chiave di visualizzazione, derivazioni di spesa inattese e trasferimenti non autorizzati di output stealth.

## <span class="translation-source-anchor" id="liquid-confidential-transactions"></span>Transazioni confidenziali di Liquid

**Meccanismo:** Liquid nasconde per impostazione predefinita gli importi degli output e i tipi di asset mediante commitment e prove, mentre il grafo delle transazioni, il numero di input/output, la commissione e l’orario del blocco restano visibili. I confini tra peg-in/peg-out e i servizi restano collegabili, e gli utenti possono divulgare selettivamente i dati di blinding.<sup>[[22]](#references)</sup>

**Vantaggi:** importo e tipo di asset confidenziali per impostazione predefinita; regolamento rapido sulla sidechain; audit selettivo tramite chiavi/descrittori di blinding; i valori commercialmente sensibili sono nascosti agli osservatori pubblici.

**Svantaggi:** struttura del grafo e tempistiche restano visibili; fiducia nella federazione/bridge e negli exchange; confini dei peg e output non confidenziali; registri di wallet/nodi/rete; mittente e destinatario conoscono la propria transazione.

**Procedura:** (1) scegli un wallet Liquid mantenuto e verifica il modello di backup; (2) usa testnet o una piccola somma lecita; (3) ricevi su un indirizzo confidenziale e verifica che il wallet contrassegni l’output come nascosto; (4) invia una transazione confidenziale di prova; (5) controlla quali campi dell’explorer restano pubblici; (6) esporta solo la prova di blinding limitata all’ambito necessario per l’audit; (7) documenta i confini tra peg ed exchange e riconcilia i fondi.

**Rilevamento:** analizza il grafo/la commissione/l’orario visibili, i registri di peg ed exchange, i metadati di rete e le prove successive di unblinding; non dedurre l’importo o l’asset nascosti. **OPSEC resiliente alla cattura:** separa il seed di spesa, i dati di blinding/visualizzazione e le operazioni in sola lettura. **Monitoraggio:** invia avvisi per indirizzi non confidenziali usati per errore, richieste di peg sconosciute, modifiche ai descrittori ed esportazioni non autorizzate di chiavi di unblinding.

## <span class="translation-source-anchor" id="general-payment-or-state-channel"></span>Canale di pagamento generico o di stato

**Meccanismo:** i partecipanti bloccano fondi, scambiano aggiornamenti di stato off-chain firmati e pubblicano on-chain solo lo stato di apertura, chiusura o contestazione. I pagamenti intermedi non vengono trasmessi a livello globale, ma i peer e i servizi di instradamento/intermediari osservano la propria porzione, e gli endpoint devono conservare lo stato più recente applicabile.<sup>[[23]](#references)</sup>

**Vantaggi:** numerose interazioni rapide, a basso costo e private rispetto al registro pubblico; meno dettagli sulle transazioni visibili a tutti; saldo del canale limitato; utile per servizi tariffati a consumo e controparti ricorrenti.

**Svantaggi:** i peer del canale si conoscono e possono conservare gli aggiornamenti; apertura/chiusura/importo/tempistiche sono correlabili; potrebbe essere necessario il monitoraggio online durante le finestre di contestazione; rischi legati all’implementazione e alla liquidità; da solo non crea un grande insieme di anonimato.

**Procedura:** (1) scegli un’implementazione mantenuta e sottoposta ad audit e comprendi la finestra di contestazione; (2) apri un canale di prova di basso valore tra parti di tua proprietà; (3) scambia aggiornamenti di stato firmati con nonce univoci; (4) esegui il backup dello stato applicabile più recente; (5) chiudi il canale in modo cooperativo; (6) prova su testnet il rifiuto di uno stato obsoleto; (7) conserva i registri contabili e quelli dei peer del canale.

**Rilevamento:** la blockchain pubblica espone il ciclo di vita e le contestazioni; peer, servizi di monitoraggio e trasporto delle applicazioni espongono tempistiche e parti delle operazioni off-chain. **OPSEC resiliente alla cattura:** limita il saldo operativo e conserva lo stato firmato più recente in un archivio crittografato e recuperabile, separato dai nodi sul campo. **Monitoraggio:** monitora continuamente la pubblicazione di stati obsoleti, i backup mancanti, le modifiche alle chiavi dei peer e l’avvicinarsi di una scadenza per la contestazione.

## <span class="translation-source-anchor" id="mobile-carrier-billing"></span>Addebito tramite operatore mobile

**Funzionamento:** un servizio online addebita un acquisto a un abbonamento mobile o al credito prepagato tramite il sistema di fatturazione dell’operatore. Il commerciante può ricevere un’autorizzazione dell’operatore invece dei dati della carta o della banca, mentre l’operatore conosce l’abbonato/la linea, il dispositivo e il contesto di rete, il commerciante, l’importo e l’ora.<sup>[[24]](#references)</sup>

**Vantaggi:** il commerciante non riceve il numero della carta; ampia disponibilità sui telefoni; adatto a beni digitali di modesto valore; l’operatore può fissare limiti e stornare gli addebiti.

**Svantaggi:** identificazione forte tramite SIM/account e spesso dispositivo; limiti ridotti e commissioni elevate; restrizioni per categoria di commerciante; rischio di compromissione dell’account o SIM swap; operatore e intermediario creano una cronologia completa delle transazioni.

**Procedura:** (1) verificare disponibilità del servizio, limiti, commissioni e condizioni di rimborso con l’account aziendale presso l’operatore; (2) abilitarlo solo su una linea aziendale dedicata, se giustificato; (3) impostare il limite di spesa più basso che risulti utile; (4) acquistare un articolo di prova innocuo; (5) verificare le ricevute del commerciante e dell’operatore; (6) disabilitare le autorizzazioni ricorrenti; (7) riconciliare i conti e disattivare la funzione al termine della valutazione.

**Rilevamento:** i registri dell’operatore, dell’intermediario e del commerciante collegano linea, abbonato, IP/dispositivo e addebito; le fatture aziendali di telecomunicazioni lo rendono visibile. **OPSEC resiliente alla cattura:** non usare un numero personale e richiedere l’autenticazione a più fattori per l’account dell’operatore, da un dispositivo diverso da quello sul campo. **Monitoraggio:** attivare avvisi immediati per addebiti e modifiche alla SIM; interrompere in caso di attivazione imprevista di servizi premium, inoltro o recupero dell’account.

## <span class="translation-source-anchor" id="open-banking-payment-initiation"></span>Avvio di pagamenti tramite open banking

**Funzionamento:** con il consenso esplicito dell’utente, un prestatore regolamentato di servizi di disposizione di ordini di pagamento (PISP) chiede alla banca presso cui è tenuto il conto di avviare un trasferimento. Il commerciante potrebbe non ricevere i dati della carta, ma il PISP e le banche conservano registri regolamentati relativi al pagatore, al beneficiario, al consenso, al dispositivo e alla transazione.<sup>[[25]](#references)</sup>

**Vantaggi:** nessun numero di carta riutilizzabile al momento del pagamento; autenticazione bancaria forte; regolamento preciso da conto a conto; API per consenso e stato; riconciliazione chiara.

**Svantaggi:** non anonimo per banche/PISP; spesso il beneficiario vede i dati legali del conto o la causale; rischio di phishing o reindirizzamento; le tutele giurisdizionali e in materia di rimborsi variano; i metadati del consenso aggiungono un altro osservatore.

**Procedura:** (1) verificare che il PISP sia attualmente regolamentato e che il dominio di callback del commerciante sia autentico; (2) partire dalla richiesta del commerciante; (3) controllare beneficiario, importo, causale e consenso richiesto presso la banca; (4) autorizzare solo il singolo pagamento; (5) verificare in modo indipendente lo stato finale; (6) revocare l’eventuale consenso residuo; (7) conservare la ricevuta e riconciliare i conti.

**Rilevamento:** i registri di banca/PISP/commerciante e i riferimenti del trasferimento consentono una forte attribuzione. **OPSEC resiliente alla cattura:** tenere l’autenticazione e il recupero bancari lontani dai dispositivi operativi o sul campo; il dispositivo dovrebbe contenere solo un diritto di accesso al servizio già pagato. **Monitoraggio:** usare gli avvisi bancari per transazioni e consensi e indagare su nuove autorizzazioni PISP, beneficiari modificati o callback di stato al di fuori della sessione prevista.

## <span class="translation-source-anchor" id="platform-wallet-app-store-balance-or-in-app-credit"></span>Portafoglio della piattaforma, saldo dell’app store o credito in-app

**Funzionamento:** una piattaforma addebita l’utente o riscatta il credito dell’account, quindi invia a un’applicazione una ricevuta firmata o un diritto di accesso. Lo sviluppatore dell’app potrebbe non ricevere lo strumento di pagamento originario, mentre la piattaforma collega account, dispositivo, fonte dei fondi, prodotto e riscatto.<sup>[[26]](#references)</sup>

**Vantaggi:** il commerciante/sviluppatore non riceve il PAN principale; controlli su frodi, rimborsi e account familiari o aziendali; un piccolo saldo prepagato limita l’esposizione; le ricevute firmate semplificano la verifica dei diritti di accesso.

**Svantaggi:** l’account della piattaforma è un forte centro di identità e comportamento; dispositivo e area geografica del negozio; traccia di acquisto e riscatto dei buoni regalo; possibilità limitata di convertire in contanti; i controlli antifrode possono bloccare i fondi; non è denaro utilizzabile su più piattaforme.

**Procedura:** (1) usare un account della piattaforma gestito dall’organizzazione, se consentito dalle policy; (2) esaminare le regole su finanziamento, area geografica, rimborsi e trasferibilità del valore; (3) aggiungere solo il budget approvato; (4) acquistare un prodotto di prova innocuo tramite il negozio ufficiale; (5) verificare che l’applicazione riceva solo i campi previsti della ricevuta; (6) disattivare gli acquisti ricorrenti; (7) riconciliare i conti e rimuovere l’account dall’hardware operativo.

**Rilevamento:** ricevute/notifiche server della piattaforma, accessi all’account/dispositivo e registri di finanziamento consentono di ricostruire l’acquisto. **OPSEC resiliente alla cattura:** non accedere mai a un account personale dello store da un nodo operativo; fornire, ove possibile, solo un’autorizzazione circoscritta per l’app. **Monitoraggio:** attivare gli avvisi per nuovi dispositivi/acquisti e verificare eventuali riproduzioni delle ricevute, modifiche a famiglia/account o ripristini imprevisti.

## <span class="translation-source-anchor" id="mutual-credit-clearing-or-periodic-net-settlement"></span>Credito reciproco, compensazione o regolamento netto periodico

**Meccanismo:** i partecipanti registrano gli obblighi in un registro privato e regolano periodicamente solo la posizione netta di ciascuno. I singoli eventi di servizio non devono necessariamente generare pagamenti pubblici separati, ma il gestore del registro e le controparti conservano dettagliate informazioni di attribuzione.

**Vantaggi:** meno transazioni esterne e commissioni; gli osservatori pubblici vedono soltanto il regolamento netto; adatto a organizzazioni che operano ripetutamente; limiti di credito espliciti contengono l’esposizione.

**Svantaggi:** il registro centralizzato costituisce una prova completa ed è un obiettivo per le frodi; rischio di controparte/inadempienza; obblighi legali, contabili e fiscali; rete di partecipanti ridotta; trasferimenti netti insoliti possono comunque rivelare relazioni.

**Procedura:** (1) utilizzare solo organizzazioni identificate e consenzienti, con approvazione legale/contabile; (2) definire unità, limite di credito, intervallo di regolamento e regole per le controversie; (3) registrare ogni obbligo con approvazione immutabile; (4) assegnare a ruoli finanziari distinti il calcolo e l’approvazione delle posizioni nette; (5) regolare tramite un canale ordinario e legale; (6) riconciliare le singole voci con il regolamento; (7) revocare l’accesso e conservare i registri secondo le disposizioni.

**Rilevamento:** il registro, le fatture, le approvazioni e il regolamento finale bancario/on-chain forniscono i dati di riferimento; gli analisti non dovrebbero dedurre l’attività lorda mancante basandosi unicamente sul trasferimento netto. **OPSEC resiliente alla cattura:** i dispositivi operativi possono inviare richieste entro limiti definiti, ma non modificare i saldi né autorizzare regolamenti. **Monitoraggio:** inviare avvisi in caso di superamento del limite di credito, registrazioni retrodatate, modifiche dell’amministratore, discrepanze di riconciliazione o regolamento a favore di un nuovo beneficiario.

## <span class="translation-source-anchor" id="capturecompromise-exposure-matrix"></span>Matrice dell’esposizione in caso di cattura/compromissione

Questa matrice applica una verifica in caso di sequestro o perdita a ciascuna famiglia di strumenti. L’obiettivo è limitare l’autorità di spesa e la divulgazione di identità non pertinenti, mantenendo al contempo una contabilità legale, non cancellare le transazioni né ostacolare un’indagine.

| Famiglia di tecniche | Cosa può rivelare un portafoglio/dispositivo/account acquisito | Controllo minimo autorizzato |
|---|---|---|
| Contanti, vaglia, pagamento alla consegna, valore fisico al portatore | ricevute, numeri di serie, annotazioni, valore al portatore residuo e contatti fisici | portare con sé solo l’importo approvato; tenere una contabilità privata separata; segnalare tempestivamente la perdita; non creare registrazioni false |
| Prepagato, regalo, buono, crediti di servizio | saldo, emittente, attivazione, riscatto e token di account/sessione | saldo ridotto; un solo scopo; registrazione veritiera; blocco/revoca da parte dell’emittente, se disponibile |
| Carta virtuale/tokenizzata, token di portafoglio, app di pagamento | account dell’emittente, token del dispositivo, transazioni, recupero e cronologia degli esercenti | blocco del dispositivo; avvisi sulle transazioni; ambito limitato agli esercenti; sospensione remota da parte dell’emittente; nessun account di recupero condiviso |
| Conto bancario separato, approvvigionamento delegato, approvvigionamento red team | organizzazione, approvatori, fornitore, fatture e progetto | separazione dei ruoli; sottoconto con privilegi minimi; credenziali finanziarie mai sui nodi operativi o sul campo |
| Fattura, deposito a garanzia, liquidazione in batch | controparte, finalità, approvazione in sospeso, coordinatore o traccia della controversia | richiesta monouso; approvatore distinto; sessione limitata; registro contabile centrale autorevole |
| Bitcoin, Pagamenti silenziosi, PayJoin/CoinJoin | seed/chiavi, etichette, indirizzi, grafo delle transazioni e configurazione di rete | firma hardware/offline; wallet cifrato; limiti per la passphrase; vista sul campo in sola lettura; ripristino documentato |
| Lightning/BOLT 12 | seed, canali, fatture, peer/LSP e database dei pagamenti | saldo operativo minimo; backup cifrato; identità del nodo separata; chiudere/recuperare secondo il piano documentato |
| Monero, Zcash, MWEB, applicazioni ZK | chiavi di spesa/visualizzazione, cronologia locale del wallet, RPC e transazioni ai confini | ruoli separati di spesa/visualizzazione; supporto hardware ove disponibile; nessuna sessione di exchange sul nodo sul campo |
| Stablecoin, swap, bridge e DEX | grafo trasparente, approvazioni, stato RPC/interfaccia e asset di destinazione | revocare le autorizzazioni; contratti verificati; test di basso valore; riconciliazione completa |
| Cashu, Fedimint, Taler, Privacy Pass | token al portatore, zecca/federazione/exchange, cache di emissione/riscatto | saldo ridotto; backup cifrato secondo quanto supportato dal protocollo; riscattare/riemettere; non collocare mai insieme la credenziale di finanziamento |
| Paymaster, multisig/soglia | chiave di sessione, un firmatario, operazioni in sospeso e policy dello sponsor | chiave di sessione con ambito ristretto; quorum indipendente; rotazione dei firmatari; il dispositivo sul campo non può raggiungere la soglia |
| Mixer/peel/strutturazione, prestanome/fronti, abusi di rimborsi/gioco d’azzardo | registri compromettenti di provider, comunicazioni, grafi e partecipanti | nessun uso operativo; simulare solo con prove sintetiche/testnet |
| Valuta comunitaria/per eventi | registrazione, saldo locale, controparti e riscatto | valore limitato; blocco/riemissione da parte dell’emittente; consenso e registro verificabile privato |
| Indirizzo stealth riutilizzabile Bitcoin/EVM | chiavi di pagamento/visualizzazione/spesa, metadati delle relazioni, annunci e output derivati | ruolo di rete di sola osservazione/visualizzazione; ruolo di spesa offline/hardware; nessuna sessione di finanziamento personale |
| Canali Liquid riservati/di stato | seed, dati di offuscamento/ultimo stato, peer, limiti e controversie | backup separati per spesa/visualizzazione/stato; saldo hot ridotto; monitor indipendente delle controversie |
| Fatturazione tramite operatore bancario/piattaforma | account telefonico/bancario/negozio, consenso, ricevuta, dispositivo e fonte di finanziamento | account dell’organizzazione; MFA esterna; limite ridotto; nessun account personale sull’hardware sul campo |
| Compensazione del credito reciproco | membri, obblighi, limiti, approvazioni e registro dei regolamenti | solo per richieste operative; registro separato e immutabile e doppia approvazione finanziaria |

## <span class="translation-source-anchor" id="monitoring-possible-discovery-or-payment-compromise"></span>Monitoraggio di possibili indagini o compromissioni dei pagamenti

Il rifiuto di un pagamento, una verifica di conformità o un wallet offline non dimostrano l’esistenza di un’indagine. Monitorare solo gli account, i registri e le infrastrutture che l’organizzazione è autorizzata a osservare; non sondare mai provider o controparti per verificare se collaborano con gli investigatori.

| Tecniche trattate | Segnali di monitoraggio sicuri | Condizione di blocco/interruzione |
|---|---|---|
| Contanti, vaglia/COD, carte prepagate/regalo/buoni, valore fisico al portatore | discrepanza tra inventario e ricevuta, seriale duplicato, riscatto/rimborso imprevisto o segnalazione di perdita | strumento mancante, riscatto al di fuori dell’ordine approvato, ricevuta alterata o interruzione della custodia |
| Carta virtuale/tokenizzata, app di pagamento, banca/ACH/bonifico, open banking, addebito tramite operatore/piattaforma | avvisi dell’emittente/banca/piattaforma, nuovo dispositivo/consenso beneficiario, riutilizzo del token, recupero della SIM/dell’account | autorizzazione sconosciuta, modifica del beneficiario, nuovo fattore di recupero, scambio della SIM o addebito ricorrente |
| ambiente isolato per account/esercente, approvvigionamento controllato/delegato, crediti di servizio | progetto IdP/fornitore, modifica di ruolo/token/budget, fatturazione e consumo | token tra progetti, amministratore sconosciuto, superamento del limite, discrepanza in fattura o destinazione non supportata |
| fattura, deposito a garanzia, regolamento collettivo, credito reciproco | scadenza della richiesta, approvazione/rilascio, integrità del registro, riconciliazione e modifica del beneficiario | importo/beneficiario alterato, registrazione retrodatata nel registro, rilascio unilaterale o lotto non riconciliato |
| indirizzo Bitcoin/controllo delle monete, Silent Payments, BIP47/BIP351 | transazioni in sola visualizzazione, stato delle notifiche/scansioni, riutilizzo degli indirizzi, etichette UTXO e consolidamento | spesa sconosciuta, output del destinatario riutilizzato, lacuna nel wallet/errore di ripristino o unione non approvata |
| PayJoin/CoinJoin | input/output/provvigioni della proposta, disponibilità del coordinatore, corrispondenza della transazione finale | output sostituito, commissione eccessiva, divulgazione imprevista degli input o modifica delle policy del coordinatore |
| Lightning/BOLT12/canali generici | backup del canale, uso di fatture/offerte, liquidità, peer/LSP e controversia on-chain | pagamento di fattura sconosciuta, modifica della chiave del peer, chiusura obsoleta o scadenza della controversia imminente |
| Monero/Zcash/MWEB/CT di Liquid | eventi di visualizzazione/monitoraggio, pool/dominio/tipo di indirizzo, descriptor e transazione di confine | spesa senza approvazione, passaggio a modalità trasparente/non riservata, esportazione della chiave o confine sconosciuto |
| Ethereum ZK, indirizzi stealth, paymaster, stablecoin | contratto/annuncio, RPC/bundler, sponsor del gas, allowance/chiave di sessione e azione dell’emittente | contratto/campo pubblico errato, approvazione/spesa sconosciuta, modifica del paymaster o blocco dell’emittente |
| Cashu/Fedimint/Taler/Privacy Pass | stato di mint/federazione/exchange, doppia spesa/riutilizzo del token, gateway e saldo al portatore | riscatto sconosciuto, modifica delle chiavi/condizioni del mint, errore di ripristino o incoerenza del saldo |
| Swaps/bridges/DEX | contratto verificato, allowance, conferme su entrambe le chain, tasso e destinazione | incongruenza tra contratto e route, approvazione illimitata, destinazione mancante o incidente del bridge |
| Multisig/threshold | modifica dell’insieme di firmatari/della policy, proposta in sospeso, quorum e verifica del ripristino | proposta/firmatario sconosciuto, riduzione della soglia, attivazione del ripristino o aggiramento della policy |
| mixer/peel/strutturazione, prestanome/società di facciata, abuso di NFT/gioco d’azzardo/rimborsi | solo dati di riferimento e risultati di rilevamento sintetici di laboratorio | se un account, una persona o un valore reale entra nella simulazione: interrompere immediatamente |

## <span class="translation-source-anchor" id="selection-and-verification-workflow"></span>Flusso di selezione e verifica

1. Specificare quale parte non deve conoscere quale dato.
2. Individuare emittente/mint/custode, registro pubblico, rete/RPC, commerciante e osservatori fisici.
3. Verificare supporto attuale, legalità, limiti, custodia, ripristino e modalità di rimborso.
4. Eseguire un piccolo test end-to-end legale.
5. Esaminare la ricevuta del commerciante, l’estratto conto del fornitore, la chain pubblica e i log del wallet/nodo.
6. Testare il backup/il ripristino e la divulgazione intenzionale ai fini di audit.
7. Conservare accuratamente la documentazione richiesta su origine dei fondi, titolarità, imposte, sanzioni e incarichi, limitandone l’accesso.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [EMVCo — Tokenizzazione dei pagamenti](https://www.emvco.com/emv-technologies/payment-tokenisation/)
- [2] [US CFPB — Osservazioni sulla raccolta dei dati da parte delle grandi piattaforme di pagamento](https://files.consumerfinance.gov/f/documents/cfpb_privacy-rfi-2025-01.pdf)
- [3] [Bitcoin.org — Proteggi la tua privacy](https://bitcoin.org/en/protect-your-privacy)
- [4] [BIP 352 — Pagamenti silenziosi](https://bips.dev/352/)
- [5] [BIP 78 — Una semplice proposta Payjoin](https://bips.dev/78/)
- [6] [Lightning BOLT 4 — Protocollo di onion routing](https://github.com/lightning/bolts/blob/master/04-onion-routing.md)
- [7] [Lightning BOLT 12 — Offerte](https://github.com/lightning/bolts/blob/master/12-offer-encoding.md)
- [8] [Documentazione Monero — Specifiche tecniche e privacy della rete](https://docs.getmonero.org/technical-specs/)
- [9] [ZIP 224 — Protocollo schermato Orchard](https://zips.z.cash/zip-0224)
- [10] [Litecoin — Blocchi di estensione Mimblewimble](https://litecoin.com/projects/mweb)
- [11] [Ethereum.org — Creare applicazioni per la privacy con prove a conoscenza zero](https://ethereum.org/latest/privacy-apps-on-ethereum/)
- [12] [Cashu — Protocollo e limiti di privacy](https://docs.cashu.space/faq)
- [13] [Fedimint — Come funziona](https://fedimint.org/users/how-it-works)
- [14] [Documentazione GNU Taler](https://docs.taler.net/)
- [15] [FATF — Indicatori di rischio per gli asset virtuali](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [16] [FinCEN statunitense — Amministratori, exchanger e utenti di valuta virtuale](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-persons-administering)
- [17] [Regolamento UE 2023/1113 — informazioni sui trasferimenti e cripto-attività](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32023R1113)
- [18] [RFC 9576 — Architettura Privacy Pass](https://www.rfc-editor.org/rfc/rfc9576.html) e [RFC 9577 — Autenticazione HTTP Privacy Pass](https://www.rfc-editor.org/rfc/rfc9577.html)
- [19] [ERC-4337 — Astrazione degli account mediante una mempool alternativa](https://eips.ethereum.org/EIPS/eip-4337) e [Ethereum.org — Architettura delle applicazioni per la privacy](https://ethereum.org/latest/privacy-apps-on-ethereum/)
- [20] [BIP 47 — Codici di pagamento riutilizzabili](https://bips.dev/47/) e [BIP 351 — Pagamenti privati](https://bips.dev/351/)
- [21] [ERC-5564 — Indirizzi stealth](https://eips.ethereum.org/EIPS/eip-5564)
- [22] [Liquid — Transazioni riservate](https://docs.liquid.net/docs/confidential-transactions)
- [23] [Ethereum.org — Canali di stato e di pagamento](https://ethereum.org/developers/docs/scaling/state-channels/)
- [24] [GSMA Open Gateway — API di addebito tramite operatore](https://open-gateway.gsma.com/docs/carrier-billing/api-reference)
- [25] [Standard Open Banking — Servizi di avvio dei pagamenti](https://standards.openbanking.org.uk/customer-experience-guidelines/payment-initiation-services/v4-0/)
- [26] [Apple Developer — StoreKit](https://developer.apple.com/documentation/storekit/)
{{#include ../banners/hacktricks-training.md}}
