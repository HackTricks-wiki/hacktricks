# <span class="translation-source-anchor" id="cryptocurrency-privacy"></span>Privacy delle criptovalute

{{#include ../banners/hacktricks-training.md}}

La privacy delle criptovalute è una questione di protocolli e operazioni, non un sinonimo di segretezza o immunità. I registri pubblici, gli exchange, i server dei wallet, i nodi della rete, gli esercenti e le transazioni successive espongono parti diverse del grafo.

Consulta il [Catalogo delle tecniche di pagamento anonimo](anonymous-payment-techniques.md) per il formato, suddiviso per tecnica, che illustra pro, contro, procedura e rilevamento. Questa pagina approfondisce le specificità delle criptovalute e i limiti operativi.

{% hint style="danger" %}
Questo capitolo riguarda la custodia autonoma lecita e la minimizzazione dei dati. Non usarlo per riciclare proventi, eludere sanzioni, imposte o obblighi di segnalazione, effettuare transazioni con soggetti vietati, ingannare un fornitore regolamentato o gestire un servizio di trasferimento non autorizzato. Le tecnologie per la privacy non modificano l'origine legale né la proprietà dei fondi.
{% endhint %}

## <span class="translation-source-anchor" id="threat-model-by-layer"></span>Modello delle minacce per livello

| Livello | Osservatore | Divulgazione comune |
|---|---|---|
| Acquisition/off-ramp | Exchange, banca, broker, controparte P2P | Identità, conto di finanziamento, destinazione, dispositivo, IP, orario |
| Registro | Chiunque esegua analisi | Indirizzi/output, importi e orari sulle blockchain trasparenti; metadati specifici del protocollo altrove |
| Backend del wallet | Provider RPC, explorer, nodo remoto | Richieste di indirizzi, saldi, IP, diffusione delle transazioni |
| Rete | ISP, nodi peer, ingresso nella rete di anonimato | IP, tempi, volume e uso del protocollo |
| Controparte | Payer/payee | Fattura/indirizzo, consegna, conversazione, account e tempistiche |
| Endpoint | Malware, backup cloud, sequestro fisico | Seed, chiavi, etichette, cronologia, screenshot e appunti copiati negli appunti |

L’autocustodia può rimuovere un custode dal percorso di controllo, ma non cancella il registro, i dati di acquisizione, i metadati di rete né le prove presenti sugli endpoint.

## <span class="translation-source-anchor" id="protocol-comparison"></span>Confronto tra protocolli

| Metodo | Proprietà di privacy utile | Limiti importanti |
|---|---|---|
| Bitcoin sulla blockchain | Autocustodia; gli indirizzi nuovi evitano il semplice riutilizzo degli indirizzi | Grafo pubblico e permanente delle transazioni; importo, tempistiche ed euristiche di spesa |
| PayJoin di Bitcoin | L’input del destinatario può invalidare l’euristica della proprietà comune degli input | Entrambi i wallet devono supportarlo; la transazione resta pubblica; il supporto è disomogeneo |
| CoinJoin di Bitcoin | Crea ambiguità tra i partecipanti coordinati | Schemi riconoscibili, collegamenti prima/dopo, consolidamento, rischi legati a policy, aspetti legali e provider |
| Lightning | I pagamenti instradati tramite onion non vengono pubblicati globalmente come i normali trasferimenti | I canali si aprono e si chiudono on-chain; endpoint, peer, sonde o custodi possono dedurre informazioni |
| Monero | Maggiore riservatezza on-chain predefinita per il destinatario, l’importo e l’insieme dei mittenti | Restano i collegamenti con exchange, nodi, tempistiche, endpoint e controparti |
| Ethereum/stablecoins | Ampia disponibilità e interoperabilità con gli smart contract | Stato e azioni pubblici; metadati RPC; gli emittenti centralizzati possono bloccare, congelare o segnalare |

## <span class="translation-source-anchor" id="bitcoin-privacy-preserving-baseline"></span>Bitcoin: una base che tutela la privacy

Bitcoin è pseudonimo, non anonimo. Le transazioni confermate sono pubbliche e permanenti; il riutilizzo degli indirizzi, la proprietà comune degli input, l’individuazione del resto e gli indirizzi identificati pubblicamente possono creare raggruppamenti.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Flusso di lavoro

1. **Scegli un wallet non custodial mantenuto e aggiornato.** Scaricalo dal progetto ufficiale, verifica le firme e gli hash, se disponibili, e installa gli aggiornamenti di sicurezza.
2. **Crea il wallet su un dispositivo affidabile.** Annota offline la seed di recupero; non inserirla mai in email, chat, screenshot o normali note nel cloud. Verifica il ripristino prima di custodire somme importanti.
3. **Tieni online solo i fondi necessari alle operazioni.** Per i fondi da conservare più a lungo, usa una custodia offline o hardware adeguata e predisponi un piano di recupero che non esponga la seed a un unico luogo vulnerabile.
4. **Genera un nuovo indirizzo di ricezione o una nuova fattura per ogni transazione.** Non pubblicare un indirizzo statico se è possibile usare un server per le fatture o un canale privato autenticato.
5. **Se possibile, usa un tuo nodo completo.** Un explorer di terze parti o un server Electrum può venire a conoscenza degli indirizzi cercati e dei metadati IP. Configura Tor o il proxy solo secondo quanto supportato dal wallet; Tor nasconde un punto di accesso alla rete, non il grafo della blockchain.
6. **Etichetta privatamente ogni UTXO** indicando provenienza, titolare, finalità e stato di conformità. Abilita il controllo delle monete per evitare di spendere insieme fondi appartenenti a contesti identitari distinti.
7. **Controlla la transazione prima di confermarla:** gli input selezionati, la destinazione del resto, l’importo, la commissione, la controparte e l’eventuale unione di compartimenti nella spesa. Evita consolidamenti non necessari.
8. **Conserva separatamente e in forma crittografata la documentazione legittima.** Mantieni le informazioni sul costo di acquisto, le fatture, le autorizzazioni e i dati fiscali o di rendicontazione senza rendere pubblica la corrispondenza.
9. **Considera le spese successive parte della stessa decisione sulla privacy.** Una ricezione ben separata può essere ricollegata quando il relativo output viene speso insieme a fondi identificati.

La documentazione sulla privacy di Bitcoin Core spiega che un nodo completo evita di rivelare le ricerche del wallet a server di terze parti, ma che la diffusione delle transazioni e la cronologia pubblica richiedono comunque un’analisi.<sup>[[2]](#references)</sup>

## PayJoin

PayJoin è un pagamento collaborativo in cui il destinatario aggiunge un input. Questo smentisce l’assunto semplicistico secondo cui tutti gli input appartengono al mittente. BIP 78 descrive il protocollo interattivo originale; la bozza BIP 77 definisce un progetto asincrono v2 che usa una casella di posta crittografata/OHTTP.<sup>[[3]](#references)</sup>

Uso sicuro:

1. Verifica che entrambi i wallet aggiornati supportino la stessa versione di PayJoin.
2. Ottieni la fattura compatibile con PayJoin tramite un canale autenticato; proteggila come qualsiasi richiesta di pagamento.
3. Controlla l’importo originale e la destinazione, poi lascia che il wallet convalidi la proposta/PSBT, il contributo alla commissione e le sostituzioni vietate.
4. Controlla il riepilogo finale del wallet. Non approvare manualmente un output, un importo o una commissione eccessiva imprevisti.
5. Se la negoziazione non riesce, verifica se il wallet passa in sicurezza a un pagamento ordinario o se richiede una nuova fattura.
6. Conserva le ricevute e la documentazione private necessarie per la titolarità, la contabilità e la gestione delle controversie.

PayJoin migliora una delle euristiche di analisi della blockchain; non nasconde il pagamento alle parti coinvolte, alla piattaforma di acquisto, ai dispositivi né al registro pubblico.

## <span class="translation-source-anchor" id="coinjoin-benefits-and-limits"></span>CoinJoin: vantaggi e limiti

CoinJoin coordina più utenti in un'unica transazione per rendere meno certa la corrispondenza tra input e output. Le ricerche su specifici design storici di Wasabi e Samourai hanno individuato transazioni altamente riconoscibili e mostrato che il comportamento prima e dopo il mix può restringere notevolmente l'anonimato.<sup>[[4]](#references)</sup> Questo risultato non dovrebbe essere generalizzato a ogni implementazione o versione futura, ma dimostra perché un numero relativo all'«insieme di anonimato» non costituisce una garanzia.

Prima di qualsiasi uso legale:

- verifica la normativa locale vigente, lo stato delle sanzioni, le politiche di exchange/custodian e gli obblighi fiscali e di segnalazione;
- utilizza software non custodial aggiornato, ottenuto dal sito ufficiale del progetto;
- comprendi il modello del coordinatore, le commissioni, i controlli contro gli attacchi di denial of service e se il servizio è ancora operativo: zkSNACKs ha chiuso il proprio coordinatore nel 2024, anche se potrebbero esistere altri coordinatori Wasabi;
- conserva privatamente i documenti sull'origine dei fondi e le registrazioni delle transazioni;
- non accettare mai fondi sconosciuti per conto di qualcun altro né utilizzare un «mixer» custodial che prometta prelievi non tracciabili;
- mantieni gli output separati in base alla provenienza/al contesto ed evita successive operazioni di consolidamento che annullino l'ambiguità desiderata.

Gli esiti legali dipendono dai fatti e dalla giurisdizione. Le dichiarazioni di colpevolezza di Samourai del 2025 riguardavano la gestione consapevole di un servizio di trasferimento di denaro senza licenza che movimentava proventi di attività criminali; non dimostrano che ogni transazione collaborativa o utente interessato alla privacy sia un criminale.<sup>[[5]](#references)</sup>

## Lightning Network

L'instradamento onion Sphinx di Lightning è progettato in modo che un nodo intermedio conosca il nodo precedente e quello successivo, ma non l'intero percorso.<sup>[[6]](#references)</sup> Non garantisce un anonimato assoluto: il finanziamento e la chiusura dei canali sono pubblici, i nodi pubblicano la topologia, le controparti conoscono gli endpoint, l'instradamento e le attività di probing possono rivelare saldi o identità delle parti e un wallet custodial vede le attività dell'account del proprio utente.

Per una maggiore privacy:

1. Preferisci un wallet non custodial aggiornato se la privacy nei confronti degli intermediari è importante; pianifica prima il backup e il ripristino dei canali.
2. Usa una fattura o un'offerta nuova per ogni pagamento. Verifica che il wallet specifico supporti BOLT 12/il route blinding, anziché darlo per scontato.
3. Evita di pubblicare alias dei nodi, recapiti ed endpoint di rete stabili non necessari.
4. Se opportuno, connettiti tramite una rete che tutela la privacy, tenendo presente che le correlazioni possono comunque derivare dai modelli di disponibilità e temporali.
5. Non dedurre che un pagamento off-chain non lasci tracce: mittente, destinatario, peer, watchtower, fornitori di liquidità e servizi di wallet possono conservare informazioni.

Le ricerche pubblicate hanno dimostrato che i dati pubblici e il probing attivo possono consentire di dedurre mittenti, destinatari e saldi dei canali, sebbene gli attacchi e le contromisure siano in continua evoluzione.<sup>[[7]](#references)</sup>

## Monero

Monero usa indirizzi stealth monouso per gli output, RingCT per nascondere gli importi e firme ad anello per offrire un'ambiguità probabilistica sul mittente; le specifiche tecniche attuali indicano una dimensione dell'anello pari a 16 (15 esche).<sup>[[8]](#references)</sup> Si tratta di impostazioni predefinite che garantiscono una maggiore riservatezza on-chain rispetto ai registri trasparenti, ma non sono una protezione magica contro gli errori degli endpoint o operativi.

### <span class="translation-source-anchor" id="lawful-workflow"></span>Flusso di lavoro legale

1. **Acquisisci i fondi legalmente.** Un exchange regolamentato può conoscere l’acquisto e il prelievo, anche quando i successivi dettagli on-chain sono riservati. Conserva la documentazione relativa alla provenienza, alla base imponibile e agli obblighi di rendicontazione.
2. **Installa il wallet ufficiale mantenuto dal progetto** e verifica il download seguendo le istruzioni del progetto. Esegui offline il backup della seed e verifica il ripristino con un piccolo importo.
3. **Preferisci un nodo locale** per la massima privacy delle richieste del wallet. Se non è praticabile, scegli un nodo remoto affidabile, raggiungibile tramite una configurazione onion/I2P ufficialmente supportata. Un nodo remoto può registrare l’indirizzo IP, le richieste, i tempi e gli ID delle transazioni; alcune architetture leggere rivelano una chiave di visualizzazione.
4. **Usa un nuovo indirizzo secondario per ogni pagante, campagna o fattura.** Un pagante può correlare gli utilizzi ripetuti dello stesso indirizzo secondario.<sup>[[9]](#references)</sup>
5. **Etichetta localmente i contesti delle entrate.** Evita di unire operativamente entrate separate quando un pagante esperto potrebbe riconoscere i comportamenti successivi.
6. **Proteggi i metadati di rete.** Segui la configurazione ufficiale della rete di anonimato; tieni conto delle fughe documentate dovute a timestamp, sincronizzazione intermittente, profilo di larghezza di banda e riutilizzo dei flussi.<sup>[[10]](#references)</sup>
7. **Mantieni riservati i dati di conformità e di audit.** Rivela una chiave di visualizzazione o una prova di transazione solo intenzionalmente, alla persona o all’auditor a cui è destinata, e comprendi esattamente cosa consente di vedere.

Gli studi storici sulla tracciabilità includono bug e periodi in cui venivano usati determinati metodi di selezione dei decoy, ormai modificati; non applicare le vecchie percentuali di successo alle transazioni attuali. Allo stesso modo, FCMP++ è ancora in fase di sviluppo nella roadmap alla data limite della ricerca per questo capitolo, settembre 2026, e non è una protezione già implementata.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="ethereum-and-stablecoins"></span>Ethereum e stablecoin

La documentazione sulla privacy di Ethereum stessa rileva che le azioni on-chain sono visibili e che l’infrastruttura di wallet/RPC espone ulteriormente IP e metadati.<sup>[[12]](#references)</sup> I trasferimenti di token, le autorizzazioni, le interazioni con gli smart contract, i servizi di denominazione e il finanziamento del gas possono tutti collegare le identità.

Le stablecoin centralizzate aggiungono il controllo dell’emittente. Le condizioni attuali di USDC e Tether si riservano il potere di bloccare o congelare indirizzi o asset e di adempiere agli obblighi di legge e procedurali.<sup>[[13]](#references)</sup> Possono essere strumenti di pagamento utili, ma sono una scelta inadeguata quando si richiedono resistenza alla censura o anonimato on-chain.

## <span class="translation-source-anchor" id="compliance-boundaries"></span>Limiti di conformità

- Le raccomandazioni del FATF vengono attuate tramite le leggi nazionali e cambiano nel tempo; il suo aggiornamento del 2026 sottolinea le licenze/registrazioni dei VASP e l’attuazione della Travel Rule.<sup>[[14]](#references)</sup>
- Negli Stati Uniti, FinCEN distingue tra una persona che usa valuta virtuale convertibile per i propri beni o servizi e un’attività che la accetta e la trasmette o la scambia; contano i fatti e le normative successive.<sup>[[15]](#references)</sup>
- Il regolamento dell’UE sui trasferimenti di fondi richiede le informazioni sull’ordinante e sul beneficiario quando è coinvolto un prestatore di servizi per cripto-attività e introduce regole di verifica per determinati trasferimenti da e verso indirizzi self-hosted.<sup>[[16]](#references)</sup>
- Gli obblighi in materia di sanzioni e imposte restano in vigore. Effettua i controlli richiesti, rifiuta le parti soggette a divieti e conserva la documentazione; gli elenchi e lo status giuridico possono cambiare rapidamente.<sup>[[17]](#references)</sup>

Prima di gestire importi rilevanti, attività transfrontaliere, coordinamento volto a migliorare la privacy o attività di scambio/trasmissione di tipo commerciale, chiedi una consulenza professionale aggiornata per le giurisdizioni pertinenti.

Per i pagamenti silenziosi di Bitcoin, Zcash completamente schermato, GNU Taler, l’e-cash Chaumian federato e BOLT 12, continua a [Protocolli di pagamento che preservano la privacy](privacy-preserving-payment-protocols.md).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Bitcoin.org — Proteggi la tua privacy](https://bitcoin.org/en/protect-your-privacy) e [Guida per sviluppatori di Bitcoin — Transazioni](https://developer.bitcoin.org/devguide/transactions.html)
- [2] [Bitcoin Core — Funzionalità per la privacy](https://bitcoin.org/en/bitcoin-core/features/privacy) e [Bitcoin.org — Proteggi il tuo wallet](https://bitcoin.org/en/secure-your-wallet)
- [3] [BIP 78 — Una semplice proposta Payjoin](https://bips.dev/78/) e [Bozza BIP 77 — Payjoin asincrono](https://github.com/bitcoin/bips/blob/master/bip-0077.md)
- [4] [Stütz et al. — Adozione e privacy effettiva delle implementazioni decentralizzate di CoinJoin in Bitcoin (AFT 2022)](https://arxiv.org/abs/2109.10229) e [Wasabi Wallet — Avviso sul consolidamento delle monete](https://docs.wasabiwallet.io/FAQ/FAQ-UseWasabi.html)
- [5] [DOJ degli Stati Uniti — I fondatori di Samourai Wallet si dichiarano colpevoli (2025)](https://www.justice.gov/usao-sdny/pr/founders-samourai-wallet-cryptocurrency-mixing-service-plead-guilty) e [Wasabi — status di coordinatore](https://docs.wasabiwallet.io/FAQ/FAQ-Introduction.html)
- [6] [Lightning BOLT 4 — Protocollo di onion routing](https://github.com/lightning/bolts/blob/master/04-onion-routing.md)
- [7] [Kappos et al. — Un'analisi empirica della privacy nella rete Lightning](https://arxiv.org/abs/2003.12470)
- [8] Progetto Monero — [Indirizzi stealth](https://www.getmonero.org/resources/moneropedia/stealthaddress.html), [RingCT](https://www.getmonero.org/resources/moneropedia/ringCT.html), [Firme ad anello](https://www.getmonero.org/resources/moneropedia/ringsignatures.html) e [Specifiche tecniche](https://docs.getmonero.org/technical-specs/)
- [9] [Documentazione Monero — Sottoindirizzo](https://docs.getmonero.org/public-address/subaddress/)
- [10] [Documentazione Monero — Reti](https://docs.getmonero.org/infrastructure/networks/), [Eseguire un nodo con Tor/I2P](https://docs.getmonero.org/running-node/monerod-tori2p/) e [Progetto Monero — Reti di anonimato](https://github.com/monero-project/monero/blob/master/docs/ANONYMITY_NETWORKS.md)
- [11] [Hammad e Victor — Analisi dell'evoluzione della privacy di Monero (2024)](https://arxiv.org/abs/2408.05332) e [Roadmap di Monero](https://beta.getmonero.org/resources/roadmap/)
- [12] [Ethereum.org — Privacy su Ethereum](https://ethereum.org/privacy/ethereum)
- [13] [Circle — Condizioni USDC](https://www.circle.com/legal/usdc-terms) e [Tether — Note legali](https://tether.to/en/legal/)
- [14] [FATF — Aggiornamento mirato 2026 su asset virtuali e VASP](https://www.fatf-gafi.org/en/publications/Fatfrecommendations/targeted-updated-virtualassets-vasps-2026.html)
- [15] [FinCEN — Applicazione dei regolamenti FinCEN alle persone che amministrano, scambiano o utilizzano valute virtuali](https://www.fincen.gov/resources/statutes-regulations/guidance/application-fincens-regulations-persons-administering)
- [16] [Regolamento (UE) 2023/1113](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32023R1113)
- [17] [OFAC degli Stati Uniti — Guida alla conformità alle sanzioni per il settore delle valute virtuali](https://ofac.treasury.gov/system/files/126/virtual_currency_guidance_brochure.pdf) e [IRS degli Stati Uniti — Domande frequenti sulle transazioni di asset digitali](https://www.irs.gov/individuals/international-taxpayers/frequently-asked-questions-on-digital-asset-transactions)
{{#include ../banners/hacktricks-training.md}}
