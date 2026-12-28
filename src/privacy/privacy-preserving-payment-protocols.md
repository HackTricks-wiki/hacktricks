# <span class="translation-source-anchor" id="privacy-preserving-payment-protocols"></span>Protocolli di pagamento che tutelano la privacy

{{#include ../banners/hacktricks-training.md}}

I sistemi di pagamento avanzati possono nascondere il pagatore al commerciante, occultare il destinatario o l’importo in un registro pubblico oppure impedire a una zecca di collegare un prelievo a un riscatto. Si tratta di proprietà diverse. Nessuna cancella le tracce di acquisizione, dispositivo, rete, consegna, contabilità, sanzioni o endpoint.

Il [Catalogo delle tecniche di pagamento anonimo](anonymous-payment-techniques.md) offre per ogni categoria di pagamento una voce standardizzata con `Pros`, `Cons`, `Procedure` dettagliata e `Detection`. Questa pagina approfondisce i protocolli avanzati.

{% hint style="danger" %}
Utilizza solo fondi e controparti leciti. Non usare protocolli per la privacy allo scopo di eludere gli obblighi di identificazione, le sanzioni, gli obblighi fiscali, i controlli sull’origine dei fondi o la segnalazione delle transazioni. Non gestire un servizio di scambio, una zecca o un servizio di trasferimento senza conoscere gli obblighi relativi a licenze, custodia, antiriciclaggio e tutela dei consumatori.
{% endhint %}

## <span class="translation-source-anchor" id="compare-the-advanced-options"></span>Confronta le opzioni avanzate

| Protocollo | Cosa nasconde al pubblico/commerciante | Parte fidata o in grado di osservare | Maturity/availability |
|---|---|---|---|
| Pagamenti silenziosi di Bitcoin (BIP 352) | Gli osservatori esterni non possono collegare un codice di pagamento riutilizzabile ai relativi output monouso | Il grafo pubblico di Bitcoin resta visibile; il server di scansione/indicizzazione del portafoglio potrebbe osservare le scansioni | Specifiche complete; il supporto dei portafogli varia |
| Zcash Orchard completamente schermato | Mittente, destinatario e importo sono cifrati on-chain | Restano visibili il backend del portafoglio/la rete e le fasi di acquisizione/conversione in valuta tradizionale | In uso; il supporto alle transazioni schermate varia a seconda del portafoglio/exchange |
| GNU Taler | Il commerciante non deve conoscere l’identità del pagatore; i ricavi del commerciante restano tracciabili | L’exchange/la banca Taler vede il finanziamento; il commerciante vede l’ordine | La disponibilità è geograficamente limitata |
| Moneta elettronica federata di Chaum | La federazione non dovrebbe poter collegare le banconote emesse ai trasferimenti interni o al riscatto | Il quorum dei custodi Guardian custodisce le riserve; i gateway vedono l’attività ai confini | Implementazioni emergenti nelle community |
| Lightning BOLT 12/offuscamento del percorso | Riduce la divulgazione del destinatario/nodo e del percorso | Endpoint, hop selezionati, catena di finanziamento e servizi di wallet | Il supporto dipende dal wallet |
| Carta/token virtuale | L’esercente riceve una credenziale con limitazioni, non un PAN riutilizzabile | L’emittente/la rete conservano i dati del pagante e della transazione | Maturo e ampiamente disponibile |

## <span class="translation-source-anchor" id="bitcoin-silent-payments-bip-352"></span>Pagamenti silenziosi Bitcoin (BIP 352)

Silent Payments consente al destinatario di pubblicare un unico codice di pagamento statico, mentre ogni mittente ricava un output Taproot univoco. Un osservatore esterno della blockchain non può collegare direttamente questi output al codice pubblicato e non è necessaria alcuna richiesta interattiva di indirizzo né un output di notifica on-chain. BIP 352 è contrassegnato come **completo**, ma comporta costi di scansione ed è incompatibile con i wallet che non lo hanno implementato.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="receiver-workflow"></span>Procedura per il destinatario

1. Scegli un wallet aggiornato che supporti esplicitamente la ricezione tramite BIP 352; verifica la funzionalità nella documentazione aggiornata del wallet, non sulla base di un’affermazione sui social media.
2. Esegui il backup del seed del wallet e dei dati del descriptor/della chiave Silent Payment usando il metodo di ripristino documentato dal wallet. Prima di pubblicare il codice, verifica il rilevamento con un piccolo importo su testnet/mainnet.
3. Crea **etichette** separate per campagne, fatture o controparti, se il wallet supporta le etichette BIP 352. Le etichette agevolano la contabilità locale senza pubblicare indirizzi collegabili.
4. Pubblica il codice Silent Payment statico tramite un canale autenticato. È riutilizzabile, ma un impostore potrebbe sostituirlo con un proprio codice.
5. Quando possibile, esegui la scansione tramite un nodo completo locale. Un server di indicizzazione/scansione di terze parti può apprendere gli orari delle richieste o i dati dei filtri, anche se non può spendere i fondi.
6. Tieni le UTXO rilevate etichettate e applica le stesse regole di controllo delle monete usate per i normali Bitcoin. Spenderle o consolidarle può rivelare legami tra i proprietari.
7. Verifica che il ripristino individui i pagamenti senza dipendere da un indice esterno di cui non è stato eseguito il backup.

### <span class="translation-source-anchor" id="sender-workflow"></span>Procedura per il mittente

1. Verifica che il wallet supporti l’invio alla versione dell’indirizzo e autentica il lungo codice statico del destinatario.
2. Lascia che sia il wallet a generare l’output; non convertire né troncare manualmente il codice.
3. Esamina attentamente gli input selezionati. I Silent Payments migliorano la privacy degli indirizzi dei destinatari, ma gli input del mittente restano visibili sulla blockchain pubblica.
4. Usa le funzionalità di aumento delle commissioni e di gestione PSBT supportate dal wallet. BIP 352 richiede di ricalcolare gli output se gli input cambiano, e alcune modalità di firma non sono sicure.
5. Conserva una ricevuta o una prova cifrata necessaria per eventuali contestazioni o per la contabilità.

I Silent Payments risolvono il problema della pubblicazione ripetuta degli indirizzi dei destinatari. Non nascondono gli importi, la tempistica delle transazioni, il cluster del mittente, la cronologia di acquisizione o le successive spese congiunte.

## <span class="translation-source-anchor" id="zcash-fully-shielded-payments"></span>Pagamenti Zcash completamente schermati

Zcash supporta pool di valore trasparenti e schermati. Le transazioni schermate Orchard usano prove a conoscenza zero, così i nodi possono verificarne la validità mentre i dettagli della transazione sono cifrati; Gli indirizzi unificati possono contenere più tipi di destinatario.<sup>[[2]](#references)</sup> La privacy dipende dal percorso effettivamente scelto dal wallet, non dal primo carattere dell’indirizzo visualizzato.

### <span class="translation-source-anchor" id="shielded-workflow"></span>Procedura schermata

1. Scegli un wallet aggiornato che indichi chiaramente il comportamento **schermato per impostazione predefinita** e il supporto attuale per Orchard. Verifica il download ed esegui il backup e il test della seed.
2. Ottieni ZEC legalmente e registra la base e la provenienza. L’exchange conosce comunque l’acquisto e il prelievo.
3. Ricevi su un indirizzo unificato supportato dal wallet, poi controlla se la transazione è finita in un pool schermato. Non dare per scontato che la schermatura avvenga automaticamente: verifica il funzionamento del wallet.
4. Preferisci i trasferimenti **da schermato a schermato** . I trasferimenti dal trasparente allo schermato e dallo schermato al trasparente espongono valori e tempistiche pubblici e possono consentire di correlare gli importi; la specifica Orchard osserva che spendere verso un indirizzo non Orchard rivela il valore della transazione.<sup>[[3]](#references)</sup>
5. Evita trasferimenti di andata e ritorno con importi esatti e insoliti e attraversamenti immediati del confine. È una buona pratica per la privacy, non un’autorizzazione a occultare la titolarità o le informazioni da dichiarare.
6. Usa il percorso per la privacy di rete supportato dal wallet. La crittografia schermata non nasconde l’indirizzo IP o la tempistica ai server del wallet o ai peer.
7. Conserva registrazioni interne per la conformità e usa le chiavi di visualizzazione solo per audit o divulgazioni intenzionali, dopo averne compreso la portata.
8. Verifica che il wallet o l’exchange del destinatario siano compatibili prima di inviare; un destinatario trasparente imposto modifica le caratteristiche di privacy.

## <span class="translation-source-anchor" id="gnu-taler-anonymous-payer-accountable-merchant"></span>GNU Taler: pagatore anonimo, commerciante identificabile

GNU Taler è un protocollo di pagamento elettronico aperto che usa valute tradizionali, firme cieche e l’integrazione con exchange e banche regolamentati. Il suo design mira a mantenere anonimi i clienti nei confronti dei commercianti, mentre questi ultimi restano identificabili e soggetti a tassazione.<sup>[[4]](#references)</sup> Non è una criptovaluta e la disponibilità dipende dalla presenza di un exchange, una banca, un wallet e un commerciante compatibili nella regione.

### <span class="translation-source-anchor" id="user-workflow-where-deployed"></span>Procedura utente nei luoghi in cui il servizio è disponibile

1. Individua un exchange Taler operativo e un commerciante che operi nella valuta e nella giurisdizione pertinenti; leggi i termini, le commissioni e le informative KYC e sulla privacy aggiornati.
2. Installa il wallet ufficiale e verificane la provenienza. Proteggi i dati di backup e ripristino del wallet come denaro contante, perché il valore contenuto nel wallet può essere un bene al portatore.
3. Preleva valore tramite la procedura bancaria o dell’exchange supportata, fornendo informazioni veritiere. L’istituto che fornisce i fondi o l’exchange può conoscere il prelievo, anche se le firme cieche interrompono il collegamento diretto tra la moneta e il prelievo.
4. Esamina il contratto del commerciante nel wallet: identità del commerciante, articolo/riepilogo, importo, commissioni, condizioni di rimborso e consegna.
5. Effettua il pagamento e conserva i dati della ricevuta necessari per rimborsi, garanzie, contabilità o imposte.
6. Non riutilizzare gli identificatori facoltativi di sessione/account del commerciante se è necessario che il commerciante non possa collegare le tue attività.
7. Includi nel modello di minaccia i metadati del wallet, della rete e della consegna: la crittografia dei pagamenti di Taler non nasconde un indirizzo di spedizione né un endpoint compromesso.

Il commerciante e l'exchange restano responsabili e la gestione di uno dei due componenti può costituire un'attività regolamentata di servizi di pagamento.

## <span class="translation-source-anchor" id="federated-chaumian-e-cash"></span>E-cash Chaumian federato

L'e-cash Chaumian usa firme cieche, affinché una zecca firmi un token senza vedere il token non accecato che verrà speso in seguito. Fedimint distribuisce la custodia delle riserve e la firma tra i membri di una federazione di guardian; la sua documentazione afferma che i guardian vedono le riserve aggregate e le banconote in circolazione, ma non dovrebbero vedere i singoli saldi né chi ha pagato chi all'interno della federazione.<sup>[[5]](#references)</sup>

Si tratta di **valore al portatore custodito da terzi**. Un quorum sufficiente di guardian controlla le riserve; il fallimento della federazione, guardian disonesti, bug nel software o la perdita dello stato del client possono causare perdite. I depositi, i prelievi e i gateway Lightning sono eventi visibili ai confini del sistema e possono consentire correlazioni basate su tempi e importi.

### <span class="translation-source-anchor" id="limited-risk-workflow"></span>Procedura a rischio limitato

1. Usa solo una piccola somma che puoi permetterti di perdere. Considera le federazioni pubbliche o sconosciute più rischiose di quelle con guardian responsabili nel mondo reale.
2. Verifica l'invito alla federazione tramite un canale autenticato e annota le identità dei guardian, il quorum, la giurisdizione, le commissioni, le procedure di recupero e le politiche di chiusura.
3. Installa un wallet compatibile e aggiornato, verificalo e comprendi il suo sistema di backup prima di depositare.
4. Deposita Bitcoin acquisiti legalmente tramite la procedura documentata. Registra l'operazione di peg-in ai fini contabili e supponi che i tempi e l'importo siano pubblici o noti al confine del sistema.
5. All'interno della federazione, usa richieste di pagamento nuove ed evita di aggiungere identificatori di account, chat o consegna che ricreino il collegamento eliminato dalla firma cieca.
6. Per i pagamenti Lightning, considera il gateway un ulteriore osservatore delle fatture e dei tempi degli eventi al confine del sistema.
7. Riscatta o preleva secondo le regole, tenendo presente che un importo insolito e tempi ravvicinati possono essere correlati a un deposito o a un pagamento esterno.
8. Conserva privatamente i documenti fiscali, di provenienza e di autorizzazione; non chiedere ai guardian o ai gateway di dichiarare il falso sulle attività.

Non descrivere l'e-cash federato come privo di fiducia, a custodia autonoma o garantito anonimo.

## <span class="translation-source-anchor" id="bolt-12-offers-and-route-blinding"></span>Offerte BOLT 12 e offuscamento delle rotte

Le offerte BOLT 12 possono essere riutilizzate senza pubblicare un indirizzo on-chain stabile e possono usare percorsi offuscati, così che chi paga non debba conoscere l'identità o il percorso chiari del nodo del destinatario. Questa funzione integra, ma non sostituisce, l'attuale instradamento onion di Lightning.

Prima dell'uso:

1. Verifica che i wallet del mittente e del destinatario supportino le stesse funzionalità BOLT 12 aggiornate; non dedurre il supporto dalla generica dicitura «Lightning».
2. Autentica l'offerta tramite un canale separato e controlla l'importo, l'emittente o la descrizione e le regole di ricorrenza.
3. Usa un contesto di fatturazione/pagamento nuovo, generato dall’offerta.
4. Mantieni al minimo gli alias dei nodi, le informazioni di contatto pubbliche e gli endpoint di rete stabili.
5. Presumi che mittente/destinatario, primo/ultimo hop, servizio di wallet, grafo dei canali e finanziamento/chiusura on-chain continuino a rivelare parti della relazione.

## <span class="translation-source-anchor" id="auditability-without-public-disclosure"></span>Verificabilità senza divulgazione pubblica

Privacy e audit possono coesistere:

- Mantieni etichette, fatture, autorizzazioni, costo di acquisto e mappature della proprietà crittografati al di fuori del protocollo pubblico.
- Separa una **chiave di visualizzazione/audit** da una chiave di spesa, quando il protocollo la prevede; prima verifica su un wallet di prova cosa rivela esattamente.
- Fornisci al revisore la prova minima con ambito limitato, anziché un seed o una credenziale di spesa senza restrizioni.
- Registra la versione del software, il protocollo/pool, l’ID della transazione o la prova, lo scopo della controparte e la fonte del tasso di cambio al momento della transazione.
- Definisci tempi di conservazione e cancellazione, invece di accumulare un grafo permanente delle identità non crittografato.

## <span class="translation-source-anchor" id="selection-checklist"></span>Lista di controllo per la scelta

- [ ] Il campo nascosto e l’osservatore sono definiti con precisione.
- [ ] Il supporto del wallet/protocollo è stato verificato alla data della transazione.
- [ ] I collegamenti tra acquisizione, rete, nodo/RPC, controparte, consegna e spesa successiva sono documentati.
- [ ] I rischi relativi a custodia, recupero, liquidità, solvibilità dell’emittente/federazione e rimborsi sono accettati.
- [ ] I dati richiesti su identità, imposte, sanzioni, provenienza e organizzazione restano accurati.
- [ ] Un test completo su piccola scala, compresi il recupero e la prova di audit, è riuscito.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [BIP 352 — Pagamenti silenziosi](https://github.com/bitcoin/bips/blob/master/bip-0352.mediawiki)
- [2] [Zcash — Indirizzi unificati](https://z.cash/learn/what-are-zcash-unified-addresses/) e [Il libro di Orchard — Chiavi e indirizzi](https://zcash.github.io/orchard/design/keys.html)
- [3] [ZIP 224 — Protocollo schermato Orchard](https://zips.z.cash/zip-0224)
- [4] [Documentazione di GNU Taler](https://docs.taler.net/) e [Manuale per commercianti — Informazioni su GNU Taler](https://docs.taler.net/taler-merchant-manual.html)
- [5] [Fedimint — Come funziona](https://fedimint.org/users/how-it-works), [Come funzionano le federazioni](https://fedimint.org/guardians/how-federations-work) e [Firme cieche a soglia](https://docs.fedimint.org/crypto/index.html)
- [6] [BOLT 12 — Offerte](https://github.com/lightning/bolts/blob/master/12-offer-encoding.md)
{{#include ../banners/hacktricks-training.md}}
