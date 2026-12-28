# <span class="translation-source-anchor" id="private-digital-payments"></span>Pagamenti digitali privati

{{#include ../banners/hacktricks-training.md}}

La privacy dei pagamenti consiste nel divulgare in modo controllato i dati delle transazioni. Non è un modo per legittimare fondi illeciti, evadere le imposte o aggirare le sanzioni, eludere le procedure KYC, usare false identità o nascondere un incarico non autorizzato. Un pagamento può essere privato nei confronti di un commerciante, pur restando pienamente visibile a un emittente, a un circuito, a un datore di lavoro, a un’autorità fiscale o a un investigatore.

Il [Catalogo delle tecniche di pagamento anonimo](anonymous-payment-techniques.md) è un inventario standardizzato con `Pros`, `Cons`, `Procedure` legale e dettagliata e `Detection` per ogni categoria. Questa pagina approfondisce i metodi di pagamento tradizionali.

{% hint style="danger" %}
Non usare mai account rubati, identità sintetiche, prestanome, false dichiarazioni di residenza o di provenienza dei fondi, frazionamento delle transazioni («structuring») o intermediari opachi che offrono «carte senza KYC». Verifica le leggi vigenti e le condizioni dei fornitori in ogni giurisdizione pertinente.
{% endhint %}

## <span class="translation-source-anchor" id="define-the-privacy-property"></span>Definire la proprietà di privacy

Individua l’osservatore prima di scegliere il circuito:

| Osservatore | Dati tipici | Controllo utile | Cosa resta visibile |
|---|---|---|---|
| Commerciante | Nome, e-mail, indirizzo, token della carta, IP/dispositivo, carrello | Pagamento come ospite, dati facoltativi ridotti al minimo, carta virtuale specifica per il commerciante | Dati di consegna, account e telemetria antifrode |
| Emittente/elaboratore dei pagamenti | Identità legale, fonte dei fondi, commerciante, importo, ora, dispositivo | Scegliere un fornitore regolamentato con buone condizioni in materia di privacy e sicurezza | Il fornitore continua a elaborare i dati e può conservare o divulgare i registri |
| Datore di lavoro/responsabile dell’incarico | Spesa, operatore e finalità | Budget separato per l’incarico e registro con accesso controllato | Una governance legittima richiede l’attribuzione interna |
| Osservatore della blockchain pubblica | Indirizzi, flussi, importi e orari, a seconda della blockchain | Disciplina adeguata nell’uso del protocollo e del wallet | L’acquisto, gli endpoint e le spese successive possono ricollegare le attività |
| Operatore di rete/RPC/nodo | IP, richieste al wallet, trasmissioni di transazioni | Nodo locale o rete per la privacy adeguata | Tempistiche e comportamento degli endpoint possono comunque essere correlati |
| Osservatore fisico | Volto, posizione, veicolo, telecamere di sorveglianza, ricevuta | Normali precauzioni per la privacy personale | Il contante non rende una persona fisicamente invisibile |

Il CFPB descrive le app di pagamento come in grado di raccogliere dati relativi a identità, dispositivo, posizione, contatti, transazioni e comportamento; le norme statali sulla privacy non impediscono necessariamente la monetizzazione o ogni uso secondario.<sup>[[1]](#references)</sup> Leggi l’informativa effettiva del fornitore invece di dedurre il livello di privacy dal nome del prodotto.

## <span class="translation-source-anchor" id="compare-payment-methods"></span>Confronto tra metodi di pagamento

| Metodo | Vantaggio per la privacy | Principali osservatori/collegamenti | Uso appropriato |
|---|---|---|---|
| Contanti | Nessun registro della rete di pagamento | Destinatario, telecamere, testimoni, norme sulla segnalazione del contante | Acquisti locali leciti, dove accettati |
| Carta prepagata/gift card a circuito aperto | Separa il numero della carta da quello della carta principale | Venditore, fornitore del servizio di attivazione/registrazione, fonte di finanziamento, esercente | Gestione del budget o compartimentazione limitata degli esercenti |
| Numero di carta virtuale/monouso | Nasconde all’esercente il PAN riutilizzabile; revoca semplice | L’emittente continua a conoscere l’identità e la transazione | Compartimentazione degli esercenti online |
| Token del portafoglio digitale | Il dispositivo/esercente riceve un token anziché il PAN sottostante | Fornitore del portafoglio digitale, emittente, circuito di pagamento ed esercente | Sicurezza delle credenziali, non anonimato |
| Bonifico/app | Traccia di controllo comoda | Banca/app, controparte e identità collegata | Pagamenti organizzativi tracciabili |
| Criptovaluta | Varia a seconda del protocollo; la custodia autonoma può ridurre l’esposizione al custode | Registro pubblico o protocollo per la privacy, exchange, endpoint, controparte | Trasferimenti leciti dopo un’analisi specifica del protocollo |

## <span class="translation-source-anchor" id="cash"></span>Contanti

I contanti sono ancora considerati importanti per la privacy e l’inclusione e non generano una registrazione nella rete di pagamento.<sup>[[2]](#references)</sup> Non impediscono però il tracciamento tramite telecamere di sorveglianza, testimoni, posizione del dispositivo, ricevute, numeri di serie in casi particolari o obblighi di segnalazione previsti dalla legge.

### <span class="translation-source-anchor" id="lawful-workflow"></span>Flusso di lavoro legale

1. Verifica l’accettazione e i limiti locali all’uso dei contanti prima della transazione. I limiti variano in base al paese e al tipo di parte e cambiano nel tempo.
2. Effettua il normale acquisto con un’unica transazione regolare. **Non suddividerla mai** per evitare una soglia o una segnalazione.
3. Rifiuta il tracciamento facoltativo per la fidelizzazione o la raccolta di dati a fini di marketing. Fornisci dati veritieri quando richiesti per garanzia, sicurezza, consegna, imposte o obblighi di legge.
4. Conserva le prove d’acquisto necessarie e i documenti contabili obbligatori in un archivio crittografato, con una data di conservazione prestabilita.
5. Per un’organizzazione, effettua i rimborsi tramite la procedura approvata e registra operatore, autorizzazione, finalità, importo, data e ricevuta.

Negli Stati Uniti, alcune attività commerciali devono presentare il modulo 8300 per gli incassi in contanti superiori a 10.000 dollari, comprese le transazioni correlate; suddividere intenzionalmente le transazioni può costituire di per sé un illecito di strutturazione.<sup>[[3]](#references)</sup> Le norme variano a seconda della giurisdizione: per esempio, la Spagna pubblica una propria restrizione legale sui pagamenti in contanti.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="prepaid-and-gift-cards"></span>Carte prepagate e carte regalo

«Prepagata» non significa anonima. Un negozio, un emittente, un gestore del programma, una banca che fornisce i fondi e un esercente possono correlare acquisto, attivazione, dispositivo, indirizzo IP, posizione e spese. Ricariche, prelievi agli sportelli automatici, uso internazionale, limiti più elevati o protezione in caso di smarrimento richiedono spesso la registrazione.

Le indicazioni statunitensi per i consumatori spiegano che gli emittenti possono richiedere dati identificativi per la verifica prevista dalla legge e rifiutare una carta registrata se la verifica non va a buon fine.<sup>[[5]](#references)</sup> Le norme FinCEN definiscono quali programmi prepagati e partecipanti hanno obblighi antiriciclaggio.<sup>[[6]](#references)</sup> Nell’UE, le già limitate eccezioni per la moneta elettronica anonima sono state ridotte dalla direttiva (UE) 2018/843; il regolamento (UE) 2024/1624 modifica nuovamente il quadro, ma si applica in generale a partire dal **10 luglio 2027**, quindi non descriverlo come già in vigore nel 2026.<sup>[[7]](#references)</sup>

Utilizza fondi prepagati solo se ottenuti legalmente da un emittente identificabile, se le condizioni ne consentono l’uso previsto e se il vantaggio consiste nel gestire il budget o nel separare il pagamento dalla credenziale principale. Evita i mercati di rivendita e i broker che pubblicizzano carte «anonime» non verificabili: i fondi potrebbero essere rubati, già riscattati, soggetti a restrizioni geografiche o a confisca.

## <span class="translation-source-anchor" id="virtual-cards-and-wallet-tokens"></span>Carte virtuali e token per wallet

Un numero di carta virtuale (VCN) viene in genere emesso nell’ambito di un conto reale e verificato. I numeri specifici per esercente o monouso riducono il rischio derivante da violazioni dei dati e la correlazione del PAN tra esercenti; **non** nascondono la transazione all’emittente. La tokenizzazione del circuito sostituisce analogamente la credenziale della carta con un token soggetto a restrizioni.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="merchant-compartmentalized-workflow"></span>Procedura con separazione per esercente

1. Apri un conto presso un emittente regolamentato, fornendo dati accurati su identità, residenza e provenienza dei fondi.
2. Proteggilo con una password univoca, l’autenticazione a più fattori resistente al phishing, se disponibile, avvisi di accesso e codici di recupero conservati offline.
3. Genera un VCN vincolato a un esercente o monouso. Imposta un limite ragionevole di importo o di durata, se disponibile.
4. Usa il checkout come ospite e ometti solo i campi **facoltativi** relativi a profilo, fidelizzazione e marketing. Fornisci dati accurati di fatturazione, consegna e fiscali, quando richiesti.
5. Evita di accedere con provider di identità non pertinenti; usa un ambiente isolato del browser per l’account o l’attività e il percorso di rete approvato.
6. Salva la ricevuta e l’associazione tra VCN e finalità in un registro interno crittografato.
7. Blocca o revoca il numero dopo il periodo previsto per rimborsi e contestazioni degli addebiti; controlla il conto principale per individuare autorizzazioni inattese.

Capital One e Google documentano che i numeri virtuali restano collegati al conto sottostante, mentre EMVCo/Visa descrivono la tokenizzazione come sostituzione delle credenziali e limitazione del dominio, non come anonimato del pagatore.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="delivery-accounts-and-refunds"></span>Consegna, account e rimborsi

Il pagamento è solo un collegamento nel grafo delle correlazioni:

- Una carta univoca non basta se si riutilizzano un indirizzo email personale, un numero di telefono, un profilo del browser, un indirizzo IP o un account fedeltà.
- La consegna fisica richiede normalmente un destinatario e un luogo legittimi. Non usare l'indirizzo di una persona estranea né spacciarti per un residente. I servizi di ricezione aziendali autorizzati sono più sicuri dei dati inventati.
- I beni digitali possono registrare l'identità dell'account, l'indirizzo IP, l'impronta digitale del dispositivo, l'attivazione della licenza e i download.
- I rimborsi vengono comunemente riaccreditati sul metodo di pagamento originale. Le richieste di ricevere fondi e inoltrarli o rimborsarli altrove sono un segnale di frode e di attività da prestanome finanziario.
- Le descrizioni degli addebiti, il testo delle fatture e le notifiche di spedizione possono rivelare un acquisto sensibile ai delegati dell'account; configura con attenzione gli accessi e gli avvisi.

## <span class="translation-source-anchor" id="authorized-red-team-purchases"></span>Acquisti autorizzati per attività di red team

Un incarico dovrebbe essere discreto verso l'esterno e tracciabile all'interno:

1. Ottieni per iscritto l'ambito, lo scopo, il limite di spesa, l'approvatore, i commercianti e gli asset autorizzati, nonché le regole di rimborso.
2. Usa un account di pagamento controllato dall'organizzazione e una VCN o un sottoconto separato per ogni incarico o commerciante.
3. Fornisci ai provider dati di fatturazione e registrazione accurati. La protezione dei dati di registrazione pubblici può ridurre l'esposizione, ma non autorizza a mentire.
4. Mantieni un registro crittografato con operatore, approvazione, scopo, data, importo, controparte, identificativo dell'asset e ricevuta.
5. Verifica le controparti come richiesto e rispetta gli obblighi dei provider e quelli relativi a sanzioni, imposte e segnalazioni.
6. Concedi all'ufficio finanziario solo gli accessi necessari e agli operatori solo le limitate capacità di spesa di cui hanno bisogno.
7. Durante la dismissione, chiudi o congela le credenziali di pagamento, riconcilia gli addebiti e i rimborsi in sospeso e conserva i registri secondo le regole interne.

Per le scelte specifiche sulle criptovalute, continua con [Privacy delle criptovalute](cryptocurrency-privacy.md). Per l'infrastruttura supportata da tali acquisti, consulta [Infrastruttura autorizzata per red team](authorized-red-team-infrastructure.md).

## <span class="translation-source-anchor" id="verification-checklist"></span>Lista di controllo per la verifica

- [ ] La proprietà di privacy desiderata e gli osservatori sono stati messi per iscritto.
- [ ] Le regole del provider, del commerciante e della giurisdizione sono state verificate di recente.
- [ ] Le dichiarazioni relative all'identità e alla provenienza dei fondi sono veritiere.
- [ ] I dati facoltativi richiesti dal commerciante sono ridotti al minimo senza compromettere le verifiche obbligatorie.
- [ ] Sono noti i collegamenti tra finanziamento, dispositivo, rete, account, consegna e rimborso.
- [ ] Non sono coinvolti elusione delle soglie, controparti vietate, prestanome, credenziali rubate o identità di terzi.
- [ ] Le ricevute, le approvazioni, i documenti fiscali e le informazioni di recupero richiesti sono crittografati e soggetti a controlli di accesso.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [CFPB statunitense — Richiesta di informazioni sulla raccolta, l’uso e la monetizzazione dei dati sui pagamenti dei consumatori e di altri dati finanziari personali](https://files.consumerfinance.gov/f/documents/cfpb_privacy-rfi-2025-01.pdf) e [Leggi statali sulla privacy dei consumatori e monetizzazione dei dati finanziari dei consumatori](https://www.consumerfinance.gov/data-research/research-reports/state-consumer-privacy-laws-and-the-monetization-of-consumer-financial-data/)
- [2] [Banca centrale europea — Studio sugli atteggiamenti dei consumatori dell’area dell’euro nei confronti dei pagamenti (SPACE) 2024](https://www.ecb.europa.eu/stats/ecb_surveys/space/html/ecb.space2024~19d46f0f17.en.html)
- [3] [IRS statunitense — Istruzioni per il modulo 8300](https://www.irs.gov/instructions/i8300) e [FinCEN — Obbligo di segnalazione delle operazioni in valuta](https://www.fincen.gov/fincen-educational-pamphlet-currency-transaction-reporting-requirement)
- [4] [Agenzia delle Entrate spagnola — Segnalazione dei pagamenti in contanti](https://sede.agenciatributaria.gob.es/Sede/colaborar-agencia-tributaria/denuncias/denuncia-pagos-efectivo.html)
- [5] CFPB statunitense — [Perché mi vengono chieste informazioni personali per attivare o registrare una carta prepagata?](https://www.consumerfinance.gov/ask-cfpb/why-am-i-being-asked-for-personal-information-to-activate-or-register-a-prepaid-card-en-443/) e [Mi può essere negata una carta prepagata?](https://www.consumerfinance.gov/ask-cfpb/can-i-be-declined-for-a-prepaid-card-en-437/)
- [6] [FinCEN — Regola definitiva sull’accesso prepagato](https://www.fincen.gov/resources/statutes-regulations/guidance/final-rule-definitions-and-other-regulations-relating)
- [7] [Direttiva (UE) 2018/843](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32018L0843) e [Regolamento (UE) 2024/1624](https://eur-lex.europa.eu/eli/reg/2024/1624)
- [8] [Capital One — Uso delle carte di credito virtuali](https://www.capitalone.com/help-center/credit-cards/using-virtual-credit-cards/), [Google Pay — Carte virtuali](https://support.google.com/googlepay/answer/7643925?hl=en), [EMVCo — Tokenizzazione dei pagamenti](https://www.emvco.com/emv-technologies/payment-tokenisation/) e [Visa — Provisioning dei servizi di tokenizzazione](https://developer.visa.com/capabilities/token-service-provisioning)
{{#include ../banners/hacktricks-training.md}}
