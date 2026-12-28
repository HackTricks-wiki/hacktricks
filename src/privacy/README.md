# <span class="translation-source-anchor" id="offensive-privacy-attribution-evasion-and-opsec"></span>Privacy offensiva, elusione dell’attribuzione e OPSEC

{{#include ../banners/hacktricks-training.md}}

Questa sezione esamina la privacy dal punto di vista di una red team, di un operatore di intrusioni e del difensore che cerca di ricostruire le attività dell’operatore. **L’anonimato non consiste semplicemente nel nascondere un indirizzo IP.** Le operazioni mature separano le persone, gli endpoint, gli account, l’infrastruttura, i percorsi di rete, i payload e i pagamenti che potrebbero essere collegati in un grafo di attribuzione.

Il materiale include deliberatamente tecniche segnalate in operazioni governative e APT: reti di operational relay box (ORB), dispositivi edge compromessi, nodi di uscita residenziali, livelli di redirector, fast flux, domain fronting, resolver dead-drop, pivot tramite reti wireless nelle vicinanze, dispositivi di rilascio occultati, abuso dei collegamenti satellitari, false identità e stratificazione finanziaria. Ogni tecnica è presentata in base a:

1. l’obiettivo operativo e la mappatura ATT&CK;
2. il meccanismo e i confini di fiducia;
3. ciò che ogni osservatore può comunque registrare;
4. gli errori e gli artefatti persistenti che la rendono inefficace;
5. la telemetria difensiva, le analisi e le misure di mitigazione; e
6. un’emulazione autorizzata che utilizza infrastrutture di proprietà o esplicitamente incluse nell’ambito autorizzato.

È quindi sia un riferimento alle tecniche operative offensive sia un manuale di attribuzione per i difensori. L’obiettivo è rendere comprensibili e verificabili i comportamenti avanzati, non fingere che un singolo servizio commerciale possa rendere invisibile un operatore.

**Ricerca aggiornata al:** 8 settembre 2026. Disponibilità dei provider, comportamento dei prodotti, sanzioni, soglie per contanti e carte prepagate, norme sulla registrazione delle SIM e regolamentazione delle criptovalute cambiano frequentemente; verificale di nuovo prima di farci affidamento.

{% hint style="danger" %}
Comprendere una tecnica non autorizza a metterla in pratica. Le pagine illustrano abusi criminali come la compromissione di router, l’uso del Wi-Fi di un vicino, dispositivi nascosti, identità rubate e riciclaggio, descrivendone i meccanismi e il rilevamento. Le procedure di riproduzione utilizzano esclusivamente sistemi di laboratorio di proprietà, identità sintetiche e risorse di test. Non accedere mai a sistemi di terzi, non eludere le procedure KYC o le sanzioni e non occultare proventi criminali. L’accesso non autorizzato è un reato in molte giurisdizioni, anche ai sensi del CFAA statunitense, del Computer Misuse Act del Regno Unito e delle leggi degli Stati membri dell’UE che attuano la Direttiva 2013/40/UE.<sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>
{% endhint %}

## <span class="translation-source-anchor" id="adversary-objective-map"></span>Mappa degli obiettivi dell’avversario

| Obiettivo dell’avversario | Famiglie di tecniche | Principale quesito difensivo |
|---|---|---|
| Nascondere la provenienza dell’operatore | VPN/Tor, proxy esterni e multi-hop, nodi di uscita residenziali/mobili, ORB, collegamenti satellitari | L’indirizzo dell’ultimo hop appartiene all’attore, a una vittima inconsapevole o a un relay di breve durata? |
| Mantenere irrintracciabile il vero C2 | redirector, CDN, domain fronting, resolver dead-drop, DNS dinamico, fast flux | Quale comportamento stabile persiste quando cambiano IP o domini? |
| Sfruttare fiducia e reputazione | server compromessi, router, account di servizi cloud e web, shadowing dei domini | Una risorsa affidabile si comporta in modo diverso rispetto al suo andamento storico? |
| Oltrepassare un confine fisico o di rete | pivot Wi-Fi verso dispositivi vicini, drop in loco, periferiche rogue, backhaul cellulare | Quale nuova radio, dispositivo, porta dello switch o tunnel in uscita è comparso? |
| Separare la persona dall’operazione | identità fittizie, compartimentazione di account e dispositivi, comunicazioni di copertura, separazione degli acquisti | Quale campo di recupero, browser, orario, lingua, pagamento o evento amministrativo collega le identità fittizie? |
| Occultare i finanziamenti e il prelievo dei fondi | intermediari/prestanome, valore prepagato, mixer, CoinJoin, catene di peel, chain hopping, broker OTC | Dove si ricongiungono i dati d’identità on-chain e off-chain? |

I concetti ATT&CK più vicini relativi allo sviluppo delle risorse e al C2 sono **Acquisire infrastruttura (T1583)**, **Compromettere infrastruttura (T1584)**, **Creare/compromettere account (T1585/T1586)**, **Proxy (T1090)**, **Risoluzione dinamica (T1568)** e **Servizio Web (T1102)**.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="privacy-pseudonymity-anonymity-and-security"></span>Privacy, pseudonimato, anonimato e sicurezza

| Obiettivo | Significato | Errore tipico |
|---|---|---|
| **Riservatezza** | Gli estranei non possono leggere il contenuto | I metadati identificano comunque le parti |
| **Privacy** | La divulgazione delle informazioni è limitata a quanto necessario | Un provider conserva più dati del previsto |
| **Pseudonimato** | L’attività utilizza un’identità stabile non associata pubblicamente a un’identità legale | Un’email di recupero, un pagamento, un IP, una foto o lo stile di scrittura la collegano |
| **Anonimato** | Un osservatore non può distinguere l’attore da un insieme significativo di altre persone | Accessi, impronte digitali, orari, posizione o correlazioni tra transazioni riducono l’insieme |
| **Non collegabilità** | Non è possibile attribuire con affidabilità due azioni allo stesso attore | Identificatori riutilizzati, attività simultanee o infrastrutture condivise le collegano |
| **Sicurezza** | I sistemi resistono alle compromissioni | Un account sicuro ma identificato resta non anonimo |

Queste proprietà dipendono dall’osservatore. Un commerciante potrebbe non vedere il numero della carta, mentre l’emittente conosce comunque il cliente e la transazione. Un sito web potrebbe vedere un’uscita Tor anziché l’IP di casa, mentre l’accesso a un account identifica immediatamente l’utente.

## <span class="translation-source-anchor" id="start-with-the-observer"></span>Parti dall’osservatore

Prima di scegliere gli strumenti, annota:

1. **Beni da proteggere:** identità, posizione, destinazioni di navigazione, contenuto dei messaggi, rete sociale, dettagli di pagamento, nome del cliente, infrastruttura sorgente del red team o prove archiviate.
2. **Osservatori:** gestore del Wi-Fi locale, ISP/operatore mobile, VPN, nodo d’ingresso/uscita Tor, resolver DNS, sito web, rete pubblicitaria, host cloud, emittente del pagamento, commerciante, exchange, controparti, datore di lavoro o governo.
3. **Elementi di correlazione:** indirizzo IP, campi dell’account/di recupero, numero di telefono, identificatori del dispositivo, cookie, impronta digitale del browser, fuso orario, strumento di pagamento, indirizzo di spedizione, stile di scrittura, grafo delle transazioni, presenza fisica e telecamere.
4. **Capacità e tempi:** il tracciamento commerciale passivo è diverso da un osservatore mirato in grado di ottenere dati dai provider tramite ingiunzione, sequestrare endpoint o monitorare entrambi i capi di una connessione.
5. **Costo del fallimento:** imbarazzo, sospensione dell’account, danni al cliente, perdite finanziarie, pericolo fisico o esposizione legale.

Scegli poi i controlli minimi sostenibili. Un piano complicato che viene aggirato abitualmente è meno efficace di un piano più semplice applicato con costanza.

## <span class="translation-source-anchor" id="quick-decision-table"></span>Tabella decisionale rapida

| Esigenza | Punto di partenza sensato | Cosa **non** risolve |
|---|---|---|
| Nascondere i metadati di navigazione a un ISP o alla rete locale | VPN affidabile o Tor Browser | Account, cookie, impronta digitale del dispositivo, compromissione dell'endpoint |
| Maggiore anonimato sul web | Tor Browser; Tails per una sessione senza tracce | Correlazione globale del traffico, rivelazioni personali, osservazione fisica |
| Lavoro compartimentato e persistente | Whonix o Qubes-Whonix; qube o profili separati | Compromissione dell'hypervisor o dell'host, collegamento delle identità tramite il comportamento |
| Uscita rapida autorizzata per red team | Jump host fornito dal cliente o VPS/VPN specifico per l'incarico | Attribuzione al provider/cliente; obblighi relativi all'ambito e alle policy cloud |
| Ridurre l'esposizione del numero della carta al commerciante | Carta virtuale dell'emittente o portafoglio con tokenizzazione | Informazioni note all'emittente/rete, dati di spedizione, account e dispositivo |
| Ridurre al minimo i dati di pagamento al punto vendita | Contanti ottenuti legalmente, ove accettati | Videosorveglianza, ricevute, tracciabilità del prelievo, limiti sui contanti |
| Migliorare la privacy delle criptovalute sulle blockchain pubbliche | Portafoglio/nodo personale, nuovi indirizzi, controllo delle monete, Tor, PayJoin supportato | Exchange/KYC, registri delle controparti, analisi permanente della blockchain |
| Riservatezza predefinita degli importi on-chain, dei destinatari e dei mittenti | Monero con contesti di portafoglio separati e privacy di rete | Registri di acquisizione e conversione in valuta tradizionale, compromissione degli endpoint, dati dei commercianti e delle spedizioni |

## <span class="translation-source-anchor" id="core-rules"></span>Regole fondamentali

- **Separa i contesti prima di iniziare.** Separarli a posteriori, dopo che account, dispositivi e pagamenti sono già stati collegati, raramente cancella la cronologia.
- **Non personalizzare fino a diventare un caso unico.** Il fingerprinting del browser può correlare le attività anche dopo la cancellazione dei cookie o il cambio dell’indirizzo IP; di solito sono preferibili configurazioni standard, con gruppi di anonimato più ampi.<sup>[[5]](#references)</sup>
- **Proteggi l’endpoint.** L’anonimato di rete non può salvarti da un dispositivo sbloccato, infetto o sequestrato.
- **Cifra i contenuti e riduci al minimo i metadati.** La cifratura end-to-end protegge il contenuto dei messaggi, ma non necessariamente chi ha comunicato, quando, da dove o con quale dispositivo.
- **Considera i provider degli osservatori.** VPN, servizi di posta elettronica, host cloud, exchange, emittenti di strumenti di pagamento e servizi di inoltro degli alias vedono parti diverse dell’attività.
- **Preferisci affermazioni verificabili.** Cerca documentazione dei protocolli, software riproducibile, audit pubblici, dettagli sulla conservazione dei dati e rapporti di trasparenza, anziché slogan come “di livello militare”.
- **Rivaluta periodicamente.** Servizi, leggi, attori delle minacce e impostazioni predefinite cambiano.

## <span class="translation-source-anchor" id="offensive-first-section-map"></span>Mappa delle sezioni, con priorità alle tecniche offensive

- [Catalogo delle tecniche di accesso anonimo a Internet](anonymous-internet-access-techniques.md) — 48 famiglie di percorsi di accesso, con vantaggi, svantaggi, procedure di distribuzione ed emulazione, rilevamento, esposizione alla cattura e monitoraggio della scoperta dal lato del controllore.
- [Catalogo delle tecniche di pagamento anonimo](anonymous-payment-techniques.md) — 48 famiglie di pagamento, con vantaggi, svantaggi, flussi di lavoro legittimi, rilevamento, esposizione alla cattura e monitoraggio delle compromissioni.
- [Nodi di campo autorizzati resilienti alla cattura](capture-resilient-authorized-field-nodes.md) — rendezvous in uscita stabili, ripristino con doppio uplink, riduzione al minimo dei segreti, esercitazioni di cattura e monitoraggio della scoperta e delle compromissioni per i punti di consegna approvati dai proprietari.
- [Infrastruttura offensiva ed elusione dell’attribuzione](offensive-infrastructure-and-attribution-evasion.md) — ORB, relay multi-hop e residenziali, redirector, domain fronting, fast flux, domain shadowing, servizi web e infrastrutture per le identità fittizie.
- [Accesso fisico e wireless covert](covert-physical-wireless-access.md) — attacchi ai nodi più vicini, accesso pubblico, dispositivi di consegna, backhaul cellulare e abuso dei satelliti.
- [Casi di studio su governi e APT](government-and-apt-case-studies.md) — ricostruzioni di casi pubblici e telemetria che li ha smascherati.
- [Tecniche di offuscamento finanziario](financial-obfuscation-tradecraft.md) — come funziona la stratificazione dei pagamenti, perché fallisce e come gli investigatori la ricostruiscono.
- [Attribuzione, rilevamento e contromisure](attribution-detection-and-countermeasures.md) — un modello di rilevamento trasversale ai livelli e logiche pratiche di ricerca delle minacce.
- [Laboratori autorizzati di emulazione avversaria](authorized-adversary-emulation-labs.md) — esercitazioni riproducibili con reti di proprietà e dati sintetici.

## <span class="translation-source-anchor" id="operator-fundamentals-and-supporting-guides"></span>Fondamenti operativi e guide di supporto

- [Modellazione delle minacce e separazione delle identità](threat-modeling-and-identity-separation.md)
- [Privacy di rete e connettività anonima](network-privacy-and-anonymous-connectivity.md)
- [Architetture avanzate per la privacy di rete](advanced-network-privacy-architectures.md)
- [Sistemi operativi orientati alla privacy](privacy-operating-systems.md)
- [Comunicazioni e condivisione rispettose della privacy](privacy-preserving-communications-and-sharing.md)
- [Infrastruttura autorizzata per red team](authorized-red-team-infrastructure.md)
- [Pagamenti digitali privati](private-digital-payments.md)
- [Privacy delle criptovalute](cryptocurrency-privacy.md)
- [Protocolli di pagamento rispettosi della privacy](privacy-preserving-payment-protocols.md)
- [Test riproducibili sulla privacy](reproducible-privacy-testing.md)
- [Procedure operative per la privacy](operational-privacy-playbooks.md)

## <span class="translation-source-anchor" id="guide-and-verification-index"></span>Indice delle guide e delle verifiche

| Tecnica | Guida alla distribuzione | Test di verifica/guasto |
|---|---|---|
| Tutte le famiglie di tecniche per accedere a Internet | [Catalogo delle tecniche di accesso anonimo a Internet](anonymous-internet-access-techniques.md) | Rilevamento per ogni tecnica e [laboratori riproducibili](authorized-adversary-emulation-labs.md) |
| Tutte le famiglie di tecniche di pagamento | [Catalogo delle tecniche di pagamento anonimo](anonymous-payment-techniques.md) | Rilevamento per ogni tecnica e [laboratorio di pagamento sintetico](authorized-adversary-emulation-labs.md#lab-6-synthetic-peel-chain-and-bridge-graph) |
| Nodo fisico sul campo approvato dal proprietario | [Nodi sul campo autorizzati e resilienti alla cattura](capture-resilient-authorized-field-nodes.md) | Esercitazione di cattura, monitoraggio dello stato fuori dispositivo e procedura operativa in caso di sospetta scoperta |
| ORB, relay residenziali, fronting, fast flux e dead drop | [Infrastrutture offensive ed elusione dell’attribuzione](offensive-infrastructure-and-attribution-evasion.md) | [Laboratori di emulazione proprietari](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) |
| Wi-Fi tra dispositivi vicini, drop, reti cellulari e percorsi satellitari | [Accesso fisico e wireless occulto](covert-physical-wireless-access.md) | [Laboratorio proprietario per pivot wireless](authorized-adversary-emulation-labs.md#lab-4-nearest-neighbor-wireless-pivot) |
| Attribuzione dell’infrastruttura su più livelli e degli operatori | [Attribuzione, rilevamento e contromisure](attribution-detection-and-countermeasures.md) | [Modello di rapporto dell’esercitazione](authorized-adversary-emulation-labs.md#exercise-report-template) |
| Peel chain, mixer, passaggio tra blockchain, prestanome e conversione OTC | [Tecniche di offuscamento finanziario](financial-obfuscation-tradecraft.md) | [Grafo di transazioni sintetico](authorized-adversary-emulation-labs.md#lab-6-synthetic-peel-chain-and-bridge-graph) |
| Comparto identità/browser | [Modellazione delle minacce e separazione delle identità](threat-modeling-and-identity-separation.md) | [Test di browser e sistemi operativi](reproducible-privacy-testing.md#browser-compartment-test) |
| VPN, Tor, Wi-Fi ospite, router da viaggio, rete cellulare | [Privacy di rete e connettività anonima](network-privacy-and-anonymous-connectivity.md) | [Test del percorso di rete](reproducible-privacy-testing.md#network-path-test) |
| Relay distribuiti, OHTTP, namespace, bridge, onion, I2P | [Architetture avanzate per la privacy di rete](advanced-network-privacy-architectures.md) | [Test di Tor/onion e dei percorsi](reproducible-privacy-testing.md#tor-and-onion-service-test) |
| Tails, Whonix e Qubes | [Sistemi operativi per la privacy](privacy-operating-systems.md) | [Test di isolamento del sistema operativo](reproducible-privacy-testing.md#operating-system-isolation-test) |
| Signal, SimpleX, Briar, OnionShare e file crittografati | [Comunicazioni e condivisione rispettose della privacy](privacy-preserving-communications-and-sharing.md) | [Test di comunicazione e file](reproducible-privacy-testing.md#communications-metadata-test) |
| Nodi di uscita/consegna autorizzati per il red team | [Infrastruttura autorizzata del red team](authorized-red-team-infrastructure.md) | [Esercitazione sulla responsabilità](reproducible-privacy-testing.md#authorized-red-team-accountability-drill) |
| Contanti, carte prepagate e virtuali | [Pagamenti digitali privati](private-digital-payments.md) | [Test sulla privacy dei pagamenti](reproducible-privacy-testing.md#payment-privacy-test) |
| Bitcoin, PayJoin/CoinJoin, Lightning e Monero | [Privacy delle criptovalute](cryptocurrency-privacy.md) | [Test sulla privacy dei pagamenti](reproducible-privacy-testing.md#payment-privacy-test) |
| Silent Payments, Zcash, Taler ed e-cash federato | [Protocolli di pagamento rispettosi della privacy](privacy-preserving-payment-protocols.md) | [Test sulla privacy dei pagamenti](reproducible-privacy-testing.md#payment-privacy-test) |

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [EFF Surveillance Self-Defense — Il tuo piano di sicurezza](https://ssd.eff.org/module/your-security-plan)
- [2] [Codice degli Stati Uniti, 18 USC §1030 — Frode e attività correlate in relazione ai computer](https://uscode.house.gov/view.xhtml?req=title:18%20section:1030%20edition:prelim)
- [3] [Computer Misuse Act 1990 del Regno Unito, sezione 1](https://www.legislation.gov.uk/ukpga/1990/18/section/1)
- [4] [EUR-Lex — Direttiva 2013/40/UE sugli attacchi contro i sistemi informativi](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32013L0040)
- [5] [W3C — Mitigare il fingerprinting del browser nelle specifiche web](https://www.w3.org/TR/fingerprinting-guidance/)
- [6] [MITRE ATT&CK — Acquisizione di infrastrutture (T1583) e compromissione di infrastrutture (T1584)](https://attack.mitre.org/techniques/T1584/)
- [7] [MITRE ATT&CK — Proxy (T1090)](https://attack.mitre.org/techniques/T1090/)
{{#include ../banners/hacktricks-training.md}}
