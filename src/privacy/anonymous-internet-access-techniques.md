# <span class="translation-source-anchor" id="anonymous-internet-access-technique-catalog"></span>Catalogo delle tecniche di accesso anonimo a Internet

{{#include ../banners/hacktricks-training.md}}

Questo è l’inventario canonico dei percorsi di accesso. Comprende **famiglie** di protocolli e modalità operative, non tutti i nomi dei fornitori. Nessun percorso Internet garantisce l’anonimato: prove relative all’account, al browser, all’endpoint, alla tempistica, ai pagamenti, al piano di controllo cloud e alla presenza fisica possono compromettere anche un percorso apparentemente perfetto.

Ogni voce usa gli stessi campi. «Procedura» indica una distribuzione lecita o un’emulazione in un laboratorio di proprietà. Quando la tecnica reale dipende dalla compromissione di un router, dal furto di credenziali di accesso o dall’abuso di un intermediario non consenziente, la riproduzione usa sistemi di proprietà dell’esercitazione.

## <span class="translation-source-anchor" id="coverage-matrix"></span>Matrice di copertura

| Famiglia | Cosa vede la destinazione | Proprietà più forte | Velocità | Trattamento |
|---|---|---|---|---|
| NAT condiviso/CGNAT | indirizzo pubblico condiviso | ambiguità tra abbonati | elevata | implementabile |
| VPN, VPS, proxy SOCKS/HTTP/SSH | indirizzo del relay | rapida separazione dell’indirizzo sorgente | elevata | implementabile |
| Multi-hop/relay separato, MASQUE | proxy finale | separazione delle informazioni o tunnel con IP completo | high/moderate | implementabile con relay fidati |
| Tor, bridge, servizio onion | identità di uscita o onion | percorso multi-party e browser comune | moderata | implementabile |
| I2P, GNUnet, mixnet | peer/gateway overlay | resistenza all’overlay o alle analisi temporali | low/variable | specifico dell’applicazione |
| OHTTP/ODoH, Relay privato | gateway/egress | partizionamento di origine/richiesta | elevata | solo applicazioni supportate |
| Wi-Fi pubblico, router da viaggio | indirizzo della sede/del tunnel | cambiamento di posizione/percorso di accesso | elevata | è necessaria l’autorizzazione |
| rete cellulare/eSIM, satellite | indirizzo dell’operatore/del provider | uplink fisico indipendente | high/variable | l’abbonamento/il provider osserva |
| browser remoto/host di salto | ambiente di lavoro remoto | separazione tra endpoint e uscita | elevata | distribuibile |
| Proxy residenziale/mobile | indirizzo del consumatore/operatore | aspetto di rete del consumatore | elevata | consenso/provenienza cruciali |
| ORB/relay compromesso | indirizzo di un'altra vittima | occultamento dell'origine e reputazione presa in prestito | elevata | riproduzione solo in laboratorio di proprietà |
| CDN/fronting/redirector | indirizzo CDN/front-end | protegge l'infrastruttura di back-end | elevata | è necessaria l'approvazione del provider/titolare |
| fast flux/DGA/dead drop | nodo/servizio rotante | resistenza all'individuazione dell'infrastruttura | variabile | riproduzione solo in laboratorio di proprietà |
| Drop/nearest-neighbor | indirizzo locale adiacente al target | attraversa un confine geografico/di rete | elevata | solo laboratorio su sito di proprietà |
| Store-and-forward/offline | gateway o ricevitore fisico | riduce il collegamento temporale delle interazioni | basso | specifico dell'applicazione |
| Trasporto pluggable/a rifrazione | nodo di ingresso Tor o proxy di deviazione cooperante | raggiungibilità resistente alla censura | variabile | client supportato o laboratorio di ricerca |
| gateway IPFS/PIR/recupero remoto | gateway o servizio applicativo | partizionamento di publisher/query/richieste | variabile | solo applicazione con ambito limitato |
| Anycast/QUIC/MPTCP | broker stabile o più sottoflussi | continuità di rendezvous e sessione | alto | disponibilità, non anonimato |
| runner di automazione CI/CD | indirizzo del runner ospitato | uscita tracciabile e temporanea | alto | solo workflow di proprietà |
| Primo hop locale non IP | gateway dell’organizzazione | rimuove lo stack Internet dal sensore | basso | implementazione approvata dal proprietario |

## <span class="translation-source-anchor" id="direct-shared-nat-and-carrier-grade-nat"></span>NAT condiviso diretto e NAT di livello carrier

**Meccanismo:** più utenti condividono un unico indirizzo pubblico; il provider di accesso associa gli indirizzi e le porte lato abbonato alla tupla pubblica.

**Vantaggi:** rapido; non serve un client speciale; il solo IP sul lato destinazione può identificare soltanto un’abitazione, un luogo o un insieme di utenti dello stesso operatore.

**Svantaggi:** il provider può conservare le associazioni tra abbonato, porta e orario; gli account e le impronte digitali restano; altri utenti possono danneggiare la reputazione dell’indirizzo.

**Procedura:** (1) verificare se l’accesso autorizzato usa NAT/CGNAT; (2) registrare l’IP pubblico esatto e la porta sorgente su un endpoint di proprietà; (3) mantenere separate le identità applicative; (4) non considerare gli indirizzi condivisi una misura di privacy; (5) usare un percorso più robusto se l’ISP non deve conoscere le destinazioni.

**Rilevamento:** le destinazioni dovrebbero conservare la porta sorgente e l’orario preciso, non soltanto l’IP. I provider correlano i log di assegnazione NAT; gli investigatori associano le prove relative ad account, dispositivi e browser.

## <span class="translation-source-anchor" id="commercial-vpn"></span>VPN commerciale

**Meccanismo:** una connessione cifrata a tunnel completo termina presso la VPN; le destinazioni vedono il suo punto di uscita. Normalmente la VPN può associare origine, orari e destinazioni.

**Vantaggi:** rapido; semplice; protegge dall’osservazione passiva locale; punti di uscita stabili o condivisi; adatto all’uscita controllata di un red team.

**Svantaggi:** fiducia concentrata; telemetria di fatturazione/accesso; errori di kill switch/DNS/IPv6; spesso i punti di uscita condivisi vengono bloccati per motivi di reputazione.

**Procedura:** (1) identificare provider, proprietario, giurisdizione, conservazione dei dati e policy di valutazione; (2) installare il client ufficiale firmato; (3) abilitare il tunnel completo, la connessione sempre attiva e il comportamento fail-closed; (4) instradare deliberatamente DNS e IPv6; (5) verificare IPv4/IPv6/DNS osservati su un endpoint di proprietà; (6) interrompere/riconnettere il tunnel e confermare che non vi sia alcun fallback in chiaro.<sup>[[1]](#references)</sup>

**Rilevamento:** le reti locali vedono un flusso cifrato prolungato verso l’infrastruttura VPN; i provider dispongono di registri di autenticazione/connessione; le destinazioni usano ASN/reputazione insieme alla correlazione di account, TLS/browser e comportamento.

## <span class="translation-source-anchor" id="self-hosted-vpn-or-rented-vps-egress"></span>VPN autogestita o traffico in uscita tramite VPS a noleggio

**Meccanismo:** l’operatore controlla un gateway WireGuard/OpenVPN o inoltra il traffico tramite un server a noleggio.

**Vantaggi:** velocità elevata e prevedibile; indirizzo fisso inseribile in allowlist; logging/firewall personalizzati; buon controllo degli incidenti.

**Svantaggi:** insieme di anonimato ridotto; tenant cloud, pagamento, accesso sorgente, API e cronologia delle immagini collegano l’operatore; un nuovo server distintivo è facile da raggruppare.

**Procedura:** (1) creare un progetto organizzativo specifico per l’incarico; (2) distribuire un’immagine supportata e un indirizzo fisso; (3) limitare la gestione all’amministrazione tramite MFA/chiavi; (4) configurare il traffico in uscita a tunnel completo e il DNS; (5) consentire solo le destinazioni incluse nell’ambito, ove possibile; (6) verificare il comportamento in caso di perdite/guasti; (7) conservare i registri di audit del controller; (8) eliminare credenziali e risorse al termine dell’incarico.

**Rilevamento:** correlare ASN dell’hosting, indirizzo osservato per la prima volta, impronta del certificato/servizio e comportamento di scansione; i proprietari del cloud utilizzano i log del piano di controllo, della console, della fatturazione e dei flussi.

## <span class="translation-source-anchor" id="http-connect-socks-and-ssh-forwarding"></span>HTTP CONNECT, SOCKS e inoltro SSH

**Meccanismo:** un’applicazione chiede a un proxy di aprire un flusso TCP; SOCKS può anche gestire la risoluzione dei nomi e UDP, a seconda della versione; SSH inoltra i flussi all’interno di un’unica sessione crittografata.

**Vantaggi:** leggero; per singola applicazione; veloce; utile per concatenare proxy e raggiungere reti segmentate.

**Svantaggi:** le applicazioni possono aggirarlo; il DNS può trapelare; il proxy vede gli endpoint adiacenti; lo stato del browser rimane; i proxy aperti possono essere trappole o sistemi compromessi.

**Procedura:** (1) distribuire il proxy su un host di proprietà; (2) richiedere l’autenticazione e limitare le origini e le destinazioni; (3) configurare un profilo applicativo usa e getta; (4) assicurarsi che la risoluzione DNS remota sia attiva quando necessario; (5) verificare con un endpoint DNS/HTTP di proprietà; (6) bloccare l’uscita diretta del carico di lavoro; (7) controllare e ruotare le credenziali del proxy.

**Rilevamento:** individuare i processi in grado di creare tunnel, la negoziazione CONNECT/SOCKS, le sessioni SSH prolungate e le destinazioni non coerenti con l’applicazione; i log del proxy consentono di ricostruire i flussi.

## <span class="translation-source-anchor" id="url-rewriting-web-proxy-and-browser-proxy-extension"></span>Proxy web con riscrittura degli URL ed estensione proxy per browser

**Meccanismo:** un sito web recupera una destinazione e riscrive i link e i moduli attraverso la propria origine, oppure un’estensione indirizza le richieste del browser a un proxy. La destinazione vede il servizio, mentre il servizio può vedere il testo in chiaro dopo la terminazione TLS e iniettare o conservare contenuti.

**Vantaggi:** non serve un client a livello di sistema; veloce per la navigazione semplice; funziona quando è impossibile installare una VPN.

**Svantaggi:** il proxy può leggere credenziali e contenuti, modificare i download e rilevare l’impronta degli utenti; script/WebSocket/download possono aggirarlo; l’estensione del browser dispone di privilegi estesi; insieme di anonimato ridotto e blocchi frequenti.

**Procedura:** (1) utilizzare solo un proxy gestito dall’organizzazione per i test autorizzati; (2) isolarlo in un browser usa e getta senza account personali; (3) vietare l’inserimento di password e il download di file sensibili; (4) verificare che ogni sottorisorsa di una pagina di proprietà venga risolta tramite il proxy; (5) testare il comportamento di WebSocket, download e moduli; (6) rimuovere l’estensione/il profilo dopo l’uso.

**Rilevamento:** la destinazione registra il proxy; l’inventario dei proxy/DNS aziendali e delle estensioni identifica il servizio; i report di sicurezza dei contenuti o le sottorisorse canary di proprietà rivelano gli aggiramenti diretti; i log del proxy associano la sessione utente alle destinazioni.

## <span class="translation-source-anchor" id="multi-hop-proxy-or-provider-multi-hop-vpn"></span>Proxy multi-hop o VPN multi-hop del provider

**Meccanismo:** un nodo d’ingresso vede la sorgente, mentre uno o più relay intermedi la separano dal nodo d’uscita, che vede la destinazione.

**Vantaggi:** nessun relay ordinario deve conoscere entrambe le estremità; il guasto o il sequestro di un nodo rivela meno informazioni; geografia flessibile.

**Svantaggi:** amministrazione e log condivisi vanificano la separazione; latenza; correlazione temporale; più possibilità di guasti e percorsi DNS; lo stesso account o metodo di pagamento può collegare tutti i nodi.

**Procedura:** (1) definire quale osservatore viene escluso da ciascun nodo; (2) utilizzare relay di proprietà o approvati e amministrati in modo indipendente quando la separazione è importante; (3) imporre l’accesso solo tramite il nodo d’ingresso dal carico di lavoro; (4) assicurarsi che ogni relay possa raggiungere solo il nodo successivo; (5) verificare i log a ogni livello; (6) arrestare ciascun nodo e confermare il comportamento fail-closed. Riprodurre con [Lab 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain).

**Rilevamento:** correlare temporizzazione e volume dei flussi NetFlow adiacenti, handshake ripetuti del proxy e infrastruttura di controllo comune; non dedurre la posizione geografica dell’operatore da quella del nodo d’uscita.

## <span class="translation-source-anchor" id="split-knowledge-application-relay-and-ohttp"></span>Relay applicativo a conoscenza separata e OHTTP

**Meccanismo:** il client cifra un messaggio HTTP senza stato e lo invia a un gateway tramite un relay. Il relay vede l’IP del client, ma non la richiesta; il gateway vede la richiesta, ma normalmente solo l’IP del relay.

**Vantaggi:** compartimentazione della privacy solida e verificabile per le richieste supportate; costi inferiori rispetto alle reti di anonimato generiche.

**Svantaggi:** non consente la navigazione arbitraria; cookie e autenticazione possono permettere di ricollegare le richieste; restano possibili la collusione tra relay e gateway e l’analisi del traffico; l’applicazione deve implementarlo.

**Procedura:** (1) selezionare un’applicazione che supporti esplicitamente RFC 9458; (2) verificare le chiavi del gateway tramite il percorso di configurazione ufficiale; (3) evitare campi stabili specifici dell’utente; (4) inviare solo la richiesta senza stato supportata; (5) confrontare i log del relay, del gateway e del destinatario; (6) verificare la rotazione delle chiavi e il comportamento in caso di errore senza ricorrere a una connessione diretta.<sup>[[2]](#references)</sup>

**Rilevamento:** gli endpoint aziendali mostrano il processo che avvia la richiesta e il relay OHTTP; i gateway rilevano il traffico malformato o riprodotto; i tempi e i campi stabili del payload o dell’account possono consentire di correlare le richieste.

## <span class="translation-source-anchor" id="masque-connect-udpconnect-ip-and-http-privacy-proxies"></span>MASQUE CONNECT-UDP/CONNECT-IP e proxy HTTP per la privacy

**Meccanismo:** HTTP Extended CONNECT su TLS/QUIC trasporta pacchetti UDP o IP attraverso un proxy. Può realizzare un tunnel moderno simile a una VPN e integrare il trasporto con HTTP/3, ma il proxy continua a poter osservare il traffico.<sup>[[3]](#references)</sup>

**Vantaggi:** multiplexing e roaming efficienti; supporto per UDP o IP completo; implementazione tramite infrastrutture HTTP moderne.

**Svantaggi:** non è una rete di anonimato; il proxy e l’account vedono la sorgente e le destinazioni; le impronte digitali QUIC/HTTP e i percorsi noti sono visibili agli endpoint e ai provider.

**Procedura:** (1) usare un client o servizio che documenti il supporto per RFC 9298/9484; (2) autenticare il certificato e la configurazione del proxy; (3) definire le rotte di destinazione consentite; (4) abilitare il DNS cifrato all’interno del percorso; (5) verificare UDP, TCP, IPv6 e il failover con endpoint di propria gestione; (6) esaminare i log delle richieste e dei flussi del proxy.

**Rilevamento:** gli endpoint vedono il processo client e l’interfaccia virtuale; le reti possono classificare il traffico QUIC/TLS prolungato diretto a un proxy; i log del proxy mostrano la destinazione e il percorso CONNECT, oltre alle rotte assegnate.

## Tor Browser

**Meccanismo:** Tor seleziona relay di ingresso, intermedi e di uscita; la cifratura a strati limita ciò che ciascun relay può vedere. Tor Browser aggiunge un browser standardizzato, progettato per contrastare il fingerprinting.

**Vantaggi:** ampio insieme pubblico di utenti anonimi; nessun normale relay conosce entrambi gli estremi; impossibilità di collegare l’identità alla destinazione senza gestire server.

**Svantaggi:** più lento; incentrato su TCP; reputazione e blocchi dei nodi di uscita; gli accessi agli account e le informazioni divulgate identificano l’utente; resta possibile la correlazione temporale a bassa latenza.

**Procedura:** (1) scaricare Tor Browser dal sito del progetto e verificarne l’integrità; (2) mantenere le impostazioni predefinite ed evitare le estensioni; (3) scegliere un livello di sicurezza adeguato; (4) creare un’identità o sessione separata; (5) evitare account identificativi e documenti attivi esterni; (6) usare HTTPS o servizi onion autenticati; (7) verificare il nodo di uscita solo con un endpoint di propria gestione.<sup>[[4]](#references)</sup>

**Rilevamento:** le reti locali possono identificare il traffico diretto ai nodi di ingresso noti, a meno che non si usi un bridge o un trasporto; le destinazioni vedono i nodi di uscita e il comportamento di Tor Browser; gli osservatori alle due estremità possono correlare tempi e volumi.

## <span class="translation-source-anchor" id="tor-bridges-and-pluggable-transports"></span>Bridge Tor e trasporti collegabili

**Meccanismo:** un bridge non pubblico sostituisce il nodo di ingresso pubblico; obfs4, Snowflake o WebTunnel modificano il trasporto del primo hop per contrastare i blocchi e le verifiche più semplici.

**Vantaggi:** aggira la censura e nasconde le destinazioni dei relay pubblici più facilmente riconoscibili; mantiene il circuito Tor dopo l’ingresso.

**Svantaggi:** è comunque possibile identificare gli schemi di trasporto o scoprire i bridge; prestazioni variabili; non offre maggiore protezione contro account o analisi temporali globali.

**Procedura:** (1) provare prima Tor direttamente; (2) nelle impostazioni di connessione di Tor Browser, selezionare un trasporto supportato integrato oppure richiedere un bridge ufficiale; (3) non usare binari o elenchi casuali; (4) connettersi ed eseguire un test innocuo; (5) verificare la riconnessione e l’orologio; (6) mantenere standard tutte le altre impostazioni del browser.<sup>[[5]](#references)</sup>

**Rilevamento:** i censori usano l'individuazione delle destinazioni, la classificazione dei protocolli/flussi e il probing attivo; i difensori dovrebbero distinguere l'uso per aggirare le restrizioni da una compromissione e basarsi sul processo e sul contesto dell'endpoint.

## <span class="translation-source-anchor" id="vpn-before-tor-and-tor-before-vpn"></span>VPN prima di Tor e Tor prima della VPN

**Meccanismi:** usare una VPN prima di Tor nasconde l'uso diretto di Tor al provider di accesso, ma espone la sorgente alla VPN. Usare Tor prima della VPN fornisce alla VPN il traffico successivo a Tor e spesso un'identità cliente/tunnel stabile.

**Vantaggi:** rimuove un osservatore specifico se progettato correttamente; può raggiungere reti che bloccano uno dei livelli.

**Svantaggi:** complessità, impronta digitale insolita, fughe di dati, insieme di anonimato ridotto e falsa sicurezza; Tor Project considera queste combinazioni tecniche avanzate.<sup>[[6]](#references)</sup>

**Procedura:** (1) annotare quale osservatore viene rimosso e quale viene introdotto; (2) usare un ambiente usa e getta; (3) stabilire solo il percorso esterno previsto; (4) applicare le route del firewall; (5) verificare DNS/IPv4/IPv6 e l'ordine di ogni possibile guasto; (6) confrontare ciò che è visibile ai due provider; (7) abbandonare la catena se non offre vantaggi misurabili.

**Rilevamento:** gli osservatori locali, VPN e Tor vedono livelli adiacenti diversi; la correlazione temporale resta possibile da un'estremità all'altra; impronte digitali insolite di tunnel annidati e account dei provider possono collegare le sessioni.

## <span class="translation-source-anchor" id="onion-service"></span>Servizio onion

**Meccanismi:** sia il client sia il servizio creano circuiti Tor verso un punto di rendezvous, nascondendo l'IP del servizio ed evitando un nodo di uscita.

**Vantaggi:** protezione della posizione della sorgente e del servizio; autenticazione onion end-to-end; nessuna porta in ingresso pubblica; autorizzazione client facoltativa.

**Svantaggi:** aggiornamenti, analisi e messaggi di errore possono rivelare l'origine; la chiave onion è fondamentale; restano esposti l'identità e i tempi dell'applicazione, nonché la compromissione dell'host.

**Procedura:** (1) isolare l'applicazione e associarla solo al loopback/socket; (2) installare una versione supportata di Tor; (3) configurare un servizio onion v3 seguendo le istruzioni ufficiali; (4) proteggere ed eseguire il backup della chiave solo se serve un'identità stabile; (5) aggiungere l'autorizzazione client per l'uso privato; (6) rimuovere le richieste a risorse di terze parti; (7) verificare dall'esterno che l'origine non sia raggiungibile.<sup>[[7]](#references)</sup>

**Rilevamento:** i difensori di host e rete possono rilevare il processo e la configurazione di Tor, nonché i circuiti in uscita; errori dell'applicazione, DNS, certificati o risorse di terze parti possono rivelare l'origine.

## <span class="translation-source-anchor" id="i2p-internal-services"></span>Servizi interni I2P

**Meccanismi:** I2P usa tunnel unidirezionali separati, in entrata e in uscita, per le destinazioni all'interno della rete overlay; i proxy di uscita verso Internet pubblica introducono un punto di fiducia.

**Vantaggi:** pubblicazione decentralizzata di contenuti interni; nessuna dipendenza da nodi di uscita ufficiali; percorsi separati in entrata e in uscita.

**Svantaggi:** non sostituisce il web in generale; ecosistema più ristretto; comportamento dei peer di lunga durata; un proxy di uscita può osservare la navigazione pubblica.

**Procedura:** (1) installare dalla fonte ufficiale; (2) usare un contesto dedicato; (3) attendere il completamento dell'integrazione e la stabilizzazione della banda; (4) accedere a un servizio nativo I2P di cui si è proprietari; (5) evitare i proxy di uscita, salvo esplicita necessità; (6) verificare che, all'arresto, non si attivi una connessione diretta alternativa; (7) esaminare i log locali dei peer e dei servizi.<sup>[[8]](#references)</sup>

**Rilevamento:** le reti locali vedono traffico dei peer di lunga durata e il comportamento di bootstrap; gli endpoint rivelano i processi del router e dell'applicazione; i proxy di uscita registrano le connessioni in uscita.

## <span class="translation-source-anchor" id="mixnets"></span>Mixnet

**Meccanismi:** pacchetti di dimensioni fisse, trasmissione in batch, ritardi, riordino e traffico di copertura riducono la correlazione temporale; i gateway collegano le applicazioni.

**Pro:** migliore resistenza all’analisi temporale rispetto ai proxy a bassa latenza; utile per messaggi/transazioni asincroni.

**Contro:** latenza, sovraccarico di banda, minore diffusione e limiti applicativi; i metadati di gateway/account possono persistere.

**Procedura:** (1) selezionare un client aggiornato e un’applicazione supportata; (2) leggere il modello di minaccia effettivo; (3) installare in un compartimento separato; (4) inviare dati innocui a un endpoint di propria gestione; (5) misurare latenza/affidabilità e percorso di risposta; (6) testare il guasto del gateway; (7) non disabilitare mai ritardi/traffico di copertura solo per aumentare la velocità.<sup>[[9]](#references)</sup>

**Rilevamento:** gli endpoint identificano il client; le reti di accesso possono classificare gateway e cadenza dei pacchetti; gateway e nodi di uscita osservano ruoli adiacenti, mentre una correlazione più ampia richiede finestre statistiche più lunghe.

## <span class="translation-source-anchor" id="gnunet-anonymous-file-sharing"></span>Condivisione anonima di file GNUnet

**Meccanismi:** GNUnet può instradare le richieste di pubblicazione/ricerca/download tramite peer e aggiungere traffico di copertura in base al livello di anonimato. La sua documentazione avverte che il livello predefinito 1 non richiede traffico di copertura e che un’analisi del traffico sofisticata può identificare l’origine.<sup>[[10]](#references)</sup>

**Pro:** condivisione decentralizzata e anonima integrata nell’applicazione; requisito di traffico di copertura regolabile.

**Contro:** non consente la normale navigazione web anonima; costi in termini di prestazioni/spazio di archiviazione; limiti dei peer e dell’analisi del traffico; la documentazione della VPN GNUnet afferma che il suo overlay IP non garantisce un buon anonimato.

**Procedura:** (1) installare una versione ufficiale aggiornata; (2) isolare un peer di test; (3) limitare larghezza di banda/spazio di archiviazione; (4) pubblicare un file di test innocuo e univoco con un livello di anonimato scelto; (5) recuperarlo da un altro peer di propria gestione; (6) registrare il traffico di copertura e la latenza; (7) evitare di affermare che il componente VPN IP garantisca un anonimato equivalente.

**Rilevamento:** bootstrap del peer, traffico overlay, datastore/processo locale e identificatori dei file; un osservatore esteso può analizzare il volume del traffico rispetto al traffico di copertura.

## <span class="translation-source-anchor" id="encrypted-dns-odoh-and-ech"></span>DNS cifrato, ODoH ed ECH

**Meccanismi:** DoH/DoT/DoQ cifrano la comunicazione con un resolver; ODoH separa l’indirizzo del client dalla query tra proxy e resolver; ECH cifra il ClientHello TLS interno/nome del server.

**Pro:** rimuove il DNS/SNI in chiaro dalla vista di alcuni osservatori locali; ODoH separa le informazioni su origine e query.

**Contro:** non offre anonimato a livello IP; resolver/proxy/server mantengono i rispettivi ruoli; IP di destinazione, tempi, volume ed endpoint restano visibili; il fallback può causare fughe di dati.

**Procedura:** (1) scegliere se la gestione del DNS spetta al sistema operativo, all’applicazione o al tunnel; (2) abilitare la modalità cifrata rigorosa o ODoH, se supportato; (3) testare un dominio univoco di propria gestione; (4) acquisire il traffico localmente per verificare che non vi siano query in chiaro; (5) simulare un guasto del resolver e verificare il comportamento previsto; (6) per ECH, verificare che la diagnostica del server confermi l’accettazione del ClientHello interno.<sup>[[11]](#references)</sup>

**Rilevamento:** i log di endpoint/resolver espongono le query; le reti identificano gli endpoint dei resolver cifrati e i flussi verso le destinazioni; lo stato ECH è visibile agli endpoint/CDN anche se è nascosto lungo il percorso.

## <span class="translation-source-anchor" id="split-provider-privacy-relay"></span>Relay per la privacy con provider separati

**Meccanismi:** prodotti come iCloud Private Relay usano un nodo di ingresso che conosce il client e un nodo di uscita gestito in modo indipendente che conosce la destinazione, con una gestione approssimativa della regione.

**Pro:** separazione delle informazioni senza complicazioni; velocità elevata; protezione integrata di DNS/web per il traffico supportato.

**Contro:** l’ambito del prodotto e delle applicazioni è limitato; il provider dell’account/piattaforma continua a identificare il cliente; non garantisce anonimato per l’intero sistema; rischi di collusione, legali e legati ai tempi.

**Procedura:** (1) confermare le applicazioni e i tipi di traffico esattamente supportati; (2) abilitare la funzione in un contesto di piattaforma dedicato, ove opportuno; (3) selezionare il comportamento relativo alla regione; (4) testare separatamente Safari/DNS e le applicazioni non supportate; (5) controllare l’indirizzo di destinazione; (6) testare il passaggio da una rete all’altra e il comportamento in caso di guasto.<sup>[[12]](#references)</sup>

**Rilevamento:** l’accesso vede il traffico in ingresso; la destinazione vede quello in uscita; i log della piattaforma/del relay e i registri degli account coprono i rispettivi livelli; le applicazioni non supportate espongono i percorsi normali.

## <span class="translation-source-anchor" id="remote-browser-vdi-rdp-or-organization-jump-host"></span>Browser remoto, VDI, RDP o host jump dell’organizzazione

**Meccanismi:** la navigazione/l’esecuzione degli strumenti avviene su un sistema remoto; la destinazione vede il suo traffico in uscita, mentre il provider dell’area di lavoro vede la connessione dell’operatore e il piano di controllo.

**Vantaggi:** rapido; isola i contenuti rischiosi; traffico in uscita controllato e stabile; stato effimero e audit organizzativo rigoroso.

**Svantaggi:** il provider/l’amministratore può osservare la sessione e l’account; i canali di schermo/appunti/file possono causare fughe di dati; l’impronta digitale del browser remoto può essere univoca; non garantisce l’anonimato rispetto al proprietario dell’area di lavoro.

**Procedura:** (1) crea un’area di lavoro di proprietà dell’organizzazione per ogni incarico; (2) richiedi l’autenticazione a più fattori e limita l’amministrazione; (3) disabilita o limita gli appunti e il caricamento/download; (4) instrada il traffico tramite un’uscita fissa approvata; (5) non usare IdP/sincronizzazioni personali; (6) esporta solo le prove esaminate; (7) elimina l’area di lavoro e le credenziali secondo il programma previsto.

**Rilevamento:** i log del provider e dell’IdP associano l’utente alla sessione; le destinazioni raggruppano il traffico in base all’uscita/all’impronta del browser dell’area di lavoro; i responsabili della difesa aziendale identificano i protocolli di controllo remoto e le sessioni cloud anomale.

## <span class="translation-source-anchor" id="public-or-guest-wi-fi"></span>Wi-Fi pubblico o per ospiti

**Meccanismi:** il traffico esce tramite il NAT del luogo oppure attraverso un tunnel avviato da lì.

**Vantaggi:** alta velocità e indirizzo condiviso non domestico; nessuna infrastruttura dedicata.

**Svantaggi:** prove relative al luogo, come associazione, DHCP e portale, telecamere, acquisti e geolocalizzazione; peer/AP ostili; condizioni d’uso; rischi fisici.

**Procedura:** (1) ottieni l’accesso offerto agli ospiti e verifica l’SSID con il personale; (2) usa un dispositivo aggiornato e a basso livello di fiducia; (3) disabilita la condivisione e la connessione automatica e abilita il MAC privato; (4) completa il portale senza riutilizzare la tua identità; (5) avvia un percorso VPN/Tor che blocchi il traffico in caso di errore; (6) verifica il traffico instradato tramite tethering; (7) dimentica la rete.

**Rilevamento:** il gestore del luogo correla AP, MAC, DHCP, portale e orari; la destinazione vede il luogo/tunnel; gli investigatori combinano prove fisiche e del dispositivo. Non aggirare mai i controlli di accesso.

## <span class="translation-source-anchor" id="travel-router"></span>Router da viaggio

**Meccanismi:** un router di proprietà dell’operatore si connette al Wi-Fi/Ethernet del luogo e fornisce una rete interna isolata con criteri di tunnel imposti.

**Vantaggi:** isola le postazioni di lavoro; kill switch/DNS centralizzati; rete client uniforme; protegge gli endpoint con privilegi dalle trasmissioni locali.

**Svantaggi:** il router diventa un’impronta radio/DHCP stabile; aumenta la superficie di attacco; i portali captive e il tethering possono aggirare il tunnel.

**Procedura:** (1) aggiorna il firmware supportato; (2) imposta credenziali di amministrazione univoche e disabilita l’amministrazione WAN/WPS/UPnP; (3) configura un MAC privato per la connessione a monte, se consentito; (4) crea un SSID interno separato; (5) imponi criteri firewall per DNS/IPv6 con tunnel completo; (6) verifica il portale, la riconnessione e il guasto del tunnel.

**Rilevamento:** il gestore del luogo vede l’associazione del router e il profilo del traffico; il rilevamento locale delle impronte RF/DHCP lo identifica; il provider VPN vede la sorgente del luogo.

## <span class="translation-source-anchor" id="cellular-prepaid-sim-and-esim"></span>Rete cellulare, SIM prepagata ed eSIM

**Meccanismi:** un modem usa l’accesso radio dell’operatore e in genere il NAT dell’operatore; un livello VPN/Tor può modificare l’uscita visibile alla destinazione.

**Vantaggi:** indipendente dalla rete cablata/Wi-Fi locale; mobile; alta velocità; utile come collegamento di backhaul per attività sul campo autorizzate.

**Svantaggi:** l’operatore conosce l’abbonato/eSIM, IMSI, IMEI, celle, orari e porte assegnate; le leggi sulla registrazione variano; la vicinanza al telefono personale collega i dispositivi.

**Procedura:** (1) ottenere il servizio legalmente, fornendo dati obbligatori accurati; (2) usare un modem/dispositivo separato di proprietà dell'organizzazione; (3) registrarlo presso il responsabile dell'esercitazione; (4) disattivare radio e account non pertinenti; (5) stabilire il tunnel approvato; (6) verificare che i client connessi in tethering lo utilizzino effettivamente; (7) verificare le ipotesi relative al provider e alla conservazione dei dati prima del viaggio.<sup>[[13]](#references)</sup>

**Rilevamento:** registri dell'operatore e localizzazione RF; inventario aziendale di dispositivi USB/PCI/MDM e rilevamenti di hotspot non autorizzati; tempistiche di destinazione/tunnel.

## <span class="translation-source-anchor" id="satellite-internet-and-satellite-downlink-abuse"></span>Abuso di Internet satellitare e dei downlink satellitari

**Meccanismi:** il servizio normale utilizza un terminale/provider registrato. Il vecchio abuso DVB-S unidirezionale consentiva a un ricevitore all'interno di un fascio di osservare il traffico downlink non cifrato destinato a un abbonato legittimo, usando un altro percorso per le richieste in uscita.

**Vantaggi:** ampia copertura; ultimo miglio indipendente; in passato, l'abuso unidirezionale poteva attribuire erroneamente il C2 all'area geografica di un abbonato.

**Svantaggi:** registri delle apparecchiature/RF/provider; latenza e copertura; i moderni sistemi bidirezionali sono diversi; il percorso in uscita e l'instradamento asimmetrico restano elementi probatori.

**Procedura:** per l'accesso legale, registrare un terminale di proprietà e incanalare il traffico nel tunnel, se richiesto. Per emulare il comportamento storico di Turla, riprodurre acquisizioni sintetiche di pacchetti unidirezionali in un laboratorio privo di RF e verificare se gli analisti rilevano una risposta a un host che non ha effettuato richieste; non intercettare traffico satellitare in tempo reale.<sup>[[14]](#references)</sup>

**Rilevamento:** telemetria del provider/terminale, radiogoniometria RF, flussi impossibili/asimmetrici, incongruenze di RTT/instradamento e configurazione del malware.

## <span class="translation-source-anchor" id="residentialmobile-proxy-or-consented-proxyware"></span>Proxy residenziali/mobili o proxyware con consenso

**Meccanismi:** un gateway backconnect assegna uscite di connessioni a banda larga mobili o residenziali, fisse o a rotazione. La fornitura può avvenire con il consenso dell'utente, tramite inclusione ingannevole in pacchetti software o in modo doloso.

**Vantaggi:** alta velocità; scelta della posizione geografica; un ASN consumer evita alcuni blocchi applicati agli hosting provider; pool di grandi dimensioni.

**Svantaggi:** rischi relativi a provenienza, consenso e aspetti legali; il broker vede il cliente; le uscite infette danneggiano le vittime; la rotazione crea anomalie; costoso e inaffidabile.

**Procedura:** per l'emulazione, usare solo agent di proprietà dell'organizzazione, documentati e basati sul consenso informato: (1) registrare gli endpoint di test; (2) censire proprietari/IP; (3) configurare un gateway; (4) alternare le modalità fissa e per richiesta; (5) inviare traffico solo a una destinazione di proprietà; (6) confrontare i log di gateway/uscita/destinazione; (7) rimuovere tutti gli agent.

**Rilevamento:** spostamenti impossibili, browser/account stabili nonostante rapidi cambi di IP/ASN, protocolli backconnect, tracce di processi/rete proxyware e relazioni broker/controller.

## <span class="translation-source-anchor" id="orb-botnet-and-compromised-edge-device-relays"></span>Relay ORB, botnet e dispositivi edge compromessi

**Meccanismi:** router/IoT/server noleggiati o compromessi svolgono i ruoli di accesso, transito e uscita, gestiti come una flotta. Più clienti APT potrebbero condividerla.

**Vantaggi:** reputazione/posizione geografica prese in prestito; uscite di breve durata; mesh multi-hop resiliente; debole legame diretto tra autore e IP.

**Svantaggi:** vittimizzazione criminale; tracce di impianti/controller e schemi della flotta; sequestro dell'intermediario; prestazioni incostanti; registri dell'operatore/servizio clienti.

**Procedura:** non compromettere mai dispositivi reali. Usare [Lab 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain): (1) creare reti isolate di ingresso/transito/destinazione; (2) collegare container relay di proprietà con doppia connessione; (3) inoltrare una sola porta di test; (4) inviare una richiesta innocua; (5) verificare che la destinazione veda solo l'uscita; (6) ruotare l'uscita; (7) dismettere tutte le risorse nominate.<sup>[[15]](#references)</sup>

**Rilevamento:** monitorare topologia, porte/servizi, relazioni con i controller, impronte degli impianti e ciclo di vita dei nodi; centralizzare la telemetria di configurazione/flussi/integrità dei dispositivi edge; non identificare l'autore in base al solo IP di uscita.

## <span class="translation-source-anchor" id="cdn-redirector-domain-fronting-and-domainless-fronting"></span>Redirector CDN, domain fronting e domain fronting senza dominio

**Meccanica:** un edge pubblico inoltra solo il traffico conforme a una grammatica; il fronting usa un SNI esterno innocuo e un’autorità HTTP interna diversa, oppure un SNI vuoto, se l’intermediario lo consente.

**Vantaggi:** nasconde/protegge il back-end; edge globale veloce; la destinazione si confonde con un servizio condiviso; passaggio rapido.

**Svantaggi:** il CDN vede tutto il routing e il tenant; molti provider vietano il fronting tra tenant; tracce di SNI/Host/processo/flusso e dell’account; il riutilizzo delle configurazioni raggruppa le campagne.

**Procedura:** riprodurre solo su un reverse proxy di proprietà con [Laboratorio 2](authorized-adversary-emulation-labs.md#lab-2-snihost-mismatch-and-redirector-logging): creare un certificato/edge locale, instradare un Host non corrispondente verso una destinazione di proprietà, registrare SNI e Host, inviare richieste normali/non corrispondenti, quindi rimuovere i container.<sup>[[16]](#references)</sup>

**Rilevamento:** confrontare SNI/ECH/Host/`:authority` all’endpoint o all’edge che termina la connessione; correlare il processo che avvia la connessione, il tenant/origine, la grammatica delle richieste e la cadenza dei flussi.

## <span class="translation-source-anchor" id="dynamic-dns-dga-fast-flux-and-double-flux"></span>DNS dinamico, DGA, fast flux e double flux

**Meccanica:** il DDNS aggiorna un nome stabile; il DGA genera nomi candidati variabili; il fast flux ruota gli indirizzi dei servizi con TTL basso; il double flux ruota anche i server dei nomi.

**Vantaggi:** individuazione resiliente; sostituzione rapida dell’infrastruttura; il controller è schermato da numerosi nodi.

**Svantaggi:** il DNS genera telemetria centralizzata; entropia/NXDOMAIN/variazioni frequenti; TTL basso e schemi ASN estesi; registrazione e infrastruttura autoritativa restano.

**Procedura:** usare [Laboratorio 3](authorized-adversary-emulation-labs.md#lab-3-fast-flux-dns-telemetry): servire una zona di proprietà che restituisce indirizzi RFC 5737 con TTL di cinque secondi, interrogarla ripetutamente, modificare l’epoca sintetica e convalidare le analisi. Non indirizzare mai record di test verso terze parti.<sup>[[17]](#references)</sup>

**Rilevamento:** risposte/ASN univoci in finestre temporali mobili, TTL mediano, geografia, variazioni frequenti dei server autoritativi, cluster DGA basati su NXDOMAIN/caratteristiche lessicali/temporali e attività successive del processo; escludere i CDN legittimi tenendo conto del contesto.

## <span class="translation-source-anchor" id="legitimate-web-service-dead-drop-resolver-and-one-way-tasking"></span>Servizio web legittimo, resolver dead-drop e tasking unidirezionale

**Meccanica:** un post pubblico, repository, documento, oggetto o feed contiene un endpoint corrente o un task codificato. Il client può restituire i risultati tramite un altro canale.

**Vantaggi:** servizio con reputazione elevata e consentito; TLS; rotazione dell’endpoint senza modificare il binario; il tasking asimmetrico ostacola le semplici correlazioni dei flussi.

**Svantaggi:** identificatori stabili di oggetti/account/API; registri del provider; sequenza di decodifica dell’endpoint e attività successive; il contenuto può essere acquisito o modificato.

**Procedura:** usare [Laboratorio 5](authorized-adversary-emulation-labs.md#lab-5-dead-drop-resolver-sequence): ospitare un puntatore codificato in un container di proprietà, recuperarlo/decodificarlo da un client di breve durata, contattare un secondo servizio di proprietà, conservare entrambi i log, quindi dismettere.

**Rilevamento:** correlare processo insolito → lettura di un oggetto stabile → decodifica → nuova destinazione; calcolare l’hash/conservare il contenuto e registrare i percorsi completi degli oggetti, non solo il dominio.

## <span class="translation-source-anchor" id="serverless-ephemeral-container-and-cloud-nat-egress"></span>Egress tramite serverless, container effimeri e NAT cloud

**Meccanica:** funzioni/job di breve durata vengono eseguiti dietro il NAT del provider o un front; il servizio logico resta stabile mentre le istanze e gli indirizzi ruotano.

**Vantaggi:** distribuzione/distruzione rapida; egress condiviso su scala provider; poco spazio su disco locale; routing regionale elastico.

**Svantaggi:** tenant, ruolo, API, immagine, segreto, invocazione, fatturazione e log dal front all’origine sono persistenti; impronte di cold start e della piattaforma; policy del provider.

**Procedura:** (1) usare un tenant di esercitazione di proprietà dell’organizzazione; (2) distribuire una funzione innocua che richiede solo un endpoint di proprietà; (3) registrare progetto/ruolo/immagine/configurazione; (4) invocarla su più istanze; (5) confrontare gli IP di destinazione con gli ID di audit/richiesta; (6) verificare la conservazione dei log; (7) rimuovere funzione, ruoli e segreti.

**Rilevamento:** log di audit/invocazione cloud, creazione insolita di ruoli, egress condiviso con grammatica delle richieste stabile, riutilizzo di immagini/livelli e segreti, e correlazione tra front e origine.

## <span class="translation-source-anchor" id="authorized-on-site-drop"></span>Drop autorizzato in loco

**Meccanica:** un piccolo computer inventariato usa connessioni cablate/Wi-Fi locali e un rendezvous VPN/cellulare in uscita, presentando una sorgente locale.

**Vantaggi:** test realistici da una rete interna; alta velocità; consente di testare NAC, inventario fisico e controlli sul traffico in uscita.

**Svantaggi:** rischio di scoperta/furto fisico; prove da numero di serie/MAC/USB/DHCP/PoE/RF e telecamere; in caso di smarrimento, le credenziali potrebbero essere esposte.

**Procedura:** segui [Nodi sul campo autorizzati e resilienti alla cattura](capture-resilient-authorized-field-nodes.md): (1) ottieni un'autorizzazione scritta precisa per il posizionamento; (2) registra numero di serie, MAC, foto, posizione e ora del recupero; (3) usa un'immagine minima firmata e credenziali reciproche di breve durata; (4) limita destinazioni e funzionalità accessibili solo in uscita; (5) aggiungi quarantena lato server e limiti di larghezza di banda; (6) verifica la visibilità nel SOC e la risposta in caso di smarrimento; (7) recupera il dispositivo, conserva le prove richieste e poi sanifica secondo la policy concordata per il ciclo di vita. Non nasconderlo mai in un luogo senza il consenso dei responsabili.

**Rilevamento:** NAC/802.1X, porta dello switch/PoE/DHCP, inventario USB, rilevamento RF, tunnel ricorrenti, registri di ricezione/telecamere e ispezione fisica.

## <span class="translation-source-anchor" id="nearest-neighbor-wireless-pivot"></span>Pivot wireless tramite dispositivi vicini

**Meccanica:** un attore controlla un host nel raggio radio del bersaglio, poi usa le credenziali Wi-Fi del bersaglio per oltrepassare da remoto il confine. APT28 ha usato in questo modo organizzazioni vicine compromesse.<sup>[[18]](#references)</sup>

**Vantaggi:** nessuno spostamento dell'operatore; il bersaglio vede una sorgente radio locale; aggira i controlli applicati solo agli accessi da Internet.

**Svantaggi:** richiede un host vicino compromesso o controllato, con due interfacce radio, e accesso valido; produce tracce su RADIUS/NAC/AP e sugli endpoint vicini; anomalie di segnale/dispositivo.

**Procedura:** riproduci lo scenario solo con il [Lab 4 con due AP di proprietà](authorized-adversary-emulation-labs.md#lab-4-nearest-neighbor-wireless-pivot): collega un pivot di proprietà agli SSID di laboratorio del vicino e del bersaglio, inoltra un solo servizio, raccogli i log di entrambi gli AP e del pivot, quindi abilita EAP-TLS e la verifica dello stato del dispositivo e conferma che il secondo tentativo fallisca.

**Rilevamento:** correla identità RADIUS, certificato gestito/stato del dispositivo, dispositivo visto per la prima volta, edge/segnale dell'AP, accessi simultanei e presenza fisica; cerca negli endpoint vicini radio simultanee, inoltri e tunnel.

## <span class="translation-source-anchor" id="community-mesh-delay-tolerant-and-offline-store-and-forward"></span>Reti mesh comunitarie, reti tolleranti ai ritardi e archiviazione-inoltro offline

**Meccanica:** il traffico attraversa peer locali, gateway asincroni, supporti rimovibili o code pianificate, anziché una singola sessione Internet interattiva.

**Vantaggi:** funziona durante interruzioni/censura; la consegna ritardata/a lotti indebolisce le semplici correlazioni temporali; per le comunicazioni locali non è necessario un ultimo miglio centralizzato.

**Svantaggi:** latenza elevata; insieme di anonimato ridotto; metadati di custodia/fisici; peer malevoli; i dati raggiungono infine un gateway che può osservarli.

**Procedura:** (1) crea una mesh isolata di tre nodi di proprietà o una coda di file; (2) cifra e autentica i contenuti end-to-end; (3) rimuovi dall'origine le route Internet dirette; (4) inoltra un file innocuo dopo un ritardo controllato; (5) verifica che solo il gateway contatti la destinazione di proprietà; (6) confronta i registri di custodia e i timestamp; (7) conserva le prove richieste e poi sanifica i supporti/le code temporanei al termine approvato.

**Rilevamento:** attività di file/processi degli endpoint, collegamenti radio tra peer, audit dei supporti rimovibili, periodicità di code/gateway e identificatori dei contenuti. Per sostituire l'analisi dei flussi interattivi, usa finestre di correlazione più ampie.

## <span class="translation-source-anchor" id="turn-relay-and-forced-relay-webrtc"></span>Relay TURN e WebRTC con relay obbligatorio

**Meccanica:** Traversal Using Relays around NAT (TURN) assegna un indirizzo relay pubblico e trasporta traffico UDP, TCP o TLS tra un client e i peer. Una policy ICE può imporre l'uso del relay invece di esporre un candidato diretto. TURN risolve la raggiungibilità, non l'anonimato in generale: il server autentica il client e osserva allocazioni, peer, orari e volumi.<sup>[[19]](#references)</sup>

**Vantaggi:** ampiamente implementato; gestisce NAT restrittivi; supporta WebRTC su dispositivi mobili; se i criteri di solo relay sono applicati correttamente, il peer non riceve l'indirizzo di trasporto diretto del client.

**Svantaggi:** l'operatore TURN vede entrambi i lati adiacenti; identità dell'applicazione, impronta digitale dei contenuti multimediali e segnalazione restano visibili; il solo relay comporta costi di banda e latenza; una configurazione errata può comunque raccogliere candidati host o server-reflexive.

**Procedura:** (1) distribuire un servizio TURN di proprietà dell'organizzazione con TLS e credenziali di breve durata; (2) limitare realm, peer, porte, quote e scadenza; (3) impostare l'applicazione di test affinché usi ICE in modalità solo relay; (4) chiamare un peer di proprietà; (5) esaminare `getStats()` e l'acquisizione dei pacchetti per confermare che i contenuti multimediali siano transitati solo tramite candidati relay; (6) interrompere il relay e verificare che non ci sia un fallback diretto; (7) conservare i log delle allocazioni per l'attività.

**Rilevamento:** segnalazione, processo del browser e allocazioni TURN collegano la sessione al relay; le reti osservano flussi prolungati verso porte TURN o endpoint TLS; il peer vede il relay allocato. **Nodo acquisito:** lo stato dell'applicazione e le credenziali TURN effimere possono rivelare il realm e il servizio di rendezvous. Ridurre al minimo l'esposizione usando credenziali per dispositivo e di breve durata; mantenere l'autenticazione dell'operatore solo sul controller.

## <span class="translation-source-anchor" id="outbound-only-rendezvous-or-reverse-overlay"></span>Rendezvous solo in uscita o overlay inverso

**Funzionamento:** un nodo dietro NAT avvia una connessione autenticata verso un broker controllato dall'organizzazione. L'operatore si autentica separatamente al broker, che autorizza un canale di gestione circoscritto; non sono necessari né l'inoltro di porte in ingresso né un percorso diretto dall'operatore al nodo.

**Vantaggi:** funziona in modo stabile dietro NAT e su connessioni di accesso soggette a restrizioni; revoca e audit centralizzati; i cambi di indirizzo del nodo sul campo non richiedono che l'operatore lo individui; separa nettamente l'identità dell'operatore dalle credenziali del nodo.

**Svantaggi:** il broker diventa un punto di correlazione di grande valore; i keepalive periodici sono riconoscibili; un tunnel troppo ampio può diventare un punto di accesso laterale non sicuro; se il broker non è disponibile, la gestione si interrompe.

**Procedura:** seguire [Nodi autorizzati sul campo resilienti all'acquisizione](capture-resilient-authorized-field-nodes.md#step-4-stable-outbound-rendezvous): rilasciare una singola identità del dispositivo con ambito limitato, consentire solo un broker di proprietà e un servizio di gestione approvato, usare keepalive autenticati, applicare l'instradamento con blocco in caso di errore, testare i cambi di indirizzo e il ripristino dopo il riavvio, quindi revocare l'identità durante l'esercitazione di perdita. La documentazione di WireGuard indica un keepalive persistente di 25 secondi come intervallo NAT ampiamente utile, quando è effettivamente necessario.<sup>[[20]](#references)</sup>

**Rilevamento:** i log del broker e del provider di identità mappano entrambi i lati; la rete di accesso vede una destinazione e una cadenza ripetute di traffico cifrato; l'inventario degli endpoint mostra l'agente overlay. **Nodo acquisito:** considerare esposti la chiave del dispositivo, il nome del broker, gli indirizzi del tunnel e i dati delle attività memorizzati nella cache. Non deve contenere chiavi private dell'operatore, account personali o token riutilizzabili del controller.

## <span class="translation-source-anchor" id="pull-mailbox-message-queue-or-object-store-rendezvous"></span>Rendezvous tramite casella di posta, coda di messaggi o archivio di oggetti con prelievo

**Funzionamento:** un carico di lavoro sul campo controlla una casella di posta autenticata per cercare attività firmate e preapprovate, quindi invia risultati circoscritti. L'operatore scrive nella coda tramite un piano di controllo separato; tra i due non esiste un socket interattivo.

**Vantaggi:** tollera connessioni intermittenti; disaccoppia tempi e indirizzamento; quote e schemi possono limitare le capacità; facilita l'audit e la revoca centralizzati.

**Svantaggi:** la cadenza di polling e i nomi stabili di oggetti o code possono identificare il sistema; i log del provider collegano produttore e consumatore; controllo ritardato; i dati in coda acquisiti possono rivelare l'esercitazione.

**Procedura:** (1) creare una coda per l'attività e un'identità del dispositivo; (2) definire uno schema firmato di attività innocue e con ambito esplicitamente delimitato; (3) impostare la TTL dei messaggi, la dimensione massima dei risultati e la frequenza; (4) consentire al nodo di prelevare solo dalla propria coda e di scrivere solo nel proprio prefisso dei risultati; (5) testare l'accumulo offline, la consegna duplicata e la revoca; (6) centralizzare log di accesso immutabili; (7) eliminare la coda una volta soddisfatti i requisiti di conservazione.

**Rilevamento:** cercare chiamate API periodiche da parte di un processo insolito, percorsi stabili di bucket/oggetti/code, user-agent o comportamento TLS identici e una sequenza di recupero seguita da una nuova connessione. **Nodo acquisito:** la cache locale può rivelare processi in attesa e nomi degli oggetti; mantenere la cache cifrata, con limiti e smaltibile, preservando al contempo i log autorevoli del controller.

## <span class="translation-source-anchor" id="dual-uplink-failover-and-connection-migration"></span>Failover a doppio uplink e migrazione delle connessioni

**Meccanismo:** un nodo sul campo autorizzato dispone di due uplink indipendenti, ad esempio Ethernet/Wi-Fi della sede e rete cellulare dell'organizzazione, e mantiene la sessione di controllo tramite un overlay o un broker di messaggistica mentre le rotte cambiano. È ingegneria della disponibilità, non anonimato.

**Vantaggi:** resiste al guasto di un provider, di un AP o di un captive portal; consente interventi di manutenzione pianificati; permette di isolare rapidamente un percorso sospetto.

**Svantaggi:** due provider generano due record di localizzazione/account; l'uso simultaneo facilita la correlazione; durante il failover possono verificarsi fughe di informazioni su rotte e DNS; restano le prove di co-localizzazione cellulare.

**Procedura:** (1) registrare entrambe le interfacce e i provider di proprietà dell'organizzazione; (2) assegnare priorità di instradamento deterministiche e controlli di integrità a endpoint di proprietà; (3) vincolare DNS e gestione all'overlay; (4) impedire al percorso secondario di accettare traffico in ingresso; (5) scollegare ciascun percorso e verificare il ripristino della sessione, le policy di origine e l'assenza di accesso diretto alle destinazioni; (6) generare un avviso in caso di cambio di percorso non pianificato; (7) documentare l'uso dei dati e i limiti di roaming.

**Rilevamento:** correlare lo stesso certificato del dispositivo, la struttura delle richieste e i tempi tra AS; l'inventario locale rileva entrambe le radio; gli operatori e le sedi conservano i propri record. **Nodo acquisito:** potrebbero essere visibili entrambi gli identificativi di SIM/dispositivo e gli SSID noti; usare risorse dell'organizzazione e non collocare mai il nodo insieme a dispositivi personali né associarlo a essi.

## <span class="translation-source-anchor" id="organization-private-apn-or-managed-cellular-tunnel"></span>APN privato dell'organizzazione o tunnel cellulare gestito

**Meccanismo:** un APN privato dell'operatore inserisce le SIM registrate in un dominio instradato privato oppure crea un tunnel del traffico verso un gateway aziendale. Separa il dispositivo dalla rete Internet mobile pubblica, ma non lo nasconde all'operatore né all'organizzazione contraente.

**Vantaggi:** indirizzamento privato stabile; registrazione e policy del traffico a livello di operatore; evita l'esposizione pubblica delle connessioni in ingresso; utile per dispositivi remoti autorizzati.

**Svantaggi:** attribuzione certa dell'abbonato, IMSI/IMEI, cella e fatturazione; tempi e costi di approvvigionamento; interruzioni dell'operatore/del gateway; non garantisce l'anonimato rispetto all'operatore.

**Procedura:** (1) stipulare il contratto APN a nome dell'organizzazione che conduce la valutazione; (2) inserire nella whitelist solo le SIM registrate e i prefissi del gateway; (3) aggiungere l'autenticazione reciproca a livello applicativo; (4) limitare il percorso APN ai servizi di rendezvous e aggiornamento; (5) verificare la rimozione della SIM, il roaming, l'accesso diretto a Internet pubblico e la revoca; (6) monitorare i record dell'operatore e del gateway; (7) disattivare o mettere in quarantena ogni SIM al termine dell'attività.

**Rilevamento:** inventario dell'operatore e telemetria delle celle, flussi del gateway APN, discrepanze tra SIM e IMEI e record delle risorse aziendali. **Nodo acquisito:** la SIM e il modem identificano il contratto anche se lo storage è cifrato; la resilienza in caso di acquisizione richiede quindi una sospensione rapida e autorizzazioni circoscritte, non la possibilità di negare l'accaduto.

## <span class="translation-source-anchor" id="long-range-point-to-point-wireless-bridge"></span>Ponte radio punto-punto a lungo raggio

**Meccanismo:** una connessione Wi-Fi direzionale o un'altra radio punto-punto, con o senza licenza, collega due sedi autorizzate dai rispettivi proprietari, con uscita Internet presso la sede remota. Può spostare la localizzazione IP apparente senza ricorrere a un proxy commerciale.

**Vantaggi:** elevata velocità di trasmissione; indipendenza dagli operatori cablati intermedi; controllo della radiofrequenza e dell'instradamento; utile per testare la segmentazione e il monitoraggio di sedi remote.

**Svantaggi:** vincoli di visibilità diretta, spettro, proprietari degli immobili e normative; emissioni RF e hardware riconoscibili; entrambi gli endpoint costituiscono prove fisiche; condizioni meteorologiche, alimentazione e allineamento influiscono sulla stabilità.

**Procedura:** (1) ottenere l'autorizzazione scritta per entrambe le sedi e verificare le norme su spettro e potenza; (2) esaminare il percorso senza trasmettere al di fuori dei parametri autorizzati; (3) usare cifratura autenticata e una VLAN di gestione; (4) limitare il ponte a un rendezvous di proprietà o a una subnet di test; (5) verificare il failover, l'allineamento, il ripristino dell'alimentazione e il contenimento RF; (6) etichettare e inventariare entrambe le radio; (7) rimuoverle e verificare il ripristino della configurazione al termine dell'esercitazione.

**Rilevamento:** rilevamenti RF, analisi dello spettro, ispezioni di tetti/sedi, MAC/OUI del ponte, traffico di gestione e log dell'uscita Internet della sede remota. **Nodo acquisito:** la configurazione rivela il peer e il dominio di gestione; usare credenziali univoche per l'esercitazione, evitare account di gestione personali e revocare rapidamente le chiavi dei peer.

## <span class="translation-source-anchor" id="consented-cooperative-or-community-exit"></span>Uscita cooperativa o comunitaria consensuale

**Meccanismo:** volontari o organizzazioni partner gestiscono consapevolmente i relay secondo una policy pubblicata. Il traffico esce da un pool comunitario condiviso, mentre il livello di coordinamento tiene conto degli abusi e delle revoche.

**Vantaggi:** reti non cloud diversificate; il consenso esplicito è più sicuro del proxyware; la governance condivisa può distribuire la fiducia; utile per la ricerca e gli studi sulla resilienza alla censura.

**Svantaggi:** pool ridotti e registri dei membri riducono l'anonimato; chi gestisce i nodi di uscita riceve reclami e osserva i metadati del traffico; possibili partecipanti malevoli, disponibilità variabile e differenze giurisdizionali.

**Procedura:** (1) pubblicare una policy sull'uso accettabile e sulla registrazione dei dati; (2) ottenere il consenso informato di ogni operatore; (3) assegnare un'identità univoca al relay e limitare destinazioni e frequenze; (4) predisporre la gestione degli abusi e la revoca con una sola azione; (5) durante i test inviare solo traffico autorizzato verso endpoint di proprietà; (6) misurare la rotazione dei nodi e l'esposizione alla correlazione; (7) rimuovere il relay correttamente al termine del consenso.

**Rilevamento:** i registri dei membri e del piano di controllo, i certificati dei relay, l'impronta del software comune e il comportamento dei nodi di uscita permettono di identificare il pool. **Nodo acquisito:** la configurazione del relay può identificare la cooperativa, ma non dovrebbe contenere identità dei client; conservare presso il controller autorizzato, con controlli di accesso, i dati che associano i client alle sessioni.

## <span class="translation-source-anchor" id="ipv6-temporary-addresses-and-prefix-rotation"></span>Indirizzi temporanei IPv6 e rotazione dei prefissi

**Meccanismo:** le estensioni per la privacy di IPv6 creano identificatori temporanei delle interfacce, evitando di riutilizzare un indirizzo stabile per ogni connessione in uscita. Le variazioni del prefisso da parte del provider possono aggiungere rotazione, ma il prefisso delegato, il record dell'abbonato e l'impronta dei livelli superiori restano.<sup>[[21]](#references)</sup>

**Vantaggi:** riduce il tracciamento passivo a lungo termine basato su un identificatore stabile dell'interfaccia; è integrato nei sistemi operativi più diffusi; non comporta l'overhead di un relay.

**Svantaggi:** non rende anonimo l'indirizzo sorgente; l'ISP e la rete locale conoscono ancora il prefisso e il dispositivo; DNS, account e stato del browser collegano le sessioni; la rotazione degli indirizzi complica le allowlist e la registrazione dei dati.

**Procedura:** (1) controllare gli indirizzi stabili e temporanei attuali su un client di proprietà; (2) abilitare l'impostazione predefinita degli indirizzi di privacy supportata dal sistema operativo, anziché ricorrere allo spoofing di terze parti; (3) inviare ripetutamente richieste a un endpoint IPv6 di proprietà durante i diversi periodi di validità degli indirizzi; (4) verificare che i servizi in ingresso siano associati solo agli indirizzi stabili previsti; (5) conservare i log DHCPv6/RA/neighbor e quelli dettagliati degli endpoint; (6) verificare il comportamento di VPN/firewall per ogni indirizzo IPv6.

**Rilevamento:** correlare il prefisso delegato, l'identità di livello 2, il rilevamento dei nodi vicini, gli account e la telemetria degli endpoint, anziché considerare un indirizzo equivalente a un dispositivo. **Nodo acquisito:** i profili di rete e gli identificatori delle interfacce restano; gli indirizzi temporanei evitano un singolo identificatore passivo, ma non l'attribuzione forense.

## <span class="translation-source-anchor" id="tor-pluggable-transports-snowflake-webtunnel-obfs4-and-meek"></span>Trasporti pluggable di Tor: Snowflake, WebTunnel, obfs4 e meek

**Meccanismo:** un trasporto pluggable modifica l'aspetto della prima connessione Tor o il modo in cui raggiunge un bridge. Snowflake usa proxy WebRTC volontari di breve durata, WebTunnel assomiglia al normale HTTPS, obfs4 resiste alla semplice identificazione del protocollo e alle sonde attive, mentre meek inoltra il traffico tramite infrastrutture web supportate. Sono trasporti per aggirare la censura e connettersi a Tor, non livelli aggiuntivi di anonimato end-to-end.<sup>[[22]](#references)</sup>

**Vantaggi:** utili quando Tor o i relay noti sono bloccati; Snowflake evita un indirizzo pubblico stabile per il bridge; sono integrati nei client Tor mantenuti; la destinazione continua a ricevere le normali garanzie di Tor.

**Svantaggi:** prestazioni inferiori o variabili; broker/front/bridge e rete locale osservano metadati diversi; restano possibili l'identificazione e il blocco del trasporto; il proxy volontario non sostituisce Tor e non ci si dovrebbe fidare per la riservatezza del testo in chiaro delle applicazioni.

**Procedura:** (1) installare e verificare il Tor Browser ufficiale o un client Tor supportato; (2) selezionare il trasporto integrato in Connessione/Bridge; (3) connettersi solo a una pagina diagnostica di proprietà; (4) verificare che la pagina rilevi un nodo di uscita Tor, non il peer Snowflake/WebTunnel; (5) confrontare l'avvio della connessione e le prestazioni; (6) interrompere il trasporto e verificare che il client non si connetta direttamente senza avvisare; (7) al termine del test, ripristinare la configurazione standard supportata.

**Rilevamento:** chi censura può combinare allowlist delle destinazioni, comportamento TLS/WebRTC, rilevamento dei broker e analisi dei flussi; gli endpoint espongono la configurazione di Tor e del trasporto. **OPSEC resiliente all'acquisizione:** usare il client standard, non copiarvi mai lo stato del browser personale e presumere che la cronologia di bridge/broker sia recuperabile. **Monitoraggio:** controllare i log di avvio di Tor, i tentativi imprevisti di connessione/DNS diretti e le osservazioni delle pagine di proprietà sul lato controller; il malfunzionamento del trasporto non prova che sia stato individuato.

## <span class="translation-source-anchor" id="refraction-networking-or-decoy-routing"></span>Reti di refrazione o routing diversivo

**Meccanismo:** un operatore di rete collaboratore rileva nei dati di traffico un segnale occulto apparentemente diretto a un’esca consentita e devia il flusso verso un proxy di elusione. L’implementazione richiede infrastruttura lungo il percorso di rete; non è qualcosa che un client può creare semplicemente selezionando un sito web innocuo.<sup>[[23]](#references)</sup>

**Vantaggi:** la destinazione apparente può essere difficile da bloccare per un censore senza danni collaterali; non è necessario distribuire pubblicamente l’indirizzo di un bridge; è un modello di ricerca utile per l’elusione assistita da un nodo intermedio.

**Svantaggi:** richiede la partecipazione di ISP/transit specializzati; possibilità di implementazione e prestazioni dipendono dal routing; il flusso client-esca e l’attività lato proxy restano visibili; un osservatore globale o collaboratore può correlare le tempistiche.

**Procedura:** non inviare segnali attraverso reti non coinvolte. Riprodurre l’architettura in un laboratorio isolato: (1) creare namespace di client, router, esca e proxy di propria gestione; (2) usare una richiesta di test innocua e contrassegnata; (3) lasciare che il router di propria gestione reindirizzi al proxy solo quel contrassegno; (4) registrare le tuple prima/dopo il routing e gli ID delle richieste; (5) confrontare i flussi ordinari e quelli segnalati; (6) verificare i falsi positivi e la rimozione; (7) eliminare le route del laboratorio.

**Rilevamento:** gli operatori di rete autorizzati possono esaminare le divergenze di routing, i comportamenti insoliti dei client hello/contrassegni e le discrepanze tra i flussi verso l’esca e quelli verso il back-end. **OPSEC resiliente alla cattura:** un client di ricerca dovrebbe contenere solo chiavi di test e indirizzi di documentazione. **Monitoraggio:** confrontare le decisioni firmate del router di laboratorio con gli arrivi al proxy; non sondare i provider di transito in produzione per determinare se hanno rilevato la segnalazione.

## <span class="translation-source-anchor" id="content-addressed-gateway-or-cached-peer-retrieval"></span>Gateway basato su indirizzi di contenuto o recupero da peer in cache

**Meccanismo:** un gateway HTTP recupera un identificatore di contenuto IPFS (CID), eventualmente dalla propria cache o da peer, e restituisce al client il contenuto verificabile. L’editore originale potrebbe vedere il gateway o altri peer anziché il lettore finale; il gateway vede l’indirizzo IP del lettore e il CID richiesto. Il recupero nativo peer-to-peer espone il client ai peer e ai partecipanti alla DHT/al routing.<sup>[[24]](#references)</sup>

**Vantaggi:** le cache possono separare editore e lettore; l’integrità dei contenuti immutabili è verificabile tramite hash; i dati replicati sopravvivono alla perdita di un host; i client HTTP non richiedono uno stack peer nativo.

**Svantaggi:** i CID pubblici e i log dei gateway rivelano gli interessi; le tempistiche del primo recupero possono correlare editore e lettore; contenuti web malevoli e rischi di origine condivisa con percorsi simili; i gateway pubblici funzionano al meglio e vietano gli abusi.

**Procedura:** (1) pubblicare un file di test innocuo su una rete IPFS privata di propria gestione o su un gateway di propria gestione; (2) annotarne il CID; (3) recuperarlo tramite un gateway HTTP distinto di propria gestione, usando l’isolamento per sottodominio; (4) verificare i byte rispetto al CID; (5) ripetere dopo la memorizzazione nella cache; (6) confrontare i log dell’editore, dei peer e del gateway; (7) rimuovere il pin e il contenuto di test al termine del periodo di conservazione.

**Rilevamento:** i gateway registrano l’origine/CID; le connessioni DHT e ai peer rivelano il recupero; la cronologia degli endpoint e gli hash dei file identificano il contenuto. **OPSEC resiliente alla cattura:** non conservare chiavi private di pubblicazione su un client operativo di sola lettura e cifrare i contenuti sensibili prima di assegnare loro un indirizzo basato sul contenuto. **Monitoraggio:** generare un avviso in caso di pinning inatteso, variazione dell’insieme di peer, richieste di CID fuori dalla lista consentita o notifiche dell’account del gateway.

## <span class="translation-source-anchor" id="private-information-retrieval-service"></span>Servizio di recupero privato delle informazioni

**Meccanismo:** il recupero privato delle informazioni (PIR) consente a un client di recuperare un record da un database nascondendo crittograficamente al server l’indice selezionato, secondo un modello di minaccia dichiarato a server singolo o multiplo. Protegge la selezione delle query per un insieme di dati circoscritto; non consente l’accesso generale al web né garantisce l’anonimato dell’indirizzo IP.<sup>[[25]](#references)</sup>

**Vantaggi:** forte riservatezza delle query specifiche dell’applicazione; modello di perdita misurabile; utile per directory di chiavi, liste di blocco o piccoli database pubblici; può ridurre la necessità di rivelare i termini esatti delle ricerche.

**Svantaggi:** costi in termini di calcolo e larghezza di banda; il server apprende l’ora della connessione e l’indirizzo IP, salvo l’uso combinato con un relay; la versione del dataset, le dimensioni della risposta e lo stato dell’applicazione possono distinguere gli utenti; il livello di maturità delle implementazioni varia.

**Procedura:** (1) distribuire un’implementazione PIR verificata rispetto a un database sintetico di proprietà; (2) pubblicare la versione del dataset e i parametri; (3) recuperare più indici con richieste di dimensioni identiche; (4) verificare localmente la correttezza; (5) confrontare i log del server e verificare che l’indice non sia presente; (6) testare risposte malevole o troncate e le discrepanze di versione; (7) documentare l’esatta ipotesi di privacy, anziché definirla navigazione anonima.

**Rilevamento:** le reti vedono l’uso del servizio e il volume; la telemetria degli endpoint espone il client e l’utilizzo del record finale; un server compromesso può manipolare i dataset o le tempistiche. **OPSEC resiliente alla cattura:** mantenere sul client solo i parametri pubblici del database e una cache di dimensioni limitate. **Monitoraggio:** convalidare le radici dei dataset firmate, i formati fissi delle richieste, le variazioni del tasso di errore e le rotazioni delle chiavi del server.

## <span class="translation-source-anchor" id="constrained-server-side-fetcher-preview-or-rendering-service"></span>Fetcher lato server, servizio di anteprima o rendering con restrizioni

**Funzionamento:** un servizio remoto recupera o renderizza un URL e restituisce uno screenshot, metadati o contenuti sanificati. La destinazione vede l’indirizzo del fetcher; il servizio vede il richiedente, l’URL e il risultato. L’uso improprio di bot per l’anteprima dei link, scanner di sicurezza o fetcher di URL di terze parti non è un uso autorizzato come proxy.

**Vantaggi:** isola i contenuti attivi dalla workstation; la destinazione riceve l’impronta digitale di un fetcher controllato; può imporre limiti al tipo e alle dimensioni dei file, alle destinazioni e al rendering; ambiente di esecuzione usa e getta.

**Svantaggi:** il servizio conosce tutte le richieste; registrazioni di account/API/fatturazione; rischio di SSRF ed esfiltrazione dei dati; script, autenticazione e siti interattivi potrebbero non funzionare; gli URL univoci correlano il richiedente e il fetch.

**Procedura:** (1) distribuire un fetcher di proprietà dell’organizzazione con una rigorosa allowlist di domini di test propri; (2) bloccare gli indirizzi privati, link-local, di metadati e quelli che reindirizzano verso destinazioni non approvate; (3) limitare metodi, reindirizzamenti, byte e durata del rendering; (4) rimuovere credenziali/cookie; (5) inviare un URL di propria proprietà; (6) confrontare i log del richiedente, del fetcher e della destinazione; (7) distruggere l’istanza di rendering e conservare l’audit centralizzato secondo le policy.

**Rilevamento:** la destinazione vede l’ASN/impronta digitale del servizio; i log del provider e del controller associano il richiedente all’URL; il processo/API dell’endpoint mostra l’invio. **OPSEC resiliente alla cattura:** usare un solo token di progetto a breve durata, privo dell’autorizzazione a raggiungere destinazioni arbitrarie. **Monitoraggio:** inviare avvisi per dinieghi dell’allowlist, violazioni dei reindirizzamenti, fetch senza un ID del job del controller e notifiche di abuso del provider.

## <span class="translation-source-anchor" id="anycast-rendezvous-pool"></span>Pool di rendezvous anycast

**Funzionamento:** più nodi controllati dall’organizzazione annunciano o frontano un unico indirizzo di servizio stabile, e il routing seleziona un’istanza vicina. Anycast migliora la disponibilità e nasconde al client un singolo back-end, ma l’operatore continua a controllare tutte le istanze e l’indirizzo del servizio rimane stabile.<sup>[[26]](#references)</sup>

**Vantaggi:** ingresso regionale resiliente; nessuna riconfigurazione sul campo quando un’istanza non è disponibile; distribuzione del carico e mitigazione DDoS; le policy centralizzate possono spostare le sessioni tra nodi noti.

**Svantaggi:** BGP/CDN e i registri del provider identificano l’organizzazione; le variazioni del percorso possono interrompere le sessioni stateful; il monitoraggio varia in base alla posizione del client; un unico indirizzo stabile è facile da bloccare o associare a un gruppo in base alla reputazione.

**Procedura:** usare un progetto dell’organizzazione supportato dal provider o un laboratorio di routing isolato: (1) distribuire due endpoint di integrità identici e autenticati; (2) esporre un unico indirizzo di servizio documentato; (3) mantenere lo stato delle sessioni presso il broker anziché sul nodo edge; (4) ritirare un nodo e verificare la riconnessione; (5) testare la coerenza di certificati, policy e log; (6) attivare avvisi per origini/regioni non autorizzate; (7) rimuovere gli annunci e le credenziali al termine delle operazioni.

**Rilevamento:** BGP/RPKI/storico, tenancy del provider, certificati e comportamento identico del servizio identificano il pool. **OPSEC resiliente alla cattura:** un nodo edge conserva solo l’identità del servizio regionale e nessuna chiave dell’operatore o per l’onboarding della flotta. **Monitoraggio:** eseguire probe in ogni regione da monitor autorizzati, confrontare l’origine della rotta e il digest della configurazione e considerare un’origine imprevista come un incidente.

## <span class="translation-source-anchor" id="quic-migration-and-multipath-tcp-continuity"></span>Migrazione QUIC e continuità di Multipath TCP

**Funzionamento:** gli ID di connessione QUIC possono mantenere attiva una sessione client in caso di riassegnazione NAT o cambio di indirizzo; Multipath TCP può trasportare un unico flusso di byte affidabile su più sottoflussi. Migliorano la continuità durante i passaggi tra Wi-Fi e rete cellulare, ma espongono al peer comune i percorsi vecchio e nuovo e possono facilitare la correlazione tra percorsi.<sup>[[27]](#references)</sup>

**Pro:** ripristino più rapido durante i cambi di uplink; non è necessario riavviare la sessione dell’applicazione; MPTCP può combinare resilienza e throughput; utile per nodi sul campo autorizzati.

**Contro:** non garantisce l’anonimato; il peer vede la migrazione e le sottoflussi; gli identificatori di connessione e il traffico simultaneo collegano i percorsi; il supporto di middlebox e operatori varia; i record duplicati dei provider aumentano l’esposizione.

**Procedura:** (1) abilitare il trasporto supportato solo tra un client sul campo di proprietà e un punto di rendezvous; (2) autenticare l’applicazione indipendentemente dall’IP; (3) avviare un trasferimento limitato tramite una rete Wi-Fi approvata; (4) passare alla rete cellulare dell’organizzazione; (5) confermare la convalida del percorso, l’integrità dei dati e l’assenza di fallback in chiaro o diretto; (6) testare il timeout di inattività e il ripristino; (7) conservare i record del broker relativi a ogni cambio di percorso.

**Rilevamento:** il peer osserva direttamente la migrazione degli indirizzi o le sottoflussi MPTCP; i provider di accesso vedono la propria parte; gli ID di connessione, l’identità TLS e la temporizzazione collegano entrambe. **OPSEC resistente alla compromissione:** archiviare solo materiale di sessione associato al dispositivo e far scadere rapidamente lo stato ripristinabile. **Monitoraggio:** generare avvisi per cambi di percorso impossibili, reti non approvate simultanee, raffiche di migrazioni e ripristini dopo la quarantena.

## <span class="translation-source-anchor" id="managed-cicd-or-ephemeral-automation-runner-egress"></span>Uscita di rete tramite CI/CD gestita o runner di automazione effimero

**Meccanismo:** un flusso di lavoro di proprietà dell’organizzazione esegue un controllo di rete circoscritto su un runner ospitato. La destinazione vede l’indirizzo di un runner cloud, mentre la piattaforma conserva l’attribuzione al repository, all’autore, al flusso di lavoro, al token, ai log e alla fatturazione. Si tratta di esecuzione remota con uscita di rete tracciabile, non di anonimato nei confronti del provider.<sup>[[28]](#references)</sup>

**Pro:** ambiente pulito e usa e getta; definizione riproducibile del job; nessuna connessione in ingresso; utile per controlli di disponibilità distribuiti geograficamente; audit approfondito da parte del controllore.

**Contro:** la piattaforma e l’organizzazione identificano chi avvia l’esecuzione; i token di flusso di lavoro con privilegi ampi e le pull request non attendibili sono pericolosi; reputazione IP condivisa; log e artefatti possono conservare segreti o dati di destinazione.

**Procedura:** (1) creare un repository privato dell’organizzazione e un ambiente per la valutazione; (2) consentire solo job innocui, predefiniti e approvati manualmente, diretti a endpoint di proprietà; (3) usare autorizzazioni minime di sola lettura per il flusso di lavoro e nessun segreto di produzione; (4) eseguire il controllo; (5) confrontare i record del flusso di lavoro, del provider e della destinazione; (6) verificare che gli artefatti non contengano credenziali; (7) eliminare il token dell’ambiente e conservare gli audit richiesti.

**Rilevamento:** l’audit del provider e i log del flusso di lavoro forniscono un’attribuzione diretta; le destinazioni identificano gli ASN e gli intervalli degli IP dei runner, oltre a una sintassi stabile delle richieste. **OPSEC resistente alla compromissione:** non inserire mai variabili del runner contenenti segreti dei dispositivi sul campo, di firma, del wallet o di amministrazione cloud. **Monitoraggio:** richiedere l’approvazione del branch e dell’ambiente e generare avvisi per modifiche ai flussi di lavoro, esecuzioni da fork, accessi ai segreti e destinazioni inattese.

## <span class="translation-source-anchor" id="non-ip-local-first-hop-to-an-owned-gateway"></span>Primo hop locale non IP verso un gateway di proprietà

**Meccanismo:** una mesh Bluetooth, Wi-Fi Aware/Direct, una radio a basso consumo o un collegamento seriale/ottico trasporta messaggi circoscritti da un sensore nelle vicinanze a un gateway Internet approvato dal proprietario. Il dispositivo sul campo non dispone di un percorso verso Internet; il gateway è l’unico punto di uscita. La portata radio e i limiti del protocollo lo rendono una soluzione di telemetria e archiviazione con inoltro successivo, non un sistema per l’accesso interattivo e anonimo a Internet.

**Pro:** elimina lo stack Internet e le credenziali dal dispositivo sul campo più piccolo; basso consumo energetico; il gateway centralizza le policy; può colmare zone d’ombra temporanee.

**Contro:** rilevamento RF/fisico, associazione e identificatori dei dispositivi; banda e portata ridotte; il gateway continua a collegare tutti i messaggi; le restrizioni su spettro e crittografia variano; una compromissione può esporre i dati in coda.

**Procedura:** (1) ottenere l’approvazione per il sito e lo spettro; (2) associare un sensore di proprietà a un gateway di proprietà usando chiavi univoche; (3) definire tipi di messaggio firmati e di dimensioni fisse, TTL e frequenza; (4) non assegnare al sensore alcun percorso IP predefinito; (5) consentire al gateway di inoltrare i dati solo a un collettore di proprietà; (6) testare la riproduzione dei messaggi, la perdita di portata e l’interruzione del gateway; (7) inventariare e recuperare entrambi i dispositivi.

**Rilevamento:** l’analisi RF, il database di pairing, l’ispezione fisica e i log dei processi e dei flussi del gateway rivelano il percorso. **OPSEC resiliente alla cattura:** il sensore conserva solo la propria chiave pairwise e una coda crittografata di dimensioni limitate, mai le credenziali dell’operatore, Wi-Fi, cellulari o controller. **Monitoraggio:** inviare avvisi in caso di nuovi peer, rollback della sequenza, errori della chiave, frequenza RF insolita e messaggi ricevuti tramite un gateway non registrato.

## <span class="translation-source-anchor" id="capturecompromise-exposure-matrix"></span>Matrice dell’esposizione in caso di cattura/compromissione

Questa tabella applica una verifica della resilienza alla cattura a ogni famiglia descritta sopra. «Ridurre al minimo» significa limitare i segreti e il raggio d’impatto sugli asset autorizzati; non significa mai cancellare prove o sottrarsi a un’indagine.

| Famiglia di tecniche | Cosa può rivelare un endpoint/relay catturato | Controllo minimo autorizzato |
|---|---|---|
| NAT/CGNAT, Wi-Fi pubblico, router da viaggio | reti note, cronologia DHCP/portale, MAC, peer del tunnel | dispositivo aziendale separato; MAC privato, se supportato; nessun account personale; inventario dei controller |
| VPN, VPS, HTTP/SOCKS/SSH, multi-hop | provider/nomi host, chiavi, route, log e hop adiacente | un’identità per ogni incarico; TTL breve; route circoscritte; revoca lato broker; nessuna chiave master |
| OHTTP/ODoH, MASQUE, relay con provider separati | configurazione del relay/gateway, identificatori delle applicazioni e richieste memorizzate nella cache | ridurre al minimo gli identificatori nei payload; bloccare la configurazione approvata; cache limitata; nessun fallback diretto |
| Tor, bridge, servizio onion, I2P, mixnet, GNUnet | software installato, materiale bridge/onion, stato locale e cronologia dei peer | client standard; chiavi di servizio separate; stato minimo crittografato; ruotare l’identità del servizio compromessa |
| Browser remoto/VDI/jump host | token dell’area di lavoro, appunti/file e tenant remoto | MFA resistente al phishing sul gateway; canali di trasferimento disabilitati; revoca rapida delle sessioni |
| Cellulare, satellite, APN privato | SIM/eSIM, IMEI/identità del terminale, provider e posizione approssimativa | contratto con l’organizzazione; nessuna co-localizzazione personale; policy APN/overlay ristretta; procedura operativa per la sospensione da parte del provider |
| Proxy residenziale/cooperativo, laboratorio ORB | identità dell’agente, controller/hop successivo, traffico memorizzato nella cache | solo nodi di proprietà o con consenso; agente firmato; credenziale per nodo; mappatura dei partecipanti custodita dal controller |
| fronting tramite CDN, flux rapido, serverless | tenant/origin/configurazione, token API, riferimenti a deployment e fatturazione | progetto dedicato; ruolo con privilegi minimi; token di deployment di breve durata; audit del provider conservato centralmente |
| Dead drop, casella di posta per il recupero, archiviazione e inoltro | nomi degli oggetti, coda, job e risultati memorizzati nella cache, dati di custodia | job firmati e con limiti definiti; TTL; cache crittografata; identità del produttore separata; log server immutabili |
| Drop, nodo più vicino, bridge a lunga distanza | seriale/radio/SSID/peer, chiave del dispositivo, tracce del posizionamento fisico | posizionamento documentato; identità univoca del dispositivo; nessun segreto dell’operatore; telemetria di manomissione/stato; revoca e recupero |
| TURN, overlay inverso, doppio uplink | realm/broker, credenziale del dispositivo, profili di peer/route e uplink | servizio ristretto, solo in uscita; credenziale del dispositivo di breve durata; accesso indipendente dell’operatore; percorsi con chiusura in caso di errore |
| Indirizzamento temporaneo IPv6 | profili, cronologia dei prefissi e stato degli endpoint/delle applicazioni | considerarlo solo come misura anti-tracciamento; conservare i log di rete; abbinarlo alla compartimentazione degli endpoint |
| Laboratorio di trasporto pluggable/refrazione | impostazioni di bridge/broker/esca, stato di Tor e chiavi di ricerca | client standard o laboratorio isolato; nessuno stato del browser personale; nessuna segnalazione in produzione |
| IPFS/PIR/fetcher | client della CID/query richiesta, contenuto memorizzato nella cache, token del gateway o del servizio | cache crittografata con limiti definiti; parametri solo pubblici; token di servizio allowlistato e di breve durata |
| Anycast/QUIC/MPTCP | nodi di servizio, ID di connessione, stato ripristinabile e ogni percorso noto | solo identità regionale; breve durata della ripresa; revoca centralizzata di route/sessione |
| Runner CI/CD gestito | repository, workflow, token del provider, log e artefatti | workflow con privilegi minimi; nessun segreto di produzione/campo/wallet; approvazione dell’ambiente |
| Hop locale non IP | peer radio, chiave pairwise, messaggi in coda e identità del gateway | chiave pairwise univoca; schema dei messaggi fisso; nessuna credenziale Wi-Fi/cellulare/operatore |

## <span class="translation-source-anchor" id="monitoring-possible-discovery-for-every-access-family"></span>Monitorare possibili attività di ricognizione per ogni famiglia di accesso

Nessun test lato client può dimostrare che un investigatore o un difensore stia osservando. Monitorare le modifiche nei sistemi di proprietà dell’incarico, corroborarle con il controller/client e fermarsi invece di sondare chi osserva. Le righe seguenti coprono tutte le tecniche sopra indicate; abbinale agli [stati di allerta del nodo sul campo e al runbook di risposta](capture-resilient-authorized-field-nodes.md#monitoring-for-discovery-loss-or-compromise).

| Tecniche coperte | Segnali sicuri lato controller | Condizione di quarantena/arresto |
|---|---|---|
| NAT/CGNAT, Wi-Fi pubblico/ospiti, router da viaggio, cellulare/eSIM, satellite, APN privato | lease/sessione del portale/operatore, tupla pubblica, modifica di BSSID/cella/percorso, avviso del provider | rete/SIM/dispositivo non approvati, trasferimento inspiegato o escalation del provider/SOC |
| VPN/VPS, HTTP/SOCKS/SSH, multi-hop, proxy residenziale/cooperativo | autenticazione del peer, stato del tunnel, perdite di route/DNS, nuovo evento amministrativo/API, reclamo | credenziale duplicata/rubata, amministratore sconosciuto, fallback diretto o uscita fuori ambito |
| OHTTP/ODoH/ECH, MASQUE, relay con provider separati, TURN | assegnazione di relay/gateway, versione della chiave/configurazione, connessione diretta non supportata, frequenza di errori/replay | chiave non corrispondente, fallback diretto, realm/peer sconosciuto o avviso di abuso del provider |
| Tor Browser, bridge, Snowflake/WebTunnel/obfs4/meek, VPN±Tor, servizio onion | stato di avvio, errore del circuito, stato di salute del descrittore/servizio onion e pagina canary di proprietà | incrocio con account personali, connessione inattesa non instradata tramite Tor o chiave del servizio compromessa |
| I2P, mixnet, GNUnet, rete mesh/store-and-forward, hop locale non IP | insieme di peer, età/numero di sequenza della coda, arrivo al gateway, associazione radio e hash del contenuto | peer/gateway sconosciuto, rollback della sequenza, contenuto non autorizzato o record di custodia mancante |
| browser remoto/VDI/jump host, runner CI/CD, serverless | sessione IdP, modifica del workflow/immagine/configurazione, nuovo utilizzo del token, audit degli artefatti/esportazioni e del cloud | accesso sconosciuto/modifica del workflow, lettura di segreti, destinazione inattesa o escalation del ruolo nel progetto |
| laboratorio ORB, fast flux/DGA, CDN/fronting, dead drop/casella di posta per il recupero | inventario dei nodi di proprietà, accessi DNS/edge/oggetti, grafo del controller, firma del job e TTL | nodo/origine/scrittore di oggetti sconosciuto, job non firmato/riprodotto, uscita dalla topologia del laboratorio |
| drop/nearest-neighbor/bridge a lungo raggio/overlay in uscita/uplink doppio | heartbeat firmato, hash di avvio/configurazione, stato dell'involucro, contesto AP/switch, identità duplicata | nodo spostato/aperto, avvio/hash/percorso inatteso, uso del sentinel o segnalazione del sito |
| indirizzi temporanei IPv6, migrazione QUIC, MPTCP | prefisso delegato, ID connessione/sottostream, convalida del percorso e sessione del broker | migrazione impossibile, percorsi simultanei non approvati o ripresa della sessione dopo la revoca |
| IPFS/cache, PIR, fetcher con restrizioni | CID/forma della query/versione della radice, modifica di peer/gateway, reindirizzamento/rifiuto dell'allowlist | pin/query/destinazione inattesa, radice del dataset non firmata o segnalazione di abuso del provider |
| laboratorio di instradamento per rifrazione/decoy, rendezvous anycast | decisione di diversione di proprietà, arrivo al proxy, origine BGP/RPKI, digest della configurazione regionale | segnale sul percorso di produzione, origine della route sconosciuta, incoerenza tra regione e configurazione |

## <span class="translation-source-anchor" id="choosing-and-testing-a-path"></span>Scegliere e testare un percorso

1. Individua l’osservatore da rimuovere e i dati da nascondere.
2. Scegli la famiglia meno complessa che lo rimuove.
3. Mappa gli osservatori della sorgente, dell’ingresso, del transito, dell’uscita, del DNS, degli account e dei pagamenti.
4. Usa un’identità distinta per endpoint/applicazione.
5. Verifica IPv4, IPv6, DNS, eventuali aggiramenti tramite WebRTC/applicazioni e la visualizzazione della destinazione.
6. Interrompi ogni passaggio e verifica che, in caso di guasto, il sistema blocchi il traffico.
7. Confronta i log di ogni componente che controlli.
8. Registra le informazioni residue su tempistiche, provider, endpoint e collegamenti fisici.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [EFF — Scegliere la VPN giusta per te](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [RFC 9458 — HTTP Oblivious](https://www.rfc-editor.org/rfc/rfc9458.html)
- [3] [RFC 9298 — Inoltro di UDP su HTTP](https://www.rfc-editor.org/rfc/rfc9298.html) e [RFC 9484 — Inoltro di IP su HTTP](https://www.rfc-editor.org/rfc/rfc9484.html)
- [4] [Tor Project — Protezioni di Tor](https://support.torproject.org/about-tor/introduction/protections/) e [Introduzione alle specifiche di Tor](https://spec.torproject.org/intro/)
- [5] [Tor Project — Come aggirare i blocchi di Tor](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [6] [Tor Project — Usare Tor Browser con una VPN](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [7] [Tor Project — Panoramica dei servizi onion](https://community.torproject.org/onion-services/overview/)
- [8] [I2P — Modello di minaccia](https://www.i2p.net/en/docs/overview/threat-model/)
- [9] [Katzenpost — Modello di minaccia](https://katzenpost.network/docs/threat_model/)
- [10] [GNUnet — Condivisione anonima di file](https://docs.gnunet.org/master/users/fs.html) e [Limiti della VPN di GNUnet](https://docs.gnunet.org/latest/users/vpn.html)
- [11] [RFC 9230 — DoH Oblivious](https://www.rfc-editor.org/rfc/rfc9230.html) e [RFC 9849 — Client Hello crittografato](https://www.rfc-editor.org/rfc/rfc9849.html)
- [12] [Sicurezza delle piattaforme Apple — Sicurezza di iCloud Private Relay](https://support.apple.com/guide/security/secad8ce3233/web)
- [13] [GSMA — Registrazione obbligatoria delle SIM](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [Kaspersky Securelist — Turla satellitare](https://securelist.com/satellite-turla-apt-command-and-control-in-the-sky/72081/)
- [15] [Google Cloud/Mandiant — Attori di spionaggio legati alla Cina usano reti ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [16] [MITRE ATT&CK — Domain fronting (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [17] [MITRE ATT&CK — DNS a flusso rapido (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [18] [Volexity — L’attacco del vicino più prossimo](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [19] [RFC 8656 — Attraversamento tramite relay intorno al NAT (TURN)](https://www.rfc-editor.org/rfc/rfc8656.html)
- [20] [WireGuard — Guida rapida: persistenza dell’attraversamento di NAT e firewall](https://www.wireguard.com/quickstart/)
- [21] [RFC 8981 — Estensioni degli indirizzi temporanei per la configurazione automatica senza stato degli indirizzi in IPv6](https://www.rfc-editor.org/rfc/rfc8981.html)
- [22] [Tor Project — Trasporti collegabili e bridge](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/) e [Uso di Snowflake](https://support.torproject.org/anti-censorship/how-can-i-use-snowflake/)
- [23] [Refraction Networking — ricerca sul progetto e sulla distribuzione](https://refraction.network/) e [Usare Refraction Networking nella pratica](https://refraction.network/papers/deployment-pets20.pdf)
- [24] [IPFS — Concetti dei gateway HTTP e ciclo di vita delle richieste](https://docs.ipfs.tech/concepts/ipfs-gateway/)
- [25] [IETF PEARG — Panoramica sul recupero privato delle informazioni](https://datatracker.ietf.org/meeting/121/materials/slides-121-pearg-call-me-by-my-name-simple-practical-private-information-retrieval-for-keyword-queries-00)
- [26] [RFC 4786 — Funzionamento dei servizi Anycast](https://www.rfc-editor.org/rfc/rfc4786.html)
- [27] [RFC 9000 — Migrazione della connessione QUIC](https://www.rfc-editor.org/rfc/rfc9000.html) e [RFC 8684 — TCP multipath](https://www.rfc-editor.org/rfc/rfc8684.html)
- [28] [GitHub — Riferimento ai runner ospitati da GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
{{#include ../banners/hacktricks-training.md}}
