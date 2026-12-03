# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Infrastruttura offensiva ed elusione dell’attribuzione

{{#include ../banners/hacktricks-training.md}}

Un operatore raramente ottiene un anonimato significativo usando un solo proxy. Le campagne reali costruiscono un **grafo di separazione**: l’operatore raggiunge un nodo di accesso, i nodi di transito nascondono quel nodo all’uscita, i reindirizzatori proteggono il vero C2 e nomi usa e getta puntano al punto di accesso pubblico.

Consulta il [Catalogo delle tecniche per l’accesso anonimo a Internet](anonymous-internet-access-techniques.md) per una panoramica normalizzata di pro, contro, distribuzione e rilevamento di ogni percorso. Questa pagina approfondisce la composizione dell’infrastruttura avversaria.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

L’ultimo indirizzo visto da un bersaglio è quindi una prova del percorso, non la prova di chi fosse alla tastiera. MITRE associa i componenti principali alle tecniche Acquisire infrastruttura (T1583), Compromettere infrastruttura (T1584), Proxy (T1090), Risoluzione dinamica (T1568) e Servizio Web (T1102).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Classi di infrastruttura

| Classe | Perché un attore la usa | Esposizione persistente | Miglior punto di pivot per i difensori |
|---|---|---|---|
| VPS/cloud a noleggio | Rapidi, prevedibili, instradabili e facili da ricreare | Cronologia di tenant, fatturazione, console, accessi di origine e immagini | Eventi dell’account/piano di controllo e impronta ricorrente del server |
| VPN commerciale/Tor | Ampio insieme condiviso di nodi di uscita; nessuna amministrazione dei server | Visibilità del provider/nodo guard e tempistiche end-to-end | Comportamento verso le destinazioni, prove sugli endpoint e correlazione dei flussi |
| Proxy residenziale/mobile | ASN consumer e plausibilità geografica | Registri di broker/clienti; comportamento di proxyware o host infetti | Spostamenti impossibili, protocolli proxy e rotazione degli indirizzi per sessione |
| Server/router/dispositivo IoT compromesso | Sfrutta la reputazione e la giurisdizione della vittima | Impianto, flusso di gestione e controller upstream ricorrente | telemetria dei dispositivi e topologia ORB, non un singolo IP di uscita |
| CDN/redirector | Separa il bordo pubblico dal C2 di back-end | grammatica TLS/HTTP, certificati, instradamento e tracce degli account cloud | correlazione tra bordo e origine e raggruppamento in base alla forma delle richieste |
| Servizio web legittimo | Si confonde con il traffico consentito di GitHub, dei servizi cloud e dei social | token API, identificatori di tenant/oggetto e genealogia insolita dei processi | processo sull'endpoint e semantica del servizio/API |
| Percorso fisico/cellulare/satellitare | Modifica l'origine fisica apparente | registri RF, dell'operatore, dell'abbonato, del dispositivo e della posizione | prove radio/fisiche e di rete combinate |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Reti operative di box relay

Una **rete ORB** è una flotta di proxy gestita e usata come servizio intermedio. Mandiant le suddivide in reti predisposte, composte da server a noleggio, reti non predisposte, composte da router/IoT compromessi, e reti ibride. Una topologia matura prevede quattro ruoli logici:<sup>[[2]](#references)</sup>

1. **Server di amministrazione (ACOS):** gestisce inventario, credenziali, stato e criteri di instradamento.
2. **Nodo di accesso/relay:** autentica clienti o operatori; è il punto di ingresso stabile in una mesh mutevole.
3. **Nodi di transito:** uno o più sistemi a noleggio o compromessi inoltrano connessioni opache.
4. **Nodo di uscita/preparazione:** presenta l'indirizzo sorgente finale ai bersagli di ricognizione, sfruttamento o C2.

La mesh può selezionare i nodi di uscita in base a paese, ASN, latenza o disponibilità e sostituire i nodi non funzionanti. Diversi gruppi di minacce possono noleggiare la stessa rete. Mandiant ha osservato che un indirizzo IPv4 è rimasto associato ad alcuni ORB per appena 31 giorni; raccomanda pertanto di considerare la **rete come un'entità simile a un attore, in continua evoluzione**, anziché bloccare un elenco obsoleto di IP.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>Cosa offre e cosa rivela

- Il bersaglio vede un nodo di uscita che può trovarsi nelle vicinanze geografiche e sembrare residenziale.
- Il nodo di uscita vede il bersaglio e il passaggio precedente, ma non necessariamente l'operatore.
- Il servizio di accesso vede il cliente e la richiesta di instradamento. Una mesh gestita in modo indipendente può mantenere il cliente separato dalle uscite, ma crea un potente registro della controparte.
- Porte ricorrenti, ordine dell’handshake, banner dei server, certificati, finestre di operatività e relazioni con i controller possono rivelare la flotta anche mentre gli IP cambiano.
- Spesso un router compromesso è privo di telemetria degli endpoint, ma il suo ISP conserva comunque i dati degli abbonati e dei flussi; un sequestro può rivelare artefatti dell’impianto e della configurazione.

{% hint style="info" %}
Per un’esercitazione autorizzata, riproduci la topologia con VM o router di proprietà dell’organizzazione e conserva la mappa di attribuzione del controller. Non reclutare proxy aperti o dispositivi di terzi. La [guida al laboratorio](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) crea la stessa struttura di hop visibile ai difensori senza danneggiare un intermediario.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Reti di proxy residenziali e mobili

I servizi di proxy residenziali assegnano le sessioni a indirizzi di connessioni a banda larga consumer; i proxy mobili escono tramite pool NAT degli operatori. La fornitura può provenire da dispositivi registrati esplicitamente, SDK/proxyware integrati in applicazioni consumer, rivenditori o malware. Queste origini non sono equivalenti: senza consenso informato, un servizio per la privacy diventa un’infrastruttura compromessa.

Le modalità di rotazione influiscono sul rilevamento:

- la **rotazione a ogni richiesta** produce rapide discontinuità di IP e ASN/geografia, mentre l’identità ai livelli superiori rimane stabile;
- le **sessioni persistenti** mantengono un’uscita per minuti o ore, somigliando a un normale abbonato;
- i **gateway backconnect** espongono al cliente un endpoint del broker e scelgono internamente le uscite;
- i **pool mobili** collocano molti abbonati effettivi dietro un numero ridotto di indirizzi NAT degli operatori, rendendo costoso bloccare un IP.

I difensori dovrebbero correlare l’IP con la sessione autenticata, l’impronta TLS/client, l’ordine HTTP, il cookie del dispositivo e il comportamento. Un accesso apparentemente locale da una rete residenziale seguito da un accesso da un altro paese, mentre tutte le caratteristiche dei livelli superiori rimangono identiche, è un segnale più forte della sola reputazione. Al contrario, la condivisione degli indirizzi e il passaggio tra celle mobili generano cambi legittimi: non considerare mai la classificazione residenziale/proxy come un verdetto.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Piani di controllo del proxyware e sovrapposizioni tra rivenditori

Non modellare un pool residenziale come un semplice elenco di uscite. L’analisi dell’ecosistema IPIDEA ha rivelato un **piano di controllo riutilizzabile a due livelli**: un SDK integrato comunica innanzitutto a un dominio di primo livello i metadati del dispositivo e della registrazione e riceve la pianificazione, oltre a coppie IP:porta di `connect`/`proxy` di secondo livello. Il nodo interroga periodicamente la porta connect di secondo livello per ottenere un’attività codificata, apre una seconda connessione alla porta proxy associata e inoltra i byte forniti alla destinazione richiesta. SDK e marchi proxy apparentemente diversi utilizzavano domini di individuazione separati, ma converge­vano su un’infrastruttura condivisa di secondo livello e su pool di uscita sovrapposti, tramite proprietà comune e rapporti con i rivenditori.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Questo offre punti di ricerca più duraturi di un blocco di IP residenziali:<sup>[[13]](#references)</sup>

- un processo inatteso di un’utilità, VPN, gioco o dispositivo integrato invia un ID dispositivo/chiave cliente stabile e riceve un elenco di server variabile;
- l'endpoint interroga un IP diretto su una porta insolita, quindi si connette immediatamente a un'altra porta sullo stesso indirizzo prima di aprire un nuovo socket di destinazione;
- diversi marchi apparenti condividono indirizzi Tier Two, grammatica del protocollo, codice SDK o sovrapposizioni tra nodi di uscita;
- applicazioni distinte che contattano domini Tier One diversi ricevono indirizzi dallo stesso pool Tier Two.

La sovrapposizione limita anche l'attribuzione: osservare un IP nel pool pubblicizzato da un fornitore non dimostra quale rivenditore, cliente o attore della minaccia lo abbia utilizzato nel momento pertinente. Conservare i timestamp dei flussi, la genealogia dei processi, i corpi delle risposte Tier One e gli identificativi delle attività Tier Two.<sup>[[13]](#references)</sup> In un'esercitazione autorizzata, emulare questa gerarchia solo con endpoint di proprietà dell'organizzazione; non registrare mai dispositivi di consumo o servizi proxyware di terze parti.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Catene di proxy multi-hop

MITRE distingue i proxy esterni dai **proxy multi-hop (T1090.003)**. La proprietà importante non è il numero di hop, ma la separazione delle conoscenze e dell'amministrazione.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

Se una stessa parte gestisce A e B, i log condivisi o la tempistica dei flussi possono consentire di ricostruire il circuito. Aggiungere VPN commerciali in sequenza dallo stesso endpoint/account può aumentare la latenza lasciando però inalterate le tracce comuni relative a identità, pagamenti e tempistiche. Tor riduce questo problema con relay selezionati indipendentemente e un'architettura client condivisa, ma una rete interattiva a bassa latenza non può garantire protezione da un osservatore che misuri entrambe le estremità.

Tra i malfunzionamenti comuni figurano aggiramenti tramite DNS o IPv6, applicazioni che aprono socket propri, traffico di gestione diretto ai relay, attività sincronizzate, chiavi SSH riutilizzate e accessi ad account identificativi. La verifica corretta consiste in un test di guasto: arrestare ogni relay a turno e dimostrare che il carico di lavoro non possa ripiegare su un percorso in chiaro.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Collasso del tunnel e fughe verso l'infrastruttura upstream

Un'architettura di relay è spesso più facilmente attribuibile quando si guasta. Unit 42 ha documentato un percorso di spionaggio multilivello che utilizzava VPS rivolti alle vittime, VPS relay, proxy residenziali, Tor e altri servizi proxy; quando un tunnel veniva omesso o collassava, l'infrastruttura upstream nascosta si connetteva direttamente ai sistemi relay e a quelli rivolti alle vittime. La stessa indagine ha utilizzato anche un certificato X.509, esposto brevemente sull'infrastruttura upstream, come punto di correlazione tra i livelli.<sup>[[14]](#references)</sup>

Mantenere separati il **piano dati** (`victim <-> exit`) e il **piano di controllo** (`operator/upstream -> relay administration`). Conservare i log di ingresso e autenticazione a ogni livello di proprietà, gli storici dei certificati e le connessioni brevi non riuscite, non solo le sessioni C2 riuscite. Una sorgente che compare solo durante le interruzioni dei relay o amministra direttamente più nodi rivolti alle vittime è un candidato upstream più plausibile di un normale nodo di uscita, ma il suo ASN/la sua geolocalizzazione restano un'ipotesi, non una prova dell'identità dell'operatore.

Un laboratorio autorizzato dovrebbe far sì che il carico di lavoro si arresti in modalità fail-closed. Per un carico di lavoro isolato in uno spazio dei nomi di rete Linux, la prima route deve passare attraverso il tunnel; dopo averlo rimosso, sia la richiesta sia la ricerca della route devono fallire, invece di selezionare l'uplink fisico:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Ripetere il test per DNS e IPv6 e a ogni confine tra relay. Se una qualsiasi sonda ha esito positivo, registrare l'interfaccia/l'indirizzo sorgente effettivi prima di correggere il policy routing o il firewall; questa osservazione è la fuga di attribuzione che vedrebbe un investigatore.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Livelli di redirector e modellazione del traffico

Un **redirector** pubblico accetta il traffico che corrisponde a una grammatica specifica dell'operazione e lo inoltra a un server del team protetto. Tutto il resto può essere rifiutato o ricevere contenuti innocui.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Più livelli limitano l'esposizione: la compromissione di un dominio pubblico non deve necessariamente esporre il server del team. Le CDN aggiungono capacità anycast e un dominio esterno affidabile, ma l’account CDN e i log edge diventano punti di attribuzione. Le impronte TLS, la cronologia dei certificati, i percorsi e l’ordine delle intestazioni distintivi, le dimensioni delle risposte, il comportamento dei reindirizzamenti e le allowlist dell’origine possono raggruppare front-end apparentemente non correlati.

Per il rilevamento, registra i campi del reverse proxy prima della normalizzazione, confronta SNI/Host/authority, esamina le combinazioni insolite di intestazioni, raggruppa i corpi delle risposte e le impronte TLS e cerca nei log di audit cloud/CDN eventuali sovrapposizioni di configurazione. Per i red team autorizzati, evita di copiare un marchio reale o di raccogliere credenziali dietro un terzo non correlato.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Domain fronting e domainless fronting

Con il **domain fronting classico (T1090.004)**, la connessione TLS annuncia nel SNI un dominio front-end consentito, mentre l’HTTP cifrato `Host` o `:authority` di HTTP/2 richiede un diverso dominio back-end. Un CDN collaborativo instrada in base al valore interno. Un osservatore di rete privo di decrittazione TLS vede il front-end; il CDN vede entrambi i valori e l’origine. Nelle varianti domainless, il SNI può essere vuoto mentre un altro campo di instradamento seleziona la destinazione.<sup>[[4]](#references)</sup>

Non si tratta di un’immedesimazione magica: funziona solo quando l’intermediario consente intenzionalmente o accidentalmente la discrepanza e sa instradare il nome interno. I principali provider hanno limitato il fronting tra account diversi. L’Encrypted ClientHello (ECH) modifica ciò che può vedere un osservatore sul percorso, ma non cancella i registri del CDN, dell’endpoint o dell’applicazione.

I punti di rilevamento includono:

- la genealogia dei processi dell’endpoint e una destinazione non prevista per quell’applicazione;
- la discrepanza tra SNI e autorità HTTP, laddove l’ispezione TLS sia legale e disponibile;
- i log del CDN che mostrano un tenant/front-end instradato verso un’altra autorità/origine;
- sessioni insolitamente lunghe o periodiche verso un servizio normalmente interattivo;
- dimensioni e cadenza stabili dei flussi cifrati nonostante il cambiamento dei domini front-end.

Il laboratorio sicuro simula la discrepanza di instradamento su un reverse proxy di proprietà; non abusa di un CDN pubblico.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Risoluzione dinamica: DDNS, DGA e fast flux

La risoluzione dinamica separa un servizio logico da un’infrastruttura fissa:

- **DDNS:** un client autenticato aggiorna un nome stabile quando il suo indirizzo cambia.
- **DGA:** l’endpoint ricava i nomi di dominio da un seme, spesso basato sull’ora o su una chiave, ma talvolta su contenuti pubblici modificabili; l’operatore configura il DNS per il nome attivo.<sup>[[17]](#references)</sup>
- **Fast flux:** un nome restituisce un insieme in rapido cambiamento di indirizzi compromessi/proxy, spesso con TTL bassi.
- **Double flux:** ruotano sia gli indirizzi dei servizi sia quelli dei server dei nomi autorevoli, nascondendo anche il livello di controllo.

Il fast flux è uno schema di distribuzione del carico usato a fini ostili, non semplicemente “molte risposte DNS”. Le prove più solide combinano TTL bassi, un elevato numero di indirizzi univoci, un’ampia dispersione geografica e tra ASN, una breve durata dei nodi, comportamenti applicativi ripetuti e una cronologia di registrazione sospetta. Le CDN condivide legittimamente molte di queste caratteristiche. MITRE consiglia di correlare il comportamento DNS con il processo e le connessioni successive.<sup>[[5]](#references)</sup>

Una DGA può essere rilevata tramite l'entropia lessicale, gli schemi di consonanti e cifre, raffiche di NXDOMAIN, domini sincronizzati rilevati per la prima volta e il contesto del processo. Le DGA basate su liste di parole e i modelli generativi eludono le semplici regole basate sull'entropia, rendendo più importanti il clustering temporale su tutta la flotta e la genealogia degli endpoint.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Seed d'immagine mutabile per una DGA basata su liste di parole

Una DGA non deve necessariamente basarsi sul tempo. Un loader recupera la pagina di un canale Telegram pubblico, legge il `src` del suo elemento `tgme_page_photo_image`, scarica l'immagine del profilo e calcola l'hash degli **ultimi 50 byte del file** anziché dei pixel decodificati. Quattro seed hash selezionano un aggettivo, un sostantivo, un verbo e un numero. Modificando l'immagine si cambia il nome DNS derivato senza distribuire un nuovo client. Usare gli stessi identici byte dell'immagine scaricata e lo stesso ordine delle liste di parole su entrambi i lati; ricodificare l'immagine o riordinare una lista produce nomi diversi.<sup>[[17]](#references)</sup>

Con le liste di parole recuperate dal client, questa procedura riproduce la selezione del nome. L'hash sorgente, calcolato byte per byte, usa un accumulatore a 64 bit, il moltiplicatore `0x1000193` e seed separati per ciascun componente:<sup>[[17]](#references)</sup>

<details>
<summary>Riprodurre la selezione del nome da una lista di parole con seed d'immagine</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

A differenza di un [resolver dead-drop](#web-services-and-dead-drop-resolvers) che pubblica direttamente l'endpoint, in questo caso l'oggetto pubblico fornisce soltanto un seed mutabile; il client deriva l'endpoint localmente.

Il nome generato viene quindi usato per interrogare un record DNS TXT tramite `https://dns.google/resolve?name=<domain>&type=TXT`. Il client decodifica in Base64 il campo `data` della risposta JSON, verifica una firma Ed25519 con la chiave pubblica incorporata e solo allora decifra il comando con AES-ECB. Il testo in chiaro osservato inizia con un selettore del metodo e un URL per un payload cifrato. La verifica della firma implica che un record TXT risolvibile, da solo, non possa fornire istruzioni accettate.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Domini compromessi e domain shadowing

Un attore può dirottare un account di registrar/DNS, assumere il controllo di un sottodominio abbandonato o aggiungere record sotto un dominio altrimenti affidabile. **Il domain shadowing** conserva intatto il dominio apex legittimo, mentre un gran numero di sottodomini controllati dall'attaccante punta a host di distribuzione o C2 variabili. Sfrutta l'età e la reputazione del dominio e può eludere il blocco a livello di dominio.<sup>[[6]](#references)</sup>

I difensori hanno bisogno dei log di audit del registrar e del DNS autorevole, di MFA, dei blocchi per registro/registrar, di avvisi per nuove deleghe/token API/server dei nomi, del monitoraggio della trasparenza dei certificati e di un inventario delle risorse cloud referenziate dal DNS. Esaminare la risoluzione e la cronologia dei certificati di un sottodominio indipendentemente dalla reputazione del dominio apex.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Servizi web e resolver dead-drop

Un **resolver dead-drop (T1102.001)** memorizza un puntatore codificato al C2 corrente in un post, profilo, documento, repository, oggetto cloud o campo blockchain legittimo. Il malware recupera l'oggetto pubblico, decodifica un dominio/IP e contatta lo stadio successivo. Le varianti bidirezionali scambiano comandi o file tramite le API dei servizi.<sup>[[7]](#references)</sup>

Una variante specifica di GitHub del resolver usa l'API di ricerca delle issue solo quando un canale repository autenticato non funziona. Il client cerca issue corrispondenti alla data corrente, al repository e al tipo di issue, segue l’URL dei commenti di ciascuna issue ed estrae il testo cifrato compreso tra i marcatori `<!--` e `-->`. Dopo la decifratura per host, basata sulla data, campi come `Owner`, `LicRepo` e `LicToken` sostituiscono il proprietario, il percorso e il token del repository primario. Questo consente all’operatore di ruotare le credenziali e gli endpoint senza sostituire il client; il commento dell’issue funge da risolutore, mentre i file del repository restano il canale per l’invio delle istruzioni.<sup>[[15]](#references)</sup>

Una variante per Android seleziona all’avvio una delle due pagine Telegram pubbliche ed estrae il testo cifrato compreso tra due occorrenze di un marcatore incorporato nell’APK. Decodifica il valore in Base64URL e lo decifra con AES-128-CBC: i primi 16 byte di `SHA-256(marker)` costituiscono la chiave e i 16 byte restanti l’IV. Il testo in chiaro è l’URL di base effettivo del C2, non l’URL della pagina Telegram. Per riprodurre la risoluzione, conserva il contenuto della pagina e il marcatore esatto; modificare la pagina pubblica consente di ruotare l’endpoint senza ricompilare l’APK.<sup>[[16]](#references)</sup>

Questo offre resilienza e nasconde il C2 di back-end all’analisi statica del binario. Crea inoltre identificatori stabili di oggetti, tenant, repository, API e modelli di accesso. I difensori dovrebbero correlare:

1. il processo che ha contattato il servizio;
2. il percorso API/l’oggetto esatti e l’hash della risposta;
3. le attività di decodifica o elaborazione delle stringhe;
4. la nuova connessione in uscita avvenuta poco dopo; e
5. comportamenti identici riscontrati altrove nell’intero parco macchine.

Bloccare GitHub, l’archiviazione cloud o i social media nella loro interezza è raramente praticabile. Le policy di uscita consapevoli dei servizi e la correlazione a livello di processo sono più efficaci del blocco basato soltanto sul dominio.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Personas, account e compartimentazione degli acquisti

L’anonimato dell’infrastruttura viene meno quando una persona fittizia, un indirizzo email di recupero, un numero di telefono, un metodo di pagamento, un browser o un IP amministrativo collega compartimenti diversi. Le operazioni legate a uno Stato hanno coltivato profili social, identità email e account cloud molto prima di utilizzarli; ATT&CK registra questa attività come Establish Accounts (T1585), incluse le sottotecniche relative ai social network, alle email e al cloud.<sup>[[8]](#references)</sup>

Un difensore o un investigatore costruisce un grafo a partire da:

- data di creazione e del primo accesso, impostazioni locali, fuso orario e orari di lavoro;
- dati di recupero, dispositivi MFA, documenti d’identità e strumenti di pagamento;
- impronte digitali di browser/TLS e cronologia delle reti di origine;
- riutilizzo degli avatar, provenienza delle immagini, stile di scrittura e crescita del grafo sociale;
- registrante di dominio, server dei nomi, certificato, ID di analisi o commit di repository condivisi;
- azioni sul piano di gestione che aggirano l’architettura di inoltro pubblica.

Per un red team autorizzato, le identità sintetiche devono essere documentate al responsabile dell’esercitazione, utilizzare canali di recupero e pagamento di proprietà dell’organizzazione, evitare di impersonare persone reali non coinvolte e prevedere una dismissione pianificata. Il SOC può restare all’oscuro; l’operazione non deve diventare priva di responsabilità.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Schemi compositi emergenti da modellare nelle analisi delle minacce

Quelli che seguono sono **composizioni ideate dai difensori**, non affermazioni secondo cui un attore specifico abbia implementato ciascuna configurazione esatta. Combinano elementi già osservati e sono ipotesi utili per i purple team.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Tasking unidirezionale asimmetrico

I comandi arrivano tramite una fonte pubblica, broadcast o append-only, mentre i risultati vengono inviati tramite un canale indipendente dopo un ritardo. Tra gli esempi di questo elemento figurano le comunicazioni unidirezionali tramite servizi web e i dead drop. La separazione impedisce che un singolo flusso sembri bidirezionale e ostacola la semplice correlazione richiesta/risposta.<sup>[[9]](#references)</sup>

**Rilevamento:** conservare i dati di lettura a livello di oggetto, quindi correlare le modifiche dello stato dei processi con i successivi trasferimenti in uscita su un intervallo più ampio. Cercare processi rari che leggono lo stesso oggetto pubblico, anche quando non segue una risposta immediata.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Promozione del canale in più fasi

Una prima fase discreta esegue l’inventario e promuove soltanto i sistemi selezionati a un canale di seconda fase indipendente. Il secondo endpoint, protocollo e processo potrebbero non condividere alcuna infrastruttura con il primo. Ciò limita l’esposizione dell’infrastruttura più sofisticata ed è modellato esplicitamente come ATT&CK T1104.<sup>[[10]](#references)</sup>

**Rilevamento:** correlare `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; non chiudere l’incidente dopo aver bloccato il primo dominio.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Traduzione dei relay tra protocolli

I diversi hop traducono HTTPS, QUIC, WebSocket, DNS, SSH o un’API di coda di messaggi, anziché inoltrare i pacchetti in modo trasparente. La traduzione elimina una singola impronta di protocollo end-to-end, ma crea gateway caratterizzati da tempi, buffering e conversione semantica distintivi. Il tunneling di protocollo (T1572) può essere combinato con proxy e impersonificazione di servizi.<sup>[[11]](#references)</sup>

**Rilevamento:** cercare host gateway che ricevono un protocollo e ne avviano un altro con comportamenti strettamente correlati in termini di byte e tempi; confrontare lo scopo dell’endpoint con il protocollo effettivamente trasportato.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Attivazione passiva sui dispositivi edge

Invece di inviare beacon, un impianto monitora il traffico che raggiunge già un router/VPN e si attiva soltanto in presenza di un valore magico, uno schema di porte sorgente o un token autenticato. Il traffico normale continua verso il servizio reale. ATT&CK lo definisce Traffic Signaling (T1205), con esempi documentati che riguardano dispositivi di rete e gruppi APT.<sup>[[12]](#references)</sup>

**Rilevamento:** integrità di firmware e file, acquisizione di pacchetti grezzi durante un’indagine autorizzata, filtri socket inattesi e comportamento differenziale dei servizi. L’assenza di un beacon periodico non dimostra che un dispositivo edge sia pulito.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Rotazione di origini serverless ed effimere

Un front-end mantiene un’identità logica stabile, mentre funzioni o container di breve durata gestiscono singole fasi in più regioni/account. Questo riduce la permanenza su disco e il ricorso a IP di origine fissi, ma i dati di telemetria relativi alla creazione sul piano di controllo, all’immagine/layer, al ruolo, al segreto, all’ID richiesta e alla fatturazione diventano il grafo persistente.

**Rilevamento:** conservare i log di audit e invocazione cloud al di fuori del workload; raggruppare per modelli di distribuzione, ruoli, chiavi d’ambiente e relazioni tra front-end e origini.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Diversificazione dei livelli di privacy

Un’operazione può evitare deliberatamente un’unica catena omogenea: per esempio, un canale usa un relay a noleggio, il tasking usa un oggetto pubblico, l’uscita passa da un collegamento cellulare di un laboratorio di proprietà e l’amministrazione usa una rete separata dell’organizzazione. Ciò riduce il valore della compromissione di un singolo provider, ma aumenta i rischi di correlazione temporale tra i livelli e di errori operativi.

**Rilevamento:** ricostruire le cronologie della campagna incrociando i sensori di identità, DNS, SaaS, rete e cloud. Cercare transizioni di stato sincronizzate anziché indicatori identici.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Dead drop decentralizzati o basati su log di trasparenza

Un attore può inserire un piccolo puntatore crittografato in qualsiasi sistema pubblico durevole e append-only, archivio indirizzato tramite contenuto o feed simile a un registro di trasparenza. L’oggetto pubblico è resiliente, ma il suo indice/hash dei contenuti esatto e il comportamento di polling del client diventano identificatori stabili.

**Rilevamento:** registrare gli identificatori completi di API/oggetto e gli hash delle risposte; generare avvisi quando processi non standard interrogano oggetti immutabili e poi eseguono decodifiche o avviano nuove connessioni.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Operazioni store-and-forward ritardate

Il C2 interattivo crea forti correlazioni temporali. Un’architettura store-and-forward raggruppa i job crittografati e restituisce i risultati alcuni minuti o ore dopo, attraverso una coda diversa o un trasferimento fisico. Sacrifica la reattività per ridurre la correlazione temporale end-to-end.

**Rilevamento:** ampliare le finestre di correlazione, modellare l’accesso periodico alle code ed esaminare la preparazione dei dati sugli endpoint. Il raggruppamento sposta il segnale dalla temporizzazione dei pacchetti al comportamento pianificato dei processi e dei file; non lo elimina.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Revisione della progettazione: ragionare in termini di osservatori

Per ogni percorso, compilare questa tabella prima della distribuzione e dopo la raccolta:

| Livello | Vede la sorgente? | Vede la destinazione? | Vede il contenuto? | Identificatori stabili | Responsabile della conservazione/delegato legale |
|---|---:|---:|---:|---|---|
| rete locale/operatore | | | | | |
| servizio di ingresso/accesso | | | | | |
| operatore/i di transito | | | | | |
| exit/redirector/CDN | | | | | |
| DNS autorevole/registrar | | | | | |
| obiettivo | | | | | |
| provider dell’account/dei pagamenti | | | | | |

Se un singolo provider ordinario può compilare ogni colonna, l’architettura offre occultamento rispetto all’obiettivo, ma non una separazione robusta. Se nessun responsabile interno può ricondurre l’attività a un incarico, l’architettura non è adatta al red teaming professionale.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [MITRE ATT&CK — Acquisizione di infrastrutture (T1583), compromissione di infrastrutture (T1584) e proxy (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — Attori di spionaggio legati alla Cina utilizzano reti ORB](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Proxy multi-hop (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Domain fronting (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — Fast flux DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Compromissione di infrastrutture: domini (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Servizio Web: risolutore dead drop (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Creazione di account (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Servizio Web: comunicazione unidirezionale (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Canali multistadio (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Tunneling del protocollo (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Segnalazione del traffico (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Interrompere la più grande rete di proxy residenziali al mondo](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — Le campagne ombra: svelare lo spionaggio globale](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - La campagna Blinder Tunnel prende di mira le infrastrutture irachene](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: l'IA ha creato gli overlay. Le vittime perdono i PIN](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Vecchi trucchi distribuiti tramite eseguibili firmati di ChatGPT e Claude](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
