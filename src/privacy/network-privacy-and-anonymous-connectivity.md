# <span class="translation-source-anchor" id="network-privacy--anonymous-connectivity"></span>Privacy di rete e connettività anonima

{{#include ../banners/hacktricks-training.md}}

La privacy di rete è una scelta di instradamento, non un’identità completa. Scegli un percorso chiedendoti chi non dovrebbe poter collegare **origine**, **destinazione**, **contenuto** e **tempistiche**.

Per l’inventario normalizzato—`Pros`, `Cons`, `Procedure` dettagliata e `Detection` per ogni famiglia di percorsi di accesso—consulta il [Catalogo delle tecniche di accesso anonimo a Internet](anonymous-internet-access-techniques.md). Questa pagina approfondisce le opzioni comuni e implementabili.

## <span class="translation-source-anchor" id="what-each-observer-can-usually-see"></span>Cosa può vedere di solito ciascun osservatore

| Percorso | Rete locale / ISP | Intermediario | Destinazione | Limite principale | Velocità relativa |
|---|---|---|---|---|---|
| HTTPS diretto | Origine, metadati della destinazione, tempistiche/volume | L’hosting/CDN vede la connessione | Indirizzo IP di origine, dati del browser/app | Nessuna privacy dell’indirizzo IP di origine | Più veloce |
| VPN commerciale | Origine connessa alla VPN; di solito non vede i metadati della destinazione | La VPN vede l’origine e i metadati della destinazione | Indirizzo IP di uscita della VPN | Un unico provider diventa un punto di correlazione | Di solito veloce |
| VPN/VPS autogestita | Origine connessa al VPS | Log di host/account/pagamenti/control plane | IP di uscita del VPS | Facilmente riconducibile al server/account noleggiato | Di solito veloce |
| Tor Browser | La fonte si è connessa a Tor/bridge; tempi/volume | Ogni relay vede una parte limitata | Exit node di Tor, dati del browser | Più lento; rischi legati ad account/endpoint/correlazione | Moderate/slow |
| Tails/Whonix | Percorso Tor simile, con confini di instradamento più solidi | Stesse limitazioni di Tor | Exit node di Tor/dati dell'applicazione | Restano gli errori operativi e i rischi legati a host/hardware | Moderate/slow |
| Wi-Fi pubblico per gli ospiti + HTTPS | La struttura vede il dispositivo locale, i tempi e le destinazioni | L'ISP della struttura vede i metadati | IP pubblico della rete ospiti | Correlazione fisica/portale captive/dispositivo | Fast/variable |
| Hotspot cellulare | L'operatore vede l'abbonato, il dispositivo, la posizione e le destinazioni | VPN/Tor, se utilizzati | IP di uscita dell'operatore, della VPN o di Tor | L'abbonamento mobile e la posizione sono identificatori persistenti | Fast/variable |
| Mixnet | L’accesso vede l’uso della mixnet; tempi/volume | Più nodi di miscelazione | Gateway/egress | Ecosistema emergente; costi in latenza e larghezza di banda | Più lento |

HTTPS protegge i contenuti durante il trasferimento, ma non tutti i metadati. EFF osserva che dominio, orario e volume del traffico possono restare visibili agli intermediari anche quando percorsi delle pagine, credenziali e messaggi sono cifrati.<sup>[[1]](#references)</sup>

Una rete overlay cifrata non è automaticamente una rete anonima: i peer diretti di Yggdrasil possono vedere gli indirizzi IP reciproci.<sup>[[20]](#references)</sup> Il suo [inoltro nello spazio utente e trasporto SOCKS](../generic-hacking/tunneling-and-port-forwarding.md#yggdrasil-userspace-overlay-with-yggstack) sono opzioni di tunneling, non un livello di anonimato della sorgente.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="vpns-fast-privacy-with-concentrated-trust"></span>VPN: privacy rapida con fiducia concentrata

Una VPN è utile per nascondere i metadati di destinazione all’ISP di accesso, proteggere il primo hop su una rete non affidabile, presentare un indirizzo di uscita stabile per le attività o raggiungere una rete privata. **Non** rende anonimo un utente. Il provider VPN vede la connessione sorgente e può osservare i metadati di destinazione; account, cookie, GPS, impronte digitali e informazioni di pagamento restano visibili.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="provider-evaluation-checklist"></span>Lista di controllo per valutare i provider

1. **Proprietà e giurisdizione:** identifica la persona giuridica, la società madre, i paesi in cui opera, i subappaltatori dell’infrastruttura e le procedure legali applicabili.
2. **Dati raccolti:** distingui tra account/fatturazione, IP sorgente, orari delle connessioni, larghezza di banda, telemetria degli arresti anomali, query DNS e log delle destinazioni. «Nessun log di navigazione» non significa «nessun dato».
3. **Conservazione e cancellazione:** verifica le durate precise e se backup, sistemi antifrode e responsabili del trattamento seguono la stessa pianificazione.
4. **Prove:** preferisci audit pubblici che ne specifichino ambito, data, risultati e misure correttive; client riproducibili/open source; rapporti di trasparenza; e incidenti documentati.
5. **Protocollo e client:** WireGuard, OpenVPN o un altro protocollo verificato e mantenuto; aggiornamenti automatici; gestione di DNS e IPv6; kill switch; e test delle perdite per ogni piattaforma.
6. **Modello di business:** comprendi come viene finanziato un servizio gratuito o sovvenzionato. La sola presenza negli app store non dimostra che il servizio sia gestito in modo affidabile.
7. **Modalità di pagamento:** un metodo di pagamento alternativo può ridurre le informazioni di fatturazione comunicate alla VPN, ma non cancella l’IP sorgente osservato a ogni connessione.

### <span class="translation-source-anchor" id="configure-and-verify-a-vpn"></span>Configurare e verificare una VPN

1. Installa il client firmato del provider o dell’organizzazione dalla fonte ufficiale.
2. Seleziona il **tunnel completo** , a meno che non sia necessario escludere un percorso documentato. Il tunneling diviso crea possibilità di correlazione e percorsi di perdita dei dati.
3. Attiva la modalità fail-closed/sempre attiva e blocca il traffico durante la riconnessione.
4. Instrada il DNS attraverso il tunnel e verifica sia IPv4 sia IPv6. Disattiva un protocollo solo se non può essere instradato in sicurezza nel tunnel e se si accetta la perdita di funzionalità.
5. Verifica sospensione/riattivazione, cambio di rete, accesso al captive portal, arresto anomalo del tunnel e tethering tramite hotspot. L’NCSC avverte che, su alcune piattaforme, i dispositivi collegati in tethering potrebbero aggirare la VPN del telefono.<sup>[[2]](#references)</sup>
6. Usa un endpoint di test controllato dall’organizzazione per registrare gli indirizzi IPv4 e IPv6 osservati, il resolver DNS e i tempi di connessione. Non esporre un’attività sensibile a siti casuali di “test delle perdite”.
7. Ripeti il test dopo modifiche al client, al sistema operativo, alla rete o alle policy.

### <span class="translation-source-anchor" id="hostile-lan-routing-bypasses"></span>Aggiramenti del routing su LAN ostili

Una VPN può risultare visibilmente “connessa” mentre alcuni pacchetti la aggirano, perché il sistema operativo sceglie una route **prima** che la VPN cifri il pacchetto. TunnelCrack ha dimostrato due modi per sfruttare le eccezioni di routing comuni: **LocalNet** fa apparire una destinazione Internet come appartenente alla subnet connessa direttamente, mentre **ServerIP** falsifica la risoluzione del gateway VPN, così che un indirizzo di destinazione erediti l’eccezione per il traffico non cifrato necessaria al trasporto VPN. Si tratta di malfunzionamenti del client/del routing, non di vulnerabilità di WireGuard, OpenVPN, IPsec o TLS; i payload HTTPS restano cifrati end-to-end, ma l’osservatore locale può recuperare metadati su destinazione e tempi, nonché eventuali dati di protocolli in chiaro.<sup>[[18]](#references)</sup>

TunnelVision applica la stessa tecnica precedente alla cifratura tramite l’opzione DHCP 121. Un server DHCP malevolo o compromesso può installare una route classless più specifica della route predefinita della VPN, indirizzando l’interfaccia fisica verso un host o un intervallo arbitrario. Il canale di controllo della VPN può restare attivo; un kill switch attivato solo dalla disconnessione del tunnel potrebbe quindi non intervenire e un singolo controllo pubblico delle “perdite di IP” potrebbe non rilevare gli aggiramenti selettivi.<sup>[[19]](#references)</sup>

Un kill switch basato su filtro pacchetti che consenta sull’interfaccia fisica solo DHCP e il trasporto VPN autenticato dovrebbe rendere il comportamento fail-closed; tuttavia, l’iniezione mirata di route può ancora creare un canale laterale di negazione selettiva del servizio. Per carichi di lavoro Linux ad alto impatto, preferisci il più robusto [schema con namespace di rete e routing forzato](advanced-network-privacy-architectures.md#enforce-the-route-per-workload), in cui il namespace dell’applicazione non dispone di un’interfaccia fisica né di una route predefinita verso una rete non cifrata.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="owned-lab-verification"></span>Verifica in un laboratorio controllato

Verifica il client/la versione del sistema operativo esatti usando un AP, un server DHCP, un endpoint VPN e una destinazione di tua proprietà; le affermazioni generiche sui prodotti diventano rapidamente obsolete, perché le implementazioni del routing e dei filtri pacchetti variano a seconda della piattaforma. Acquisisci il traffico sull’endpoint stesso oltre che sul server di test: un sito che mostra l’IP di uscita non dimostra da solo che ogni destinazione passi attraverso il tunnel.<sup>[[18]](#references)[[19]](#references)</sup>

1. Connettiti alla VPN, annota l’indirizzo del server VPN e salva tutte le tabelle di routing IPv4/IPv6 e le regole di policy routing. Su Windows usa `route print`; su macOS usa `netstat -rn`; su Linux usa i comandi riportati di seguito.
2. Interroga la route selezionata per diversi indirizzi IP di destinazione di tua proprietà. Il next hop o l’interfaccia devono essere il tunnel, salvo l’endpoint di trasporto VPN documentato.
3. Per TunnelVision, rinnova il lease sulla rete DHCP controllata e installa una route con l’opzione 121 **solo per una destinazione di test di tua proprietà**. Il test è superato se il traffico continua a passare nel tunnel o viene bloccato, mai se viene inviato come traffico diretto alla destinazione sull’interfaccia fisica.
4. Per LocalNet, assegna al client una subnet di documentazione pubblica riservata ai test di laboratorio, ad esempio `203.0.113.0/24`, e collocaci la destinazione di test di tua proprietà. Verifica che abilitare l’accesso alla LAN non consenta alle destinazioni di classe Internet di aggirare il tunnel.
5. Per ServerIP, prima di connettere la VPN, configura il DNS controllato affinché risolva il nome host VPN di tua proprietà nell’indirizzo della destinazione di test di tua proprietà, mentre il gateway del laboratorio inoltra il trasporto VPN all’endpoint VPN reale di tua proprietà. Il client non deve escludere dal tunnel il traffico di applicazioni non correlate diretto all’indirizzo falsificato.
6. Ripeti il test sia con l’accesso alla rete locale abilitato, sia disabilitato, dopo riconnessione, sospensione/riattivazione, cambio di rete e arresto anomalo del processo VPN. Verifica separatamente IPv4, IPv6 e DNS.
7. Esamina l’acquisizione sull’interfaccia fisica. Dovrebbe contenere DHCP e pacchetti cifrati diretti al server VPN, non pacchetti indirizzati direttamente alla destinazione di test di tua proprietà. Verifica inoltre che un tentativo di aggiramento bloccato non possa ripiegare silenziosamente su un’altra connessione dopo le richieste di conferma dell’utente o il ripristino della connettività.

```bash
# Run route monitoring and capture in separate terminals.
TEST_IP=203.0.113.10 # replace with the owned test endpoint
ip -4 route show table all
ip -6 route show table all
ip route get "$TEST_IP"
ip monitor route
sudo tcpdump -ni any "host $TEST_IP"
```

## <span class="translation-source-anchor" id="tor-browser-stronger-web-unlinkability"></span>Tor Browser: maggiore unlinkability sul Web

Tor crea un circuito attraverso più relay, in modo che normalmente nessun singolo relay conosca sia la sorgente sia la destinazione. La destinazione vede un nodo di uscita Tor anziché l’IP dell’utente; normalmente, la rete locale vede una connessione Tor.<sup>[[3]](#references)</sup> Tor è progettato per applicazioni TCP a bassa latenza, quindi è più lento e non può garantire protezione contro un avversario in grado di correlare entrambe le estremità.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="safe-tor-browser-workflow"></span>Uso sicuro di Tor Browser

1. Scarica Tor Browser solo dal Tor Project o da un mirror ufficiale e, quando possibile, verifica la firma.
2. Usa **Tor Browser**, non un browser normale configurato per usare una porta SOCKS di Tor. I browser comuni possono divulgare richieste DNS/WebRTC e informazioni identificative.<sup>[[5]](#references)</sup>
3. Mantieni le dimensioni, i caratteri, le estensioni e le impostazioni di privacy predefiniti. Gli add-on aggiuntivi possono rendere il browser più riconoscibile.<sup>[[6]](#references)</sup>
4. Scegli il livello di sicurezza **Più sicuro** o **Massima sicurezza** se il conseguente malfunzionamento è accettabile.
5. Usa un bridge quando Tor è bloccato oppure quando l’uso dei normali IP dei relay renderebbe inaccettabile la visibilità sulla rete locale. I bridge rendono più difficile il riconoscimento immediato, ma non eliminano l’analisi del traffico.<sup>[[7]](#references)</sup>
6. Non accedere a un account identificabile, non fornire informazioni identificative e non aprire documenti attivi scaricati con un’applicazione esterna connessa alla rete.
7. Usa una sessione o un contesto separato per ogni identità. «Nuovo circuito» non equivale a cancellare l’identità del browser o dell’applicazione; usa **Nuova identità** oppure, se opportuno, riavvia l’ambiente isolato.
8. Preferisci HTTPS autenticato o un servizio onion autenticato. Un nodo di uscita Tor può osservare il traffico HTTP non crittografato.

### <span class="translation-source-anchor" id="tor-plus-vpn"></span>Tor e VPN

Combinarli non è automaticamente più sicuro. Una VPN prima di Tor può nascondere a un ISP le connessioni dirette ai relay Tor, mentre la VPN vede la sorgente; Tor prima di una VPN offre alla VPN una visione stabile dell’attività successiva a Tor e può ridurre l’insieme di anonimato. Una configurazione errata può causare fughe di dati. Il Tor Project raccomanda queste combinazioni solo per modelli di minaccia avanzati e definiti esplicitamente.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="public-and-guest-wi-fi"></span>Wi-Fi pubbliche e reti ospiti

Con il moderno HTTPS, di solito i vicini che monitorano passivamente la rete non possono leggere i contenuti web crittografati correttamente, ma una rete Wi-Fi ospiti non garantisce l’anonimato. Il gestore del locale può registrare gli orari di connessione, gli identificativi dei dispositivi, i dati del portale captive, le destinazioni e i dettagli DHCP; telecamere, acquisti, spostamenti e osservazione diretta possono identificare l’utente. Anche un hotspot fasullo con un nome simile può acquisire le credenziali del portale o manipolare il traffico non crittografato.<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="lawful-guest-network-workflow"></span>Uso legittimo di una rete ospiti

1. Usa solo una rete messa a disposizione degli ospiti o una rete per cui il proprietario ha concesso un’autorizzazione esplicita. Chiedi al personale il nome SSID esatto e la procedura per il portale.
2. Aggiorna il dispositivo e il router da viaggio prima di arrivare. Disattiva la condivisione di file e stampanti, il rilevamento dei dispositivi in ingresso, la connessione automatica e la ricerca delle reti memorizzate.
3. Attiva l’indirizzo Wi-Fi privato e randomizzato del sistema operativo. I sistemi Apple attuali possono usare indirizzi a rotazione sulle reti aperte o debolmente protette; la randomizzazione sui moderni dispositivi Android è in genere persistente per ogni SSID. Questo riduce un solo identificativo locale.<sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>
4. Preferisci un router da viaggio controllato dall’organizzazione o un dispositivo ponte a basso livello di fiducia tra una workstation privilegiata e la rete ospiti. In questo modo le regole del firewall e della VPN sono centralizzate, ma il router resta visibile al gestore del locale.<sup>[[12]](#references)</sup>
5. Completa il captive portal solo tramite il dispositivo/browser designato a basso livello di fiducia. Non inserire mai credenziali personali o riutilizzate in un contesto che si presume anonimo. Chiudi il browser del portale una volta stabilita la connessione.
6. Avvia una VPN full tunnel o Tor prima di svolgere attività sensibili e verifica che, in caso di errore, il traffico venga bloccato.
7. Dimentica la rete dopo l'uso e consulta le norme del portale relative all'account e alla conservazione dei dati.

{% hint style="danger" %}
Violare la rete Wi-Fi di un vicino, aggirare un portale, usare credenziali ospiti sottratte, clonare l'accesso di un altro ospite o nascondere un Raspberry Pi in un bar sono attività non autorizzate, non tecniche di tutela della privacy. Le alternative sicure sono una rete ospiti legittima, un sito approvato dal cliente oppure un nodo di consegna documentato, installato e recuperato con il consenso scritto del proprietario dell'immobile.
{% endhint %}

## <span class="translation-source-anchor" id="travel-routers"></span>Router da viaggio

Un router da viaggio può isolare una workstation dalle trasmissioni locali ostili, applicare un firewall, fornire un SSID interno uniforme e riconnettere automaticamente una VPN. **Non** garantisce l'anonimato: la rete a monte vede la sua identità radio e i tempi del traffico, mentre il provider VPN vede la sorgente del tunnel.

- Usa il firmware supportato di OpenWrt o del produttore e rimuovi i servizi non utilizzati.
- Amministralo tramite Ethernet o un SSID di gestione dedicato, con una password univoca.
- Disattiva l'amministrazione dal lato WAN, UPnP, WPS, la condivisione di file e il traffico in ingresso non richiesto.
- Usa un MAC WAN casuale/privato solo se supportato e consentito.
- Applica sul router le regole VPN, incluse quelle per DNS e IPv6, e blocca il traffico in uscita se il tunnel non funziona.
- Non dare per scontato che l'hotspot di un telefono instradi attraverso la VPN del telefono i dispositivi collegati in tethering: verifica.

## <span class="translation-source-anchor" id="cellular-sims-and-esims"></span>Reti cellulari, SIM ed eSIM

La rete cellulare è comoda, ma non anonima. Gli operatori conservano identificativi dell'abbonato e del dispositivo, oltre ai dati sulla posizione ricavati dalla connessione alla rete; un'eSIM è comunque un abbonamento mobile. Il prepagato non significa necessariamente non registrato: i requisiti variano da un paese all'altro e cambiano.<sup>[[13]](#references)</sup>

Operationally:

- Usa un dispositivo separato e supportato per ridurre l'esposizione dei dati personali, non per fingere di essere un abbonato inesistente.
- Se il modello di minaccia considera la co-localizzazione, non portare sempre con te un dispositivo «separato» insieme al telefono personale.
- Disattiva rete cellulare, Wi-Fi, Bluetooth e accesso alla posizione quando non servono; spegnere il dispositivo crea una barriera radio più efficace dei controlli nell'interfaccia.
- Instrada il traffico sensibile attraverso il percorso VPN/Tor approvato, tenendo presente che l'operatore conosce comunque l'abbonamento, la posizione del dispositivo e l'endpoint del tunnel.
- Verifica le norme vigenti su registrazione e conservazione dei dati presso l'autorità nazionale di regolamentazione o un legale locale; non fare affidamento su elenchi online dei «paesi con SIM anonime».

## <span class="translation-source-anchor" id="dns-and-tls-metadata"></span>Metadati DNS e TLS

- **DoH/DoT/DoQ** cifrano il DNS tra il client e il resolver, impedendone la semplice lettura o modifica a livello locale, ma il resolver continua a vedere le query e gli identificativi del trasporto. Spostano la fiducia, ma non garantiscono l'anonimato.<sup>[[14]](#references)</sup>
- **ODoH** aggiunge un proxy, così che il resolver non debba conoscere l'IP del client, supponendo che proxy e server di destinazione non colludano. L'analisi del traffico è esplicitamente esclusa dall'ambito.<sup>[[15]](#references)</sup>
- **TLS Encrypted Client Hello (ECH)** può proteggere il nome interno del server durante un handshake TLS, se il client, il DNS e il server lo supportano. L'IP di destinazione, i tempi, il volume e l'endpoint restano visibili.<sup>[[16]](#references)</sup>
- Con una VPN o un ambiente Tor configurati correttamente, il DNS dovrebbe seguire il percorso supportato da quell'ambiente. Aggiungere un resolver separato può introdurre un nuovo osservatore o una nuova impronta digitale.

### <span class="translation-source-anchor" id="encrypted-dnsech-verification-workflow"></span>Procedura di verifica di DNS crittografato/ECH

1. Stabilisci se il DNS è gestito dall'ambiente VPN/Tor, dal sistema operativo o dall'applicazione. Configuralo in **un solo** livello previsto, invece di sovrapporre resolver non correlati.
2. Scegli un resolver in base alla sua informativa sulla privacy e sulla conservazione dei dati, e abilita la modalità crittografata rigorosa quando la piattaforma la supporta. Il fallback opportunistico può tornare silenziosamente al testo in chiaro.
3. Interroga un sottodominio univoco in una zona di test autorevole che controlli; verifica che il log autorevole rilevi il resolver ricorsivo previsto.
4. Cattura, con autorizzazione, solo il traffico del dispositivo di test. Verifica che la rete di accesso non possa leggere il DNS in chiaro, tenendo presente che può vedere l'endpoint del resolver/tunnel crittografato.
5. Prova un resolver crittografato bloccato o irraggiungibile. La condizione di successo è il comportamento scelto di interruzione in caso di errore o il fallback documentato, non una query in chiaro accidentale.
6. Per ECH, usa un host controllato con ECH abilitato ed esamina la diagnostica del client/server per verificare che il ClientHello **interno** sia stato accettato. La semplice presenza di un record HTTPS non dimostra che ECH abbia funzionato.
7. Ripeti dopo cambiamenti di rete, portali captive, aggiornamenti del browser e riconnessioni VPN. Registra quale componente gestisce DNS/ECH, affinché gli amministratori successivi non creino un bypass.

## <span class="translation-source-anchor" id="mixnets"></span>Mixnet

Le mixnet come Nym o Katzenpost aggiungono pacchetti di dimensione fissa, ritardi, riordinamento e traffico di copertura per contrastare la correlazione temporale. Queste caratteristiche comportano costi in termini di latenza e larghezza di banda, e le prove indipendenti su scala di distribuzione sono limitate. Considera le attuali mixnet per utenti finali come **opzioni emergenti e ad alta latenza**, non come sostituti più veloci o garantiti di Tor/VPN.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="evaluation-workflow"></span>Procedura di valutazione

1. Individua un client mantenuto e l'applicazione esatta supportata; non forzare traffico arbitrario del browser o del sistema attraverso un proxy non documentato.
2. Leggi il modello di minaccia aggiornato per le ipotesi relative a nodo di ingresso, nodi mix, gateway, destinazione e collusione.
3. Installa dal sito ufficiale firmato in un compartimento di test separato e usa solo un endpoint innocuo di tua proprietà.
4. Misura la latenza di consegna, i limiti di dimensione dei messaggi, l'affidabilità, le ritrasmissioni e cosa accade quando il gateway non è disponibile.
5. Esamina il traffico locale e l'endpoint di tua proprietà per confermare il percorso e la sorgente previsti. Verifica se le risposte adottano lo stesso modello di privacy.
6. Verifica l'arresto e i guasti: l'applicazione non deve passare silenziosamente all'accesso diretto a Internet.
7. Non disattivare il traffico di copertura, ridurre i ritardi o scegliere percorsi fissi insoliti solo per aumentare la velocità; queste modifiche possono invalidare il modello di anonimato dichiarato.
8. Consideralo sperimentale finché la specifica distribuzione, l'analisi indipendente e l'affidabilità operativa non siano adeguate al livello di conseguenze.

## <span class="translation-source-anchor" id="network-preflight-checklist"></span>Checklist preliminare di rete

- [ ] L'autorizzazione copre la rete di accesso, l'obiettivo, le date e l'infrastruttura di origine.
- [ ] L’endpoint non contiene identità non correlate né sessioni di sincronizzazione attive.
- [ ] IPv4, IPv6, DNS e comportamento alla riconnessione corrispondono al piano.
- [ ] L’iniezione controllata di route DHCP/sottorete locale non può spostare il traffico di test sull’interfaccia fisica.
- [ ] La destinazione vede solo l’uscita prevista.
- [ ] Il comportamento dei captive portal e degli hotspot è stato testato senza traffico sensibile.
- [ ] La condivisione/individuazione locale e la connessione automatica alle reti sono disabilitate.
- [ ] La tabella degli osservatori e il rischio residuo di correlazione del traffico sono stati accettati.
- [ ] Le politiche del provider, la conservazione dei dati e i contatti di emergenza sono aggiornati.

Per i relay a conoscenza frazionata, i carichi di lavoro con instradamento forzato, i trasporti pluggable, i servizi onion, I2P e i browser remoti usa e getta, continua con [Architetture avanzate per la privacy di rete](advanced-network-privacy-architectures.md).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [EFF — Come scegliere la VPN giusta per te](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [UK NCSC — Indicazioni sulla sicurezza dei dispositivi: reti private virtuali](https://www.ncsc.gov.uk/collection/device-security-guidance/infrastructure/virtual-private-networks)
- [3] [Tor Project — Le protezioni della privacy e dell’anonimato offerte da Tor](https://support.torproject.org/about-tor/introduction/protections/)
- [4] [Specifiche Tor — Breve introduzione a Tor](https://spec.torproject.org/intro/)
- [5] [Tor Project — Usare Tor con altri browser](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/)
- [6] [Tor Project — Plugin e componenti aggiuntivi in Tor Browser](https://support.torproject.org/tor-browser/features/plugins/)
- [7] [Tor Project — Sbloccare Tor](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [8] [Tor Project — Usare Tor Browser con una VPN](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [9] [Consigli per i consumatori della FTC — Le reti Wi-Fi pubbliche sono sicure?](https://consumer.ftc.gov/articles/are-public-wi-fi-networks-safe-what-you-need-know)
- [10] [Sicurezza delle piattaforme Apple — Privacy Wi-Fi con i dispositivi Apple](https://support.apple.com/guide/security/wi-fi-privacy-with-apple-devices-sec31e483abf/web)
- [11] [Android Open Source Project — Implementare la randomizzazione MAC](https://source.android.com/docs/core/connect/wifi-mac-randomization)
- [12] [UK NCSC — Principi per workstation sicure con accesso privilegiato](https://www.ncsc.gov.uk/files/ncsc-principles-for-secure-privileged-access-workstations--paws-.pdf)
- [13] [GSMA — Registrazione obbligatoria delle SIM: prospettive politiche e normative](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [RFC 8932 — Raccomandazioni per gli operatori di servizi di privacy DNS](https://www.rfc-editor.org/rfc/rfc8932.html)
- [15] [RFC 9230 — DNS su HTTPS oblivious](https://www.rfc-editor.org/rfc/rfc9230.html)
- [16] [RFC 9849 — ClientHello TLS crittografato](https://www.rfc-editor.org/rfc/rfc9849.html)
- [17] [Katzenpost — Modello delle minacce](https://katzenpost.network/docs/threat_model/)
- [18] [Xue et al. — Bypassare i tunnel: divulgazione del traffico dei client VPN mediante l'abuso delle tabelle di routing](https://www.usenix.org/system/files/usenixsecurity23-xue.pdf)
- [19] [Leviathan Security — TunnelVision: come gli aggressori possono smascherare le VPN basate sul routing causando una perdita totale di dati VPN](https://www.leviathansecurity.com/blog/tunnelvision)
- [20] [FAQ di Yggdrasil: Yggdrasil è anonimo?](https://yggdrasil-network.github.io/faq.html#is-yggdrasil-anonymous)
- [21] [README di Yggstack](https://github.com/yggdrasil-network/yggstack)
{{#include ../banners/hacktricks-training.md}}
