# <span class="translation-source-anchor" id="covert-physical-and-wireless-access"></span>Accesso fisico e wireless occulto

{{#include ../banners/hacktricks-training.md}}

Per un’implementazione dettagliata e approvata dal proprietario, che copra rendez-vous in uscita, ripristino di alimentazione/uplink, segreti minimi conservati sul dispositivo, test di acquisizione e monitoraggio di possibili rilevamenti, consulta [Nodi sul campo autorizzati e resilienti all’acquisizione](capture-resilient-authorized-field-nodes.md).

Cambiare il percorso di rete può anche modificare l’origine fisica apparente. Un attore sofisticato può usare un sistema compromesso nelle vicinanze, un dispositivo nascosto, un accesso pubblico, un collegamento cellulare di backhaul o un ricevitore satellitare, facendo sì che i log del bersaglio rimandino a un luogo diverso da quello dell’operatore. Nessuna di queste opzioni elimina le prove fisiche, radio o del provider: sposta l’attribuzione in dataset diversi.

## <span class="translation-source-anchor" id="technique-matrix"></span>Matrice delle tecniche

| Tecnica | Origine apparente | Condizione necessaria | Prove di grande valore |
|---|---|---|---|
| Pivot wireless nelle vicinanze | un’attività commerciale o un’abitazione accanto al bersaglio | host compromesso con doppia connessione e accesso al Wi-Fi del bersaglio | log degli endpoint dell’host vicino, associazione RF e RADIUS/DHCP del bersaglio |
| Rete pubblica/ospiti | NAT della struttura o uscita del tunnel | accesso legale o aggiramento dei controlli di accesso | portale captive, DHCP, associazione all’AP, videosorveglianza e registrazioni di pagamento/localizzazione |
| Dispositivo occulto lasciato sul posto | indirizzo cablato, Wi-Fi o cellulare del bersaglio o delle vicinanze | collocazione fisica o consegna | telemetria della porta dello switch/USB, RF, inventario, alimentazione e tunnel in uscita |
| Router cellulare/eSIM | NAT dell’operatore o APN dedicato | modem/SIM/subscription | IMEI/IMSI/eSIM, settore cellulare, account dell’operatore e orari del traffico |
| Abuso del collegamento satellitare | indirizzo dell’abbonato nell’area di copertura del fascio | vulnerabilità specifica del protocollo e del servizio | localizzazione RF, flusso uplink, RTT/routing impossibili e registri del provider |

## <span class="translation-source-anchor" id="nearest-neighbor-attack"></span>Attacco del vicino più prossimo

Volexity ha documentato un’operazione del 2022 di APT28/GRU in cui l’autore della minaccia si trovava a distanza dal suo obiettivo finale. Ha effettuato un attacco password spraying al servizio pubblico dell’obiettivo per ottenere credenziali valide, ma l’autenticazione a più fattori (MFA) impediva l’accesso diretto da Internet. La rete Wi-Fi aziendale dell’obiettivo accettava quelle credenziali senza MFA. L’autore della minaccia ha compromesso organizzazioni fisicamente vicine all’obiettivo, ha individuato un sistema connesso a due reti e dotato di connettività wireless, quindi lo ha usato per autenticarsi alla rete Wi-Fi dell’obiettivo. Volexity ha chiamato questa tecnica **attacco del vicino più prossimo**.<sup>[[1]](#references)</sup>

```text
remote operator
      |
compromised organization C
      |
compromised organization B -- Wi-Fi radio --> target organization A
                                               |
                                        internal service
```

La novità sta nella combinazione degli elementi. Nessun operatore si reca presso l’obiettivo e l’MFA del servizio esposto a Internet continua a funzionare. Il vicino compromesso fornisce la prossimità fisica; la credenziale rubata dell’obiettivo fornisce l’accesso logico; il Wi-Fi dell’obiettivo diventa il percorso che attraversa il confine.

### <span class="translation-source-anchor" id="preconditions-and-visibility"></span>Prerequisiti e visibilità

- Un sistema nelle vicinanze deve poter essere controllato da remoto e disporre di una radio compatibile o dell’accesso a un altro punto d’appoggio nelle vicinanze.
- L’SSID dell’obiettivo deve essere raggiungibile da quel sistema e l’accesso Wi-Fi deve accettare credenziali/certificati/stati del dispositivo riutilizzabili.
- Spesso il punto d’appoggio necessita di due connessioni simultanee: una verso l’operatore e una nella WLAN dell’obiettivo.
- L’obiettivo potrebbe rilevare un nuovo MAC della stazione e un nome utente valido, ma nessun certificato di dispositivo gestito, stato di conformità, cronologia o ingresso previsto nell’edificio corrispondente.
- I registri degli endpoint vicini potrebbero mostrare scansioni wireless, nuovi profili, modifiche alle interfacce, attività di tunneling e controllo remoto.

### <span class="translation-source-anchor" id="detection-and-prevention"></span>Rilevamento e prevenzione

1. Richiedere EAP-TLS basato su certificato e la conformità di un dispositivo gestito per il Wi-Fi aziendale; non considerare sufficiente una password che non ha superato l’MFA su Internet solo perché viene presentata via radio.
2. Correlare l’autenticazione RADIUS con l’identità MDM/NAC, l’associazione storica stazione/dispositivo, la posizione dell’AP, gli eventi di accesso fisico e le sessioni simultanee.
3. Generare un avviso quando un account si associa per la prima volta, da un’area insolita ai margini di un AP, senza un certificato di dispositivo gestito o mentre la stessa identità è attiva altrove.
4. Monitorare gli endpoint in grado di collegare interfacce. Su Windows, Linux e appliance di rete, verificare la presenza di profili WLAN inattesi, configurazioni di inoltro/NAT, adattatori virtuali e tunnel persistenti.
5. Ridurre la propagazione non necessaria del segnale con un posizionamento ragionato degli AP e una pianificazione della potenza. È una misura di supporto, non un metodo di autenticazione.
6. Coordinare la risposta agli incidenti con gli inquilini vicini: la sorgente radio finale potrebbe essere essa stessa una vittima.

Il [laboratorio controllato da due organizzazioni](authorized-adversary-emulation-labs.md#lab-4-nearest-neighbor-wireless-pivot) riproduce questi fenomeni osservabili senza attaccare un vicino.

### <span class="translation-source-anchor" id="validate-a-windows-pivot-path"></span>Convalidare un percorso di pivot tramite Windows

Un host Windows con due schede di rete non fa automaticamente da bridge tra le interfacce. Per prima cosa, censire gli adattatori, le route e lo stato della WLAN; quindi connettersi solo tramite un profilo approvato. L'argomento `name` di `netsh wlan connect` identifica un profilo installato, non un SSID e una password arbitrari. Confrontare la tabella di routing prima e dopo la connessione, in modo che una nuova route predefinita non interrompa il percorso di controllo né invalidi il risultato. Procedere con i [controlli post-connessione](../generic-methodologies-and-resources/pentesting-wifi/wifi-post-association-and-client-isolation-attacks.md) solo dopo aver confermato l'interfaccia e la route previste.<sup>[[1]](#references)[[6]](#references)</sup>

```powershell
Get-NetAdapter -Physical | Sort-Object Status -Descending
Get-NetIPConfiguration
Get-NetRoute -AddressFamily IPv4 | Sort-Object InterfaceIndex,RouteMetric

netsh wlan show interfaces
netsh wlan show networks mode=bssid
netsh wlan show profiles

# Connect only with an approved profile already installed on the endpoint.
netsh wlan connect name="<approved-profile>" interface="Wi-Fi"
Get-NetConnectionProfile
```

L'artefatto dell'incidente pubblicato da Volexity mostra un'altra distinzione utile. Il codice C# incorporato apre l'API WLAN, enumera le interfacce, legge da disco il codice XML EAP e chiama `WlanSetProfileEapXmlUserData` per un profilo specifico sulla prima interfaccia wireless. L'API imposta le credenziali utente EAP in un profilo 802.1X esistente, ma il componente pubblicato non contiene né `WlanConnect` né la logica di individuazione descritta nel rapporto. Considerarlo come un provisioning del profilo, non come un connettore completo, e ispezionare il profilo risultante nell'ambito della [valutazione del client e del supplicant](../generic-methodologies-and-resources/pentesting-wifi/wifi-client-and-supplicant-assessment.md).<sup>[[5]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="public-venues-and-third-party-wi-fi"></span>Luoghi pubblici e Wi-Fi di terze parti

L'uso del Wi-Fi di bar, hotel, aeroporti o reti comunali cambia l'indirizzo IP mostrato al destinatario. Non garantisce l'anonimato. Il locale o il suo provider potrebbe conservare i dati di associazione all'AP, l'indirizzo MAC del dispositivo, la concessione DHCP, l'account del portale captive, la verifica via SMS o e-mail e i log del traffico. I registri di accesso fisico, videosorveglianza, acquisti, localizzazione mobile e viaggi possono collegare l'evento digitale a una persona.

Un attore potrebbe cercare di ridurre una delle tracce usando indirizzi MAC randomizzati, un dispositivo separato, contanti o un tunnel. La correlazione tra livelli resta possibile tramite l'orario di arrivo, la frequentazione ripetuta dello stesso luogo, le impronte radio, il comportamento sul portale, la tempistica del traffico, le riprese delle telecamere e il provider del tunnel. Una VPN sposta inoltre la destinazione dai log del locale a quelli della VPN; non cancella il fatto che il dispositivo fosse presente, noto al locale.

Chi gestisce l'accesso pubblico dovrebbe isolare i client, bloccare il traffico laterale, usare WPA2/3-Enterprise o chiavi per dispositivo ove possibile, conservare log DHCP/RADIUS e di sicurezza in misura proporzionata, proteggere i portali captive e pubblicare una procedura per gestire gli abusi. I red team dovrebbero usare un locale simile solo se i suoi termini e l'incarico lo consentono; aggirare un portale, sottrarre l'accesso o prendere di mira altri ospiti non è una scorciatoia autorizzata per i test.

## <span class="translation-source-anchor" id="covert-drop-devices-and-warshipping"></span>Dispositivi di drop occulti e warshipping

Un dispositivo di drop è un piccolo sistema collocato in un sito o consegnatovi, quindi controllato tramite Ethernet, Wi-Fi o rete cellulare in uscita. Il «warshipping» confeziona il dispositivo in modo che una normale consegna lo porti all'interno del perimetro radio. L’hardware possibile spazia da un computer a scheda singola a un caricabatterie modificato, una periferica USB, un dispositivo di rete o un modem alimentato a batteria.

Architettura operativa:

```text
operator -> controlled rendezvous <- outbound encrypted tunnel <- drop
                                                        |
                                             scoped local interface
```

Il dispositivo può fornire un punto d’accesso remoto, effettuare misurazioni wireless, simulare una periferica per un’esercitazione autorizzata o inoltrare il traffico. La sua origine apparente è locale, ma lascia tracce fisiche: numeri di serie, confezioni, impronte, telecamere, registri di accesso, consumo energetico, descrittori USB, negoziazione della porta dello switch, impronte DHCP, comportamento dell’OUI MAC e della randomizzazione, emissioni RF e connessioni ricorrenti di rendez-vous.

### <span class="translation-source-anchor" id="defensive-controls"></span>Controlli difensivi

- Mantenere procedure di ricezione e inventario degli asset; ispezionare dispositivi elettronici imprevisti e pacchi indirizzati a personale inesistente.
- Usare 802.1X/NAC per gli accessi cablati e wireless, disabilitare le porte inutilizzate e collocare i dispositivi sconosciuti in una VLAN di remediation con accesso limitato.
- Generare avvisi per nuove impronte DHCP, MAC amministrati localmente che persistono, nuovi dispositivi di rete/HID USB, Wi-Fi Direct/Bluetooth non autorizzati e tunnel in uscita di lunga durata.
- Definire una baseline per il comportamento delle porte dello switch, dell’alimentazione PoE, del DNS e del TLS. Un host minuscolo privo di una registrazione nell’inventario che effettua periodicamente connessioni cifrate è un segnale più significativo del solo «OUI Raspberry Pi».
- Durante un’esercitazione, inventariare, etichettare, definire l’ambito, cifrare, predisporre un kill switch remoto, fissare una scadenza per il recupero e assicurarsi che la perdita del dispositivo non possa esporre credenziali riutilizzabili.

## <span class="translation-source-anchor" id="cellular-and-esim-backhaul"></span>Backhaul cellulare ed eSIM

Un modem cellulare evita il gateway Internet del bersaglio e può mantenere raggiungibile un dispositivo di accesso dietro il NAT dell’operatore tramite una connessione in uscita di rendez-vous. Gli indirizzi mobili possono cambiare o essere condivisi; l’operatore cellulare conserva comunque prove solide relative all’abbonato e alla rete: identità della SIM/eSIM, IMSI, IMEI del dispositivo, indirizzi/porte assegnati, orari delle celle/settori, dati dell’account e dei pagamenti e registrazioni del roaming.

Dal punto di vista dell’azienda, rilevare modem imprevisti e hotspot personali tramite scansioni wireless/RF, inventario USB/PCI degli endpoint, restrizioni MDM, monitoraggio degli SSID non autorizzati e ispezioni fisiche. Un dispositivo di accesso che usa la rete cellulare per il controllo può comunque essere individuato dal comportamento Ethernet/Wi-Fi locale e dalle emissioni radio.

Per le esercitazioni autorizzate, l’organizzazione dovrebbe essere intestataria dell’abbonamento e proprietaria del modem, registrare gli identificativi insieme al controller e verificare che i termini dell’operatore/fornitore consentano il traffico. Un’etichetta prepagata o un acquisto in criptovaluta non cancella i registri delle celle, dei dispositivi o dei punti vendita.

## <span class="translation-source-anchor" id="mac-randomization-and-device-fingerprinting"></span>Randomizzazione MAC e fingerprinting dei dispositivi

I sistemi moderni possono usare un MAC casuale amministrato localmente per ogni rete. Ciò riduce il tracciamento passivo a lungo termine tramite un MAC di fabbrica stabile, ma non nasconde:

- la tempistica delle richieste di probe e delle associazioni, né l’insieme delle funzionalità di rete richieste;
- gli elementi informativi 802.11, le velocità supportate e il comportamento specifico del produttore;
- le opzioni DHCP/il nome host, gli identificativi IPv6 e l’impronta del browser nel captive portal;
- l’identità o il certificato 802.1X autenticati;
- gli account di livello superiore, i tunnel e il modello di traffico; oppure
- l’osservazione fisica.

I difensori non dovrebbero usare elenchi di autorizzazione MAC come metodo di autenticazione. Associare l’identità radio al certificato e al livello di sicurezza del dispositivo, e considerare normali i cambiamenti degli indirizzi MAC, salvo anomalie in altri elementi del contesto.

## <span class="translation-source-anchor" id="satellite-link-hijacking"></span>Dirottamento del collegamento satellitare

Kaspersky ha documentato l’uso da parte di Turla delle vulnerabilità delle vecchie connessioni Internet satellitari DVB-S unidirezionali. Nel modello descritto, un abbonato remoto legittimo inviava le richieste in uscita tramite un collegamento terrestre, ma riceveva i dati in downstream tramite una trasmissione satellitare non crittografata su vasta area. Un attore all’interno dell’area coperta dal satellite poteva osservare il collegamento in downstream, scegliere l’indirizzo IP di un abbonato attivo e fare in modo che le risposte C2 fossero indirizzate a quell’IP. Sia l’abbonato legittimo sia l’attore ricevevano la trasmissione; l’attore estraeva il traffico per la porta selezionata, mentre l’abbonato legittimo scartava i pacchetti non richiesti. L’operatore C2 sembrava quindi usare un indirizzo del provider satellitare in un’altra area geografica.<sup>[[2]](#references)</sup>

```text
actor uplink request -> C2 server -> Internet -> satellite gateway
                                           satellite broadcast
                                  +--------------+-------------+
                                  |                            |
                         legitimate subscriber          actor receiver
```

Questo metodo era specifico per protocollo/servizio, limitato dalla banda disponibile e non equivaleva a compromettere un moderno terminale satellitare bidirezionale crittografato. Inoltre, non nascondeva il percorso delle richieste in uscita dell’attore a un osservatore sufficientemente capace. Tra le opportunità di rilevamento vi sono l’instradamento asimmetrico/impossibile, il traffico diretto a un abbonato che non ha avviato la connessione, porte di destinazione insolite, la telemetria del provider, indagini sulla posizione del ricevitore e sulle emissioni RF e la configurazione del malware. Usate questo caso per mettere in discussione l’ipotesi che la geolocalizzazione di un IP C2 identifichi la posizione del suo operatore, non come ricetta per realizzare un attacco.

## <span class="translation-source-anchor" id="physical-to-digital-correlation-worksheet"></span>Scheda di correlazione tra mondo fisico e digitale

Quando una fonte apparentemente locale desta sospetti, create un’unica cronologia:

1. sincronizzate gli orologi di AP, RADIUS, DHCP, DNS, proxy, VPN, EDR, switch e sistemi di controllo degli accessi fisici;
2. individuate la prima associazione radio o l’attivazione del collegamento, non soltanto il primo avviso;
3. associate la stazione al certificato, al livello di sicurezza del dispositivo, all’impronta DHCP e alla posizione dello switch/AP;
4. cercate attività simultanee di controllo remoto/tunneling sui sistemi nelle vicinanze;
5. esaminate consegne, visitatori, eccezioni nell’inventario, filmati delle telecamere e risultati delle indagini RF nel rispetto delle norme e delle leggi applicabili;
6. conservate il dispositivo sospetto e lo stato volatile della rete; non riavviate alla cieca;
7. stabilite se la fonte apparente sia un’infrastruttura controllata dall’attore o un’altra vittima.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Volexity — L’attacco del vicino più prossimo: come un APT russo ha sfruttato le reti Wi-Fi nelle vicinanze](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [2] [Kaspersky Securelist — Turla satellitare: comando e controllo APT nel cielo](https://securelist.com/satellite-turla-apt-command-and-control-in-the-sky/72081/)
- [3] [MITRE ATT&CK — Aggiunta di hardware (T1200)](https://attack.mitre.org/techniques/T1200/)
- [4] [NIST SP 800-153 — Linee guida per la protezione delle reti locali wireless](https://csrc.nist.gov/pubs/sp/800/153/final)
- [5] [Volexity — codice del profilo WLAN PowerShell/C# redatto](https://github.com/volexity/threat-intel/blob/main/2024/2024-11-22%20GruesomeLarch/wifi_ps1_redacted.cs)
- [6] [Microsoft — netsh wlan](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-wlan)
- [7] [Microsoft — funzione WlanSetProfileEapXmlUserData](https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/nf-wlanapi-wlansetprofileeapxmluserdata)
{{#include ../banners/hacktricks-training.md}}
