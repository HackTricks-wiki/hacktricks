# <span class="translation-source-anchor" id="delivery-receipt-side-channel-attacks-in-e2ee-messengers"></span>Attacchi side-channel tramite ricevute di consegna nei messagger E2EE

{{#include ../banners/hacktricks-training.md}}

Le ricevute di consegna sono indispensabili nei moderni messagger con crittografia end-to-end (E2EE), perché i client devono sapere quando un testo cifrato è stato decifrato, così da poter eliminare lo stato del ratchet e le chiavi effimere. Il server inoltra blob opachi, quindi le conferme dei dispositivi (doppie spunte) vengono inviate dal destinatario dopo la corretta decifratura. Misurare il tempo di andata e ritorno (RTT) tra un'azione attivata dall'attaccante e la relativa ricevuta di consegna rivela un canale temporale ad alta risoluzione, che espone lo stato del dispositivo e la presenza online e può essere sfruttato per un DoS furtivo. Le configurazioni multi-dispositivo con «client-fanout» amplificano la fuga di informazioni, perché ogni dispositivo registrato decifra la sonda e invia la propria ricevuta.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="delivery-receipt-sources-vs-user-visible-signals"></span>Fonti delle ricevute di consegna e segnali visibili all'utente

Scegli tipi di messaggio che generano sempre una ricevuta di consegna, ma non producono elementi visibili nell'interfaccia della vittima. La tabella seguente riassume i comportamenti confermati empiricamente:<sup>[[1]](#references)</sup>

| Messaggero | Azione | Ricevuta di consegna | Notifica alla vittima | Note |
|-----------|--------|------------------|---------------------|-------|
| **WhatsApp** | Messaggio di testo | ● | ● | Sempre visibile → utile solo per inizializzare lo stato. |
| | Reazione | ● | ◐ (solo se si reagisce a un messaggio della vittima) | Le reazioni ai propri messaggi e le rimozioni non producono notifiche. |
| | Modifica | ● | Notifica push silenziosa, dipendente dalla piattaforma | Finestra di modifica ≈20 min; la conferma viene comunque inviata dopo la scadenza. |
| | Elimina per tutti | ● | ○ | L'interfaccia consente circa 60 h, ma i pacchetti inviati successivamente vengono comunque confermati. |
| **Signal** | Messaggio di testo | ● | ● | Stesse limitazioni di WhatsApp. |
| | Reazione | ● | ◐ | Le autoreazioni sono invisibili alla vittima. |
| | Edit/Delete | ● | ○ | Il server applica una finestra di ~48 h e consente fino a 10 modifiche, ma conferma comunque i pacchetti tardivi. |
| **Threema** | Messaggio di testo | ● | ● | Le conferme dei dispositivi multipli vengono aggregate, quindi per ogni sonda diventa visibile un solo RTT. |

Legenda: ● = sempre, ◐ = condizionale, ○ = mai. Il comportamento dell’interfaccia dipendente dalla piattaforma è indicato nel testo. Se necessario, disattiva le conferme di lettura, ma quelle di consegna non possono essere disattivate in WhatsApp o Signal.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attacker-goals-and-models"></span>Obiettivi e modelli dell’attaccante

* **G1 – Fingerprinting del dispositivo:** Conta quante conferme arrivano per ogni sonda, raggruppa gli RTT per dedurre il sistema operativo o il client (Android, iOS o desktop) e osserva le transizioni online/offline.
* **G2 – Monitoraggio comportamentale:** Considera la sequenza di RTT ad alta frequenza (≈1 Hz è stabile) come una serie temporale e deduci se lo schermo è acceso o spento, se l’app è in primo piano o in background, gli orari degli spostamenti o di lavoro e così via.
* **G3 – Esaurimento delle risorse:** Mantieni attive le radio e le CPU di ogni dispositivo della vittima inviando sonde silenziose senza fine, consumando batteria e dati e peggiorando la qualità delle videochiamate.<sup>[[1]](#references)</sup>

Due tipi di attori sono sufficienti per descrivere la superficie di abuso:<sup>[[1]](#references)</sup>

1. **Compagno inquietante:** condivide già una chat con la vittima e abusa delle autoreazioni, della rimozione delle reazioni o di modifiche ed eliminazioni ripetute associate a ID di messaggi esistenti.
2. **Estraneo inquietante:** registra un account usa e getta e invia reazioni che fanno riferimento a ID di messaggi mai esistiti nella conversazione locale; WhatsApp e Signal li decifrano e li confermano comunque, anche se l’interfaccia scarta il cambiamento di stato, quindi non è necessaria alcuna conversazione precedente.

## <span class="translation-source-anchor" id="tooling-for-raw-protocol-access"></span>Strumenti per l’accesso al protocollo grezzo

Affidati a client che espongono una parte sufficiente del protocollo E2EE sottostante per creare pacchetti supportati al di fuori dei vincoli dell’interfaccia e registrare timestamp precisi; per gli ID di messaggio arbitrari occorre verificare ogni implementazione:

* **WhatsApp:** [whatsmeow](https://github.com/tulir/whatsmeow) (API multipiattaforma di WhatsApp Web in Go) documenta l’invio e la ricezione delle conferme di consegna; [Cobalt](https://github.com/Auties00/Cobalt) (API non ufficiale per Web e dispositivi mobili in Java/Kotlin) documenta operazioni sui messaggi come reagire, modificare ed eliminare. Usa le API documentate invece di presumere che ogni frame interno sia esposto.<sup>[[3]](#references)[[4]](#references)</sup>
* **Signal:** [signal-cli](https://github.com/AsamK/signal-cli) offre interfacce CLI, JSON-RPC e D-Bus, mentre [libsignal-service-java](https://github.com/signalapp/libsignal-service-java) è una libreria Java per comunicare con Signal.<sup>[[5]](#references)[[7]](#references)</sup> La sintassi attuale di `signal-cli` usa `sendReaction RECIPIENT --target-author --target-timestamp`; mantieni `receive` o `daemon` in esecuzione affinché gli aggiornamenti del protocollo continuino a essere elaborati.<sup>[[6]](#references)</sup> Esempio di attivazione/disattivazione dell’autoreazione:
  ```bash
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --emoji "👍"
  signal-cli -a +12025550100 sendReaction +12025550123 --target-author +12025550100 \
      --target-timestamp 1712345678901 --remove
  ```
* **Threema:** Le misurazioni riportate nello studio Careless Whisper hanno rilevato che le ricevute di consegna vengono sincronizzate tra i dispositivi, perciò viene esposta una sola ricevuta per messaggio anche in una configurazione multi-dispositivo.<sup>[[1]](#references)</sup>
* **PoC pronti all'uso:** [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker) include backend per WhatsApp/Signal e, per impostazione predefinita, invia probe di eliminazione silenziose, e indica `active` rispetto a `standby` usando una soglia basata sulla mediana mobile (`RTT < 0.9 * median`).<sup>[[8]](#references)</sup> [careless-whisper-python](https://github.com/ctrlsam/careless-whisper-python) è una CLI più leggera, pensata innanzitutto per WhatsApp, con `--delay`, `--concurrent`, esportatori CSV/Prometheus e output compatibile con Grafana.<sup>[[9]](#references)</sup> Considerali entrambi strumenti di ricognizione, non riferimenti di protocollo; l'aspetto importante è quanto poco codice serva una volta ottenuto l'accesso al client grezzo.

Quando non sono disponibili strumenti personalizzati, i client ufficiali o gli strumenti per sviluppatori del browser possono comunque attivare azioni silenziose ed esporre la temporizzazione del traffico cifrato; le API grezze eliminano i ritardi dell'interfaccia e consentono operazioni non valide.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="creepy-companion-silent-sampling-loop"></span>Complice inquietante: ciclo di campionamento silenzioso

1. Scegli un qualsiasi messaggio storico che hai scritto nella chat, così la vittima non vedrà mai cambiare le «reazioni».
2. Alterna un'emoji visibile e un payload di reazione vuoto (codificato come `""` nei protobuf di WhatsApp o come `--remove` in signal-cli). Ogni trasmissione genera un ACK del dispositivo, anche se per la vittima non cambia nulla nell'interfaccia.
3. Registra l'ora di invio e quella di arrivo di ogni ricevuta di consegna. Un ciclo a 1 Hz come il seguente fornisce indefinitamente tracce RTT per ciascun dispositivo:
   ```python
   while True:
       send_reaction(msg_id, "👍")
       log_receipts()
       send_reaction(msg_id, "")  # removal
       log_receipts()
       time.sleep(0.5)
   ```
4. Poiché WhatsApp/Signal accettano aggiornamenti illimitati delle reazioni, l'attaccante non deve mai pubblicare nuovi contenuti nella chat né preoccuparsi dei limiti temporali per le modifiche.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="spooky-stranger-probing-arbitrary-phone-numbers"></span>Sconosciuto inquietante: sondare numeri di telefono a caso

1. Registra un nuovo account WhatsApp/Signal e recupera le chiavi d'identità pubbliche del numero bersaglio (operazione eseguita automaticamente durante la configurazione della sessione).
2. Crea un pacchetto di reazione che faccia riferimento a un `message_id` casuale, mai visto da nessuna delle due parti; lo studio riferisce che WhatsApp e Signal accettano tali reazioni e generano comunque ricevute di consegna.<sup>[[1]](#references)</sup>
3. Invia il pacchetto anche se non esiste alcuna conversazione. I dispositivi della vittima lo decifrano, non riescono a trovare il messaggio di riferimento, scartano la modifica di stato, ma confermano comunque la ricezione del testo cifrato in ingresso, inviando all'attaccante le ricevute del dispositivo.
4. Ripeti continuamente per creare serie RTT senza una conversazione precedente né notifiche visibili.<sup>[[1]](#references)</sup>

Se prima devi scoprire quali numeri sono registrati o vuoi censire in anticipo i dispositivi su larga scala, abbina questa tecnica agli [oracoli di individuazione dei contatti e di registrazione](../pentesting-web/registration-vulnerabilities.md) anziché indovinare manualmente intervalli casuali di numeri E.164.

Gli studi pubblicati sull'individuazione dei contatti hanno mostrato l'importanza pratica di questo aspetto: con tabelle accurate dei prefissi telefonici e risorse modeste, i ricercatori sono riusciti a interrogare circa il `10%` dei numeri di cellulare statunitensi su WhatsApp e il `100%` su Signal prima di passare a sonde mirate.<sup>[[11]](#references)</sup> In pratica, filtrare prima gli account attivi consente di concentrare il budget di probe silenziose sui numeri che saranno effettivamente in grado di decifrare i pacchetti.

Le versioni recenti di WhatsApp espongono anche `Settings -> Privacy -> Advanced -> Block unknown account messages`.<sup>[[10]](#references)</sup> Consideralo un limite alla velocità: la documentazione del tracker afferma che WhatsApp blocca i messaggi ad alto volume provenienti da account sconosciuti, ma non rivela la soglia; pertanto, non impedisce del tutto le reazioni alle sonde.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="recycling-edits-and-deletes-as-covert-triggers"></span>Riutilizzare modifiche ed eliminazioni come trigger occulti

* **Eliminazioni ripetute:** Dopo che un messaggio è stato eliminato per tutti una volta, ulteriori pacchetti di eliminazione che fanno riferimento allo stesso `message_id` non producono effetti nell'interfaccia, ma ogni dispositivo li decifra e li conferma comunque.
* **Operazioni fuori finestra:** WhatsApp applica nell'interfaccia finestre di circa 60 ore per l'eliminazione e 20 minuti per la modifica; Signal ne applica una di circa 48 ore. I messaggi di protocollo creati al di fuori di queste finestre vengono ignorati silenziosamente dal dispositivo della vittima, ma le ricevute vengono comunque inviate: gli attaccanti possono quindi sondare a tempo indeterminato, anche molto tempo dopo la fine della conversazione.
* **Messaggi non validi:** il documento riferisce che i messaggi non validi possono comunque essere confermati; il comportamento preciso per i corpi malformati o gli ID eliminati dipende dall’implementazione, quindi fai delle prove prima di farci affidamento.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="multi-device-amplification--fingerprinting"></span>Amplificazione e fingerprinting multi-dispositivo

* Su WhatsApp e Signal, ogni dispositivo associato (telefono, app desktop, dispositivo abbinato tramite browser) decritta la sonda in modo indipendente e restituisce una propria conferma. Contando le conferme per sonda si rivela il numero esatto di dispositivi.<sup>[[1]](#references)</sup>
* Se un dispositivo è offline, la sua conferma viene accodata e inviata quando si riconnette. Le interruzioni rivelano quindi i cicli di connessione e disconnessione e persino gli orari degli spostamenti (ad esempio, le conferme dal desktop cessano durante i viaggi).
* Le distribuzioni RTT differiscono a seconda della piattaforma e dell’ambiente, perché il sistema operativo, il modello, il client e le condizioni di rete influiscono sui tempi. Raggruppa gli RTT (ad esempio, con k-means su caratteristiche di mediana e varianza) per assegnare etichette come “telefono Android”, “telefono iOS”, “desktop Electron” e così via.
* Poiché il mittente deve recuperare l’inventario delle chiavi del destinatario prima di cifrare, l’autore dell’attacco può anche osservare quando vengono associati nuovi dispositivi; un aumento improvviso del numero di dispositivi o la comparsa di un nuovo cluster RTT sono indicatori significativi.<sup>[[1]](#references)</sup>

**Fingerprinting tramite conferme accodate:** invia diverse sonde con ID di messaggio distinti mentre il dispositivo bersaglio è offline. Quando si riconnette, correla gli ID nelle conferme di consegna ricevute e verifica se sono separate o raggruppate in un’unica conferma, e se gli ID raggruppati mantengono o invertono l’ordine di invio. Nei client testati, WhatsApp per Android/iOS ha restituito conferme di consegna separate, mentre Web, Windows e macOS le hanno raggruppate; macOS ne ha invertito l’ordine. Signal Desktop ha raggruppato le conferme, a differenza dei client mobili. Questo può consentire di classificare un client che si riconnette anche quando le distribuzioni RTT si sovrappongono. Non confondere le conferme di consegna con le conferme di lettura, le cui regole di raggruppamento sono diverse.<sup>[[1]](#references)</sup>

Per una sonda WhatsApp distinta che rileva i **rifornimenti di prekey lato server** senza consegnare messaggi, consulta [Canale laterale di esaurimento e rifornimento dei bundle di prekey](whatsapp-prekey-bundle-side-channel.md).

## <span class="translation-source-anchor" id="sampling-cadence-queueing-and-stacked-receipts"></span>Frequenza di campionamento, accodamento e conferme raggruppate

* **Tolleranza di WhatsApp ai burst:** le misurazioni pubblicate riportano che WhatsApp accettava burst di reazioni silenziose fino a una sonda ogni `50 ms` senza un accodamento lato server evidente. Ciò è utile per brevi burst di calibrazione, per contare rapidamente i dispositivi o per avviare rapidamente un attacco di esaurimento.
* **Accodamento prolungato di Signal:** Signal tollerava brevi burst, ma iniziava ad accodare il traffico sostenuto di più sonde al secondo. Per il monitoraggio a lungo termine, mantieni la frequenza intorno a `1 Hz` (o inferiore), così ogni conferma riflette ancora lo stato attuale del dispositivo e non lo smaltimento degli arretrati.
* **Effetti della riconnessione:** quando un dispositivo torna online, alcuni client raggruppano o inviano rapidamente più conferme ritardate. Considera questi burst di conferme come indicatori di una transizione di stato anziché come campioni RTT indipendenti, altrimenti il tuo classificatore basato su clustering / `active` vs `idle` si adatterà eccessivamente al rumore della riconnessione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="behaviour-inference-from-rtt-traces"></span>Inferenza del comportamento dalle tracce RTT

1. Campiona a ≥1 Hz per rilevare gli effetti della pianificazione del sistema operativo. Con WhatsApp su iOS, RTT <1 s sono fortemente correlati allo schermo acceso e all’app in primo piano; RTT >1 s allo schermo spento e alle limitazioni in background.
2. Crea classificatori semplici (basati su soglie o k-means a due cluster) che etichettino ogni RTT come "attivo" o "inattivo". Aggrega le etichette in sequenze per ricavare orari di sonno, spostamenti casa-lavoro, orari di lavoro o i momenti in cui il dispositivo desktop associato è attivo.
3. Correla le sonde simultanee dirette a ogni dispositivo per vedere quando gli utenti passano dal cellulare al desktop, quando i dispositivi associati vanno offline e se l’app è limitata dalle notifiche push o dal socket persistente.
4. Nelle reti reali, evita un’unica soglia `1 s` codificata in modo rigido. Inizializza ciascun dispositivo con una breve finestra di riscaldamento e mantieni una baseline mobile (ad esempio, la PoC device-activity-tracker usa `threshold = 0.9 * median RTT`) affinché le variazioni tra Wi-Fi e rete cellulare non compromettano il classificatore.<sup>[[1]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="location-inference-from-delivery-rtt"></span>Inferenza della posizione tramite RTT di consegna

Lo stesso meccanismo di temporizzazione può essere riutilizzato per dedurre dove si trova il destinatario, non solo se è attivo. Il lavoro `Hope of Delivery` ha mostrato che addestrando un modello sulle distribuzioni RTT di posizioni note dei destinatari, un aggressore può in seguito classificare la posizione della vittima basandosi soltanto sulle conferme di consegna:<sup>[[2]](#references)</sup>

* Crea una baseline per lo stesso obiettivo mentre si trova in diversi luoghi noti (casa, ufficio, campus, paese A rispetto al paese B e così via).
* Per ogni posizione, raccogli molti RTT di messaggi normali ed estrai caratteristiche semplici, come mediana, varianza o intervalli percentili.
* Durante l'attacco vero e proprio, confronta la nuova serie di probe con i cluster addestrati. L'articolo riferisce che spesso è possibile distinguere anche posizioni all'interno della stessa città, con una precisione di `>80%` in uno scenario con 3 posizioni.
* Funziona meglio quando l'aggressore controlla l'ambiente del mittente e invia probe in condizioni di rete simili, perché il percorso misurato comprende la rete di accesso del destinatario, la latenza di riattivazione e l'infrastruttura di messaggistica.<sup>[[2]](#references)</sup>

A differenza degli attacchi silenziosi con reazioni/modifiche/eliminazioni descritti sopra, l'inferenza della posizione non richiede ID di messaggi non validi né pacchetti furtivi che modificano lo stato. Bastano messaggi normali con conferme di consegna ordinarie: il compromesso è una minore furtività, ma una più ampia applicabilità tra le app di messaggistica.

## <span class="translation-source-anchor" id="stealthy-resource-exhaustion"></span>Esaurimento furtivo delle risorse

Poiché ogni probe silenzioso deve essere decifrato e confermato, l'invio continuo di reazioni alternate, modifiche non valide o pacchetti di eliminazione per tutti crea un DoS a livello applicativo:<sup>[[1]](#references)</sup>

* Costringe la radio/modem a trasmettere/ricevere ogni secondo → consumo della batteria evidente, soprattutto sui telefoni inattivi.
* Genera traffico in entrata e in uscita che consuma i piani dati mobili e può entrare in competizione con funzionalità sensibili alla latenza, come le videochiamate.<sup>[[1]](#references)</sup>
* I payload non validi di grandi dimensioni comportano ulteriore lavoro di elaborazione, ma l'articolo riferisce che la crittografia stessa incide in misura trascurabile sul consumo della batteria.<sup>[[1]](#references)</sup>
* Su WhatsApp, le reazioni non valide accettano molti più dati di quanto suggerisca una normale emoji: misurazioni pubblicate hanno rilevato un'accettazione lato server fino a circa `1 MB` per reazione.
* Le reazioni sovradimensionate smettono di produrre ricevute di consegna affidabili quando il corpo supera circa `30 bytes`, ma vengono comunque inoltrate ed elaborate prima di essere scartate. Mantieni brevi i corpi delle reazioni quando ti servono gli ACK; aumentane le dimensioni solo quando l'obiettivo è il puro esaurimento delle risorse o il trasporto unidirezionale occulto.
* Le misurazioni pubbliche hanno raggiunto circa `3.7 MB/s` (`~13.3 GB/h`) di traffico della vittima in questa modalità.



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Careless Whisper: sfruttare le ricevute di consegna silenziose per monitorare gli utenti sulle app di messaggistica istantanea mobili](https://arxiv.org/html/2411.11194v4)
- [2] [Hope of Delivery: estrarre la posizione degli utenti dalle app di messaggistica istantanea mobili](https://www.ndss-symposium.org/wp-content/uploads/2023-188-paper.pdf)
- [3] [whatsmeow](https://github.com/tulir/whatsmeow)
- [4] [Cobalt](https://github.com/Auties00/Cobalt)
- [5] [signal-cli](https://github.com/AsamK/signal-cli)
- [6] [pagina man di signal-cli](https://github.com/AsamK/signal-cli/blob/master/man/signal-cli.1.adoc)
- [7] [libsignal-service-java](https://github.com/signalapp/libsignal-service-java)
- [8] [device-activity-tracker](https://github.com/gommzystudio/device-activity-tracker)
- [9] [sussurro-desatento-python](https://github.com/ctrlsam/careless-whisper-python)
- [10] [Come bloccare grandi quantità di messaggi sconosciuti | Centro assistenza WhatsApp](https://faq.whatsapp.com/3379690015658337)
- [11] [Tutti i numeri sono statunitensi: abuso su larga scala della ricerca dei contatti nelle app di messaggistica mobile](https://www.ndss-symposium.org/ndss-paper/all-the-numbers-are-us-large-scale-abuse-of-contact-discovery-in-mobile-messengers/)
{{#include ../banners/hacktricks-training.md}}
