# <span class="translation-source-anchor" id="sub-ghz-rf"></span>RF sub-GHz

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Porte del garage

I telecomandi delle porte del garage utilizzano diverse bande sub-GHz specifiche per area geografica e prodotto. Si incontrano frequenze come 300, 310, 315, 390 e 433,92 MHz, ma non esiste una banda universale «300–190 MHz» per le porte del garage. Prima di trasmettere, identifica l’etichetta del dispositivo, l’area normativa e il segnale osservato.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Porte delle auto

Molti telecomandi per auto utilizzano **315 MHz o 433,92 MHz**; la scelta dipende dalle normative regionali e dalla progettazione del veicolo. La sola frequenza non fa sì che i 433 MHz abbiano una portata maggiore dei 315 MHz: contano anche la potenza di trasmissione, l’efficienza dell’antenna, la modulazione, la sensibilità del ricevitore, la propagazione e le normative locali. In Europa si utilizzano comunemente i 433,92 MHz, mentre in Nord America e in Giappone sono comuni i 315 MHz.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Attacco brute force**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

Nel sistema a codice fisso mostrato, inviare ogni codice una sola volta invece di cinque riduce il tempo stimato a sei minuti:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

Eliminare l’attesa di 2 ms tra i segnali riduce la durata della dimostrazione a circa tre minuti.

L’uso di una sequenza di De Bruijn, che sovrappone stringhe di bit candidate, riduce la durata dell’attacco mostrato a circa otto secondi, se il ricevitore accetta la sequenza continua senza richiedere un preambolo o il riavvio del frame.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame implementa questo attacco contro i sistemi a codice fisso compatibili.<sup>[[5]](#references)</sup>

Richiedere **un preambolo eviterà l’ottimizzazione della sequenza di De Bruijn** e **i codici variabili impediranno questo attacco** (supponendo che il codice sia abbastanza lungo da non poter essere violato con un attacco di forza bruta).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Attacco sub-GHz

Per attaccare questi segnali con Flipper Zero, verifica:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Protezione con codici variabili

Gli apriporta automatici per garage utilizzano in genere un telecomando wireless per aprire e chiudere la porta. Il telecomando **invia un segnale a radiofrequenza (RF)** all’apriporta, che attiva il motore per aprire o chiudere la porta.

È possibile utilizzare un dispositivo noto come code grabber per intercettare il segnale RF e registrarlo per utilizzarlo in seguito. Questa tecnica è nota come **attacco di replay**. Per impedire questo tipo di attacco, molti apriporta moderni utilizzano un metodo di cifratura più sicuro, noto come sistema a **codice variabile** .

Il **segnale RF viene in genere trasmesso utilizzando un codice variabile**, il che significa che il codice cambia a ogni utilizzo. Questo rende **difficile** per qualcuno **intercettare** il segnale e **utilizzarlo** per ottenere un **accesso non autorizzato** al garage.

In un sistema a codice variabile, il telecomando e l’apriporta dispongono di un **algoritmo condiviso** che **genera un nuovo codice** ogni volta che si utilizza il telecomando. L’apriporta risponderà solo al **codice corretto**, rendendo molto più difficile ottenere un accesso non autorizzato al garage semplicemente acquisendo un codice.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Attacco di intercettazione del segnale**

In pratica, si resta in ascolto del pulsante e si **cattura il segnale mentre il telecomando è fuori dalla portata** del dispositivo (ad esempio, l’auto o il garage). Poi ci si avvicina al dispositivo e si **usa il codice catturato per aprirlo**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Attacco di jamming completo del segnale

> [!CAUTION]
> Le interferenze RF intenzionali sono illegali in molte giurisdizioni e possono compromettere sistemi rilevanti per la sicurezza. Eseguire test di jamming solo in un laboratorio schermato e autorizzato, nel rispetto delle normative radio applicabili.<sup>[[6]](#references)</sup>

Un aggressore potrebbe **disturbare il segnale vicino al veicolo o al ricevitore** , impedendo al ricevitore di decodificare il codice, catturare separatamente la trasmissione bloccata, interrompere il jamming e poi ritrasmettere il codice catturato.<sup>[[2]](#references)</sup>

A un certo punto, la vittima userà le **chiavi per chiudere l’auto**, ma l’attacco avrà **registrato un numero sufficiente di codici di «chiusura delle portiere»** che, si spera, potranno essere ritrasmessi per aprire la portiera (potrebbe essere necessaria una **modifica della frequenza** poiché alcune auto usano gli stessi codici per aprire e chiudere, ma ricevono i due comandi su frequenze diverse).

> [!WARNING]
> **Il jamming funziona**, ma è rilevabile: se la **persona che chiude l’auto controlla semplicemente le portiere** per assicurarsi che siano chiuse, si accorgerebbe che l’auto è rimasta aperta. Inoltre, se fosse a conoscenza di attacchi di questo tipo, potrebbe anche notare che le portiere non hanno emesso il **suono** di chiusura o che le **luci** dell’auto non hanno lampeggiato quando ha premuto il pulsante «chiudi».

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Attacco di acquisizione del codice (alias «RollJam»)**

Si tratta di una tecnica di **jamming più furtiva**. L’aggressore disturba il segnale, così quando la vittima prova a chiudere la portiera, il comando non va a buon fine, ma l’aggressore **registra questo codice**. Poi la vittima **prova di nuovo a chiudere l’auto** premendo il pulsante, e l’auto **registra questo secondo codice**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Subito dopo, l’**aggressore può inviare il primo codice** e l’**auto si chiuderà** (la vittima penserà che sia stata la seconda pressione a chiuderla). Poi l’aggressore potrà **inviare il secondo codice rubato per aprire** l’auto (supponendo che un **codice di «chiusura dell’auto» possa essere usato anche per aprirla**). Potrebbe essere necessaria una modifica della frequenza (poiché alcune auto usano gli stessi codici per aprire e chiudere, ma ricevono i due comandi su frequenze diverse).

Una delle implementazioni di RollJam sfrutta la larghezza di banda del ricevitore: il jammer trasmette a una frequenza abbastanza vicina a quella portante del telecomando da desensibilizzare il ricevitore più ampio del veicolo, mentre il ricevitore più selettivo dell’aggressore rimane sintonizzato sulla frequenza del telecomando e può ancora registrare il segnale. Lo scostamento esatto e la larghezza di banda dipendono dall’hardware preso di mira.<sup>[[2]](#references)</sup>

> [!WARNING]
> Altre implementazioni descritte nelle specifiche mostrano che il **codice variabile costituisce una parte** del codice totale trasmesso. Cioè, il codice trasmesso è una **chiave di 24 bit** , in cui i primi **12 costituiscono il codice variabile**, i **successivi 8 il comando** (come chiudi o apri) e gli ultimi 4 il **checksum**. Anche i veicoli che implementano questo tipo di sistema sono naturalmente vulnerabili, poiché all’aggressore basta sostituire il segmento del codice variabile per poter **usare qualsiasi codice variabile su entrambe le frequenze**.

> [!CAUTION]
> Si noti che, se la vittima invia un terzo codice mentre l’aggressore sta inviando il primo, il primo e il secondo codice vengono invalidati.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Attacco di jamming con attivazione dell’allarme

Durante i test su un sistema aftermarket a codice variabile installato su un’auto, **inviare due volte lo stesso codice** ha **attivato immediatamente l’allarme** e l’immobilizer, offrendo un’opportunità peculiare di **interruzione del servizio** . Ironia della sorte, per **disattivare l’allarme** e l’immobilizer era sufficiente **premere** il **telecomando**, offrendo all’aggressore la possibilità di **eseguire ripetutamente attacchi DoS**. Oppure combina questo attacco con il **precedente per ottenere più codici** , dato che la vittima vorrà interrompere l’attacco il prima possibile.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione di Flipper Zero - frequenze Sub-GHz regionali](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Come aggirare i sistemi a codice variabile - Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar - DEF CON 23: guidala come se l’avessi hackerata (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Come hackerare un’auto - ricreazione di RollJam con YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [Codice sorgente di OpenSesame](https://github.com/samyk/opensesame)
- [6] [Avviso di applicazione della FCC - applicazione delle norme sui jammer](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
