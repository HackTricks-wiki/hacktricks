# FZ - Sub-GHz

{{#include ../../../banners/hacktricks-training.md}}

## Introduzione <a href="#introduction" id="introduction"></a>

Flipper Zero può **ricevere e trasmettere frequenze radio nella gamma 300-928 MHz** con il modulo integrato, nel rispetto delle restrizioni di frequenza previste per la regione configurata. Può leggere, salvare ed emulare telecomandi compatibili usati con cancelli, barriere, serrature radio, interruttori, campanelli wireless, luci intelligenti e altri dispositivi.<sup>[[1]](#references)</sup>

<figure><img src="../../../images/image (714).png" alt=""><figcaption></figcaption></figure>

## Hardware Sub-GHz <a href="#sub-ghz-hardware" id="sub-ghz-hardware"></a>

Flipper Zero è dotato di un modulo integrato sotto 1 GHz basato su un ricetrasmettitore CC1101 e un'antenna radio. La portata effettiva dipende dalla frequenza, dall'antenna, dall'ambiente e dal trasmettitore; Flipper indica una portata fino a circa 50 metri in condizioni favorevoli. L'hardware copre 300-348 MHz, 387-464 MHz e 779-928 MHz, mentre il firmware e le normative regionali impongono ulteriori limitazioni alla trasmissione.<sup>[[1]](#references)[[2]](#references)</sup>

<figure><img src="../../../images/image (923).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="actions"></span>Azioni

### <span class="translation-source-anchor" id="frequency-analyser"></span>Analizzatore di frequenza

> [!TIP]
> Come trovare la frequenza utilizzata dal telecomando

Durante l'analisi, Flipper Zero esegue la scansione dell'intensità del segnale (RSSI) su tutte le frequenze disponibili nella configurazione delle frequenze. Flipper Zero mostra la frequenza con il valore RSSI più alto, con un'intensità del segnale superiore a -90 [dBm](https://en.wikipedia.org/wiki/DBm).<sup>[[1]](#references)</sup>

Per determinare la frequenza del telecomando, procedi come segue:

1. Avvicina il telecomando al lato sinistro di Flipper Zero.
2. Vai a **Menu principale** **→ Sub-GHz**.
3. Seleziona **Analizzatore di frequenza**, quindi tieni premuto il pulsante del telecomando che vuoi analizzare.
4. Controlla il valore della frequenza sullo schermo.

### <span class="translation-source-anchor" id="read"></span>Lettura

> [!TIP]
> Trova informazioni sulla frequenza utilizzata (un altro modo per individuare la frequenza usata)

L'opzione **Lettura** ascolta sulla frequenza e con la modulazione configurate (433.92 MHz AM per impostazione predefinita). Quando riconosce un segnale supportato, sullo schermo vengono visualizzate informazioni che possono essere salvate e riprodotte in seguito.<sup>[[1]](#references)</sup>

Mentre è in uso la funzione Lettura, è possibile premere il **pulsante sinistro** e **configurarla**.\
Al momento sono disponibili **4 modulazioni** (AM270, AM650, FM328 e FM476) e sono memorizzate **diverse frequenze pertinenti** :

<figure><img src="../../../images/image (947).png" alt=""><figcaption></figcaption></figure>

Puoi selezionare qualsiasi frequenza consentita. Se non sai quale frequenza utilizza il telecomando, imposta **Hopping su ON** (disattivato per impostazione predefinita), quindi premi il pulsante del telecomando più volte, finché Flipper non acquisisce il segnale e indica la frequenza.

> [!CAUTION]
> Il passaggio da una frequenza all'altra richiede del tempo, pertanto i segnali trasmessi durante il cambio potrebbero andare persi. Per ricevere meglio il segnale, imposta una frequenza fissa determinata con l'Analizzatore di frequenza.

### <span class="translation-source-anchor" id="read-raw"></span>**Leggi raw**

> [!TIP]
> Ruba (e riproduci) un segnale sulla frequenza configurata

L'opzione **Leggi raw** registra i segnali trasmessi sulla frequenza selezionata. Può essere usata per acquisire e riprodurre un segnale durante i test autorizzati.<sup>[[1]](#references)</sup>

Per impostazione predefinita, **Leggi usa anche 433,92 MHz con AM650**. Se l'opzione Leggi ha rilevato un segnale su una frequenza o con una modulazione diversa, premi Sinistra all'interno di Leggi raw per modificare queste impostazioni.

### <span class="translation-source-anchor" id="brute-force"></span>Forza bruta

Se conosci il protocollo usato da un dispositivo, come una porta da garage, potrebbe essere possibile **generare codici candidati e trasmetterli con Flipper Zero**. Il progetto `flipperzero-bruteforce` supporta diversi protocolli comuni a codice statico.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="add-manually"></span>Aggiungi manualmente

> [!TIP]
> Aggiungi segnali da un elenco configurato di protocolli

#### <span class="translation-source-anchor" id="list-of-supported-protocols"></span>Elenco dei protocolli supportati <a href="#id-3iglu" id="id-3iglu"></a>

Il menu Aggiungi manualmente mostra le configurazioni predefinite dei protocolli documentate da Flipper Zero.<sup>[[4]](#references)</sup>

| Princeton_433 (funziona con la maggior parte dei sistemi a codice statico) | 433.92 | Statico  |
| -------------------------------------------------------------- | ------ | ------- |
| Nice Flo 12bit_433                                             | 433.92 | Statico  |
| Nice Flo 24bit_433                                             | 433.92 | Statico  |
| CAME 12bit_433                                                 | 433.92 | Statico  |
| CAME 24bit_433                                                 | 433.92 | Statico  |
| Linear_300                                                     | 300.00 | Statico  |
| CAME TWEE                                                      | 433.92 | Statico  |
| Gate TX_433                                                    | 433.92 | Statico  |
| DoorHan_315                                                    | 315.00 | Dinamico |
| DoorHan_433                                                    | 433.92 | Dinamico |
| LiftMaster_315                                                 | 315.00 | Dinamico |
| LiftMaster_390                                                 | 390.00 | Dinamico |
| Security+2.0_310                                               | 310.00 | Dinamico |
| Security+2.0_315                                               | 315.00 | Dinamico |
| Security+2.0_390                                               | 390.00 | Dinamico |

### <span class="translation-source-anchor" id="supported-sub-ghz-vendors"></span>Fornitori Sub-GHz supportati

Consulta l'elenco dei fornitori supportati da Flipper Zero.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="supported-frequencies-by-region"></span>Frequenze supportate per regione

Consulta l'elenco ufficiale delle frequenze regionali prima di trasmettere.<sup>[[6]](#references)</sup>

### Test

> [!TIP]
> Ottieni i dBm delle frequenze salvate

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Sub-GHz - Documentazione per l'utente di Flipper Zero](https://docs.flipperzero.one/sub-ghz)
- [2] [Scheda tecnica Texas Instruments CC1101](https://www.ti.com/lit/ds/symlink/cc1101.pdf)
- [3] [tobiabocchi/flipperzero-bruteforce](https://github.com/tobiabocchi/flipperzero-bruteforce)
- [4] [Flipper Zero - Aggiungere un telecomando creato manualmente](https://docs.flipperzero.one/sub-ghz/add-new-remote)
- [5] [Flipper Zero - Fornitori Sub-GHz supportati](https://docs.flipperzero.one/sub-ghz/supported-vendors)
- [6] [Flipper Zero - Frequenze regionali Sub-GHz](https://docs.flipperzero.one/sub-ghz/frequencies)

{{#include ../../../banners/hacktricks-training.md}}
