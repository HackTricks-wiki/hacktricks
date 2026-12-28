# <span class="translation-source-anchor" id="radio-hacking"></span>Hacking radio

{{#include ../../banners/hacktricks-training.md}}

I test di sicurezza radio esaminano il modo in cui un dispositivo trasmette, riceve e interpreta i segnali wireless. Una radio definita via software (SDR) può aiutare a individuare un segnale, registrare campioni in fase e quadratura (I/Q) e testare la demodulazione e la decodifica senza vincolarsi a hardware specifico per un protocollo.<sup>[[1]](#references)</sup>

Un flusso di lavoro pratico consiste nell'identificare la banda di frequenza e la larghezza del canale, acquisire diverse azioni note del dispositivo, confrontare i segnali risultanti e quindi determinare la modulazione e la struttura dei pacchetti. Esegui test di riproduzione o trasmissione solo in un ambiente isolato e su frequenze e apparecchiature per cui disponi di autorizzazione. Le pagine di questa sezione trattano RFID, NFC, radio sub-GHz, infrarossi, BLE e strumenti correlati.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="find-the-relevant-interface"></span>Individua l'interfaccia pertinente

- Per un badge di accesso o una chiave a contatto, inizia da [Tipi di tag RFID/NFC e attacchi](pentesting-rfid.md), [Flussi di lavoro con Proxmark3](proxmark-3.md) oppure [Chiavi iButton e 1-Wire](ibutton.md). La [guida a Flipper Zero](flipper-zero/README.md) rimanda alle azioni specifiche per la sua interfaccia.
- Per un segnale di telecomando, consulta [RF sub-GHz e codici variabili](sub-ghz-rf.md) oppure [Protocolli e attacchi a infrarossi](infrared.md).
- Per dispositivi e sensori nelle vicinanze, consulta [Test di advertising BLE, GATT e mesh](pentesting-ble-bluetooth-low-energy.md) oppure [Sicurezza LPWAN/LoRaWAN](low-power-wide-area-network.md).
- Per segnali RF acquisiti o sconosciuti, consulta [Analisi dei segnali con SigDigger](../hardware-hacking/radio.md#sigdigger) oppure il [framework FISSURE](fissure-the-rf-framework.md).
- Per i downlink dei terminali satellitari, consulta [Iniezione di segnali sul collegamento forward VSAT](vsat-forward-link-injection.md).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Great Scott Gadgets - Radio definita via software con HackRF](https://greatscottgadgets.com/sdr/1/)
{{#include ../../banners/hacktricks-training.md}}
