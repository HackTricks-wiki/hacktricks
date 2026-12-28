# <span class="translation-source-anchor" id="fz---125khz-rfid"></span>FZ - RFID a 125 kHz

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Introduzione

Per informazioni introduttive sul funzionamento dei tag a 125 kHz, consulta:

{{#ref}}
../pentesting-rfid.md
{{#endref}}

L'[introduzione all'RFID a bassa frequenza](../pentesting-rfid.md#low-frequency-rfid-tags-125khz) spiega le famiglie di tag più comuni e i relativi formati di dati.

## <span class="translation-source-anchor" id="actions"></span>Azioni

### <span class="translation-source-anchor" id="read"></span>Lettura

Usa **Leggi** per acquisire i dati del tag. Dopo una lettura riuscita, Flipper Zero può emulare il tag salvato.<sup>[[1]](#references)</sup>

> [!WARNING]
> Alcuni lettori di citofoni tentano di rilevare i tag duplicati riscrivibili inviando un comando di scrittura prima della lettura. L'emulazione di Flipper Zero non espone la memoria del tag riscrivibile nello stesso modo.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="add-manually"></span>Aggiungi manualmente

Puoi inserire manualmente i dati del tag in Flipper Zero, salvarli e poi emularlo.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="ids-on-cards"></span>ID sulle schede

A volte l'ID di una scheda, o una parte di esso, è stampato sulla superficie esterna.

- **EM Marin**

Ad esempio, la scheda EM-Marin nell'immagine mostra gli ultimi tre dei suoi cinque byte ID. Se non è possibile leggere il tag, i due byte mancanti possono essere trovati con un attacco brute-force.

<figure><img src="../../../images/image (104).png" alt=""><figcaption></figcaption></figure>

- **HID**

Allo stesso modo, la scheda HID nell'immagine riporta solo due dei tre byte ID.

<figure><img src="../../../images/image (1014).png" alt=""><figcaption></figcaption></figure>

### Emulate/Write

Dopo aver letto un tag o averne inserito manualmente l'ID, Flipper Zero può emulare la credenziale salvata. Per i tag riscrivibili supportati, può anche scrivere i dati salvati su una scheda compatibile.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Flipper Zero: un'immersione nei protocolli RFID](https://blog.flipperzero.one/rfid/)

{{#include ../../../banners/hacktricks-training.md}}
