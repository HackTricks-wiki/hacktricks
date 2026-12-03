# <span class="translation-source-anchor" id="fz---infrared"></span>FZ - Infrarossi

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Introduzione <a href="#ir-signal-receiver-in-flipper-zero" id="ir-signal-receiver-in-flipper-zero"></a>

Per maggiori informazioni sul funzionamento degli infrarossi, consulta:


{{#ref}}
../infrared.md
{{#endref}}

## Ricevitore di segnali IR in Flipper Zero <a href="#ir-signal-receiver-in-flipper-zero" id="ir-signal-receiver-in-flipper-zero"></a>

Flipper Zero usa un ricevitore IR demodulante per acquisire i segnali dei comuni telecomandi a infrarossi. Alcuni telefoni, inclusi alcuni modelli Xiaomi, sono dotati di un trasmettitore IR, ma la maggior parte non è in grado di ricevere e decodificare i segnali dei telecomandi.<sup>[[1]](#references)</sup>

Il **ricevitore a infrarossi di Flipper è piuttosto sensibile**. Puoi persino **captare il segnale** restando **in una posizione intermedia** tra il telecomando e il televisore. Non è necessario puntare direttamente il telecomando verso la porta IR di Flipper. Questo è utile quando qualcuno cambia canale stando vicino al televisore, mentre tu e Flipper vi trovate a una certa distanza.

La decodifica dei protocolli avviene tramite software. I protocolli riconosciuti possono essere salvati come comandi decodificati; quelli non supportati possono essere acquisiti e riprodotti come dati di temporizzazione grezzi, nei limiti della frequenza portante e della temporizzazione dell'hardware.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="actions"></span>Azioni

### <span class="translation-source-anchor" id="universal-remotes"></span>Telecomandi universali

La modalità telecomando universale di Flipper Zero scorre i comandi noti presenti nel suo database a infrarossi per televisori, apparecchiature audio, proiettori e condizionatori supportati. Non è garantito che funzioni con tutti i dispositivi e va usata solo su apparecchiature di tua proprietà o che sei autorizzato a testare.<sup>[[1]](#references)</sup>

In modalità Telecomando universale basta premere il pulsante di accensione: Flipper invierà **in sequenza i comandi «Spegni»** per tutti i televisori che conosce: Sony, Samsung, Panasonic... e così via. Quando il televisore riceverà il segnale, reagirà spegnendosi.

Questo tipo di ricerca per forza bruta richiede tempo. Più ampio è il dizionario, più tempo servirà per completarla. È impossibile sapere quale segnale sia stato riconosciuto esattamente dal televisore, poiché non riceviamo alcun riscontro dal dispositivo.

### <span class="translation-source-anchor" id="learn-new-remote"></span>Apprendi un nuovo telecomando

Flipper Zero può **acquisire un segnale a infrarossi**. Se riconosce il protocollo e il comando, ne salva una rappresentazione decodificata; altrimenti può salvare i dati di temporizzazione grezzi per riprodurli in seguito.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Controllare i televisori con la porta a infrarossi di Flipper Zero](https://blog.flipperzero.one/infrared/)

{{#include ../../../banners/hacktricks-training.md}}
