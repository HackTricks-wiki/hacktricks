# <span class="translation-source-anchor" id="arm-coresight-instruction-tracing-over-swo"></span>Tracciamento delle istruzioni ARM CoreSight tramite SWO

{{#include ../../banners/hacktricks-training.md}}

Una [porta di debug SWD/JTAG](jtag.md) accessibile può essere usata per abilitare una traccia in tempo reale dell'esecuzione di Cortex-M senza strumentazione del firmware. A tal fine servono un MCU con ETM e TPIU, una linea SWO accessibile, una copia del firmware esatto per la decodifica e un analizzatore logico abbastanza veloce per la velocità in bit SWO selezionata. A differenza delle [misurazioni dei canali laterali di potenza o EM](side_channel_analysis.md), ETM è una traccia di debug; registrarle entrambe consente di allineare le fughe di informazioni osservate al codice eseguito. Lo stesso allineamento può aiutare a temporizzare l'[iniezione di guasti](fault_injection_attacks.md).<sup>[[1]](#references)</sup>

ETM emette eventi di flusso di controllo compressi anziché byte di istruzioni. Un decodificatore ricostruisce l'esecuzione sulla base dell'immagine firmware corrispondente. ITM trasporta la strumentazione software, mentre TPIU inquadra le sorgenti di traccia e gestisce l'uscita seriale. Prima di applicare valori ai registri, controlla i componenti CoreSight e il multiplexing dei pin del target nel relativo manuale di riferimento: l'esempio seguente è per un STM32F401, non è una configurazione Cortex-M universale.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="find-the-trace-output"></span>Individuare l'uscita di traccia

Sullo STM32F401, SWO asincrono usa PB3. Sul controller analizzato, PB3 era collegato al resistore R15, che offriva un punto di sonda accessibile. Se il package o la net non sono accessibili, configura temporaneamente il pin candidato compatibile con SWO come GPIO e commutalo tramite scritture in memoria SWD. Sonda i punti della scheda per individuare la forma d'onda corrispondente, quindi ripristina la configurazione del pin di traccia. Collega l'analizzatore con una massa comune e una tensione logica compatibile.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enable-tpiu-and-etm-with-openocd"></span>Abilitare TPIU ed ETM con OpenOCD

I seguenti comandi vanno inseriti in una configurazione OpenOCD dopo aver selezionato l'adattatore appropriato e `target/stm32f4x.cfg`. `setbits` preserva i bit non correlati nei registri di controllo, mentre `mww` sovrascrive l'intera parola. Prima TPIU instrada la traccia asincrona; poi ETM viene sbloccato, configurato in modalità di programmazione, assegnato all'ID sorgente di traccia `1` e avviato. Questi valori si basano sulla configurazione STM32F401 funzionante dell'autore: adattali alla mappa dei registri e all'albero di clock del target.<sup>[[1]](#references)[[2]](#references)</sup>

<details>
<summary>Configurazione dei registri di traccia STM32F401 in OpenOCD</summary>

```tcl
proc setbits {addr mask} {
    mem2array value 32 $addr 1
    set value(0) [expr {$value(0) | $mask}]
    array2mem value 32 $addr 1
}
init
reset halt
setbits 0xe0042004 0x20       ;# DBGMCU_CR: trace I/O, async SWO
setbits 0xe000edfc 0x1000000  ;# DEMCR: TRCENA
mww 0xe0040004 1              ;# TPIU_CPSR: port size
mww 0xe0040010 3              ;# TPIU_ACPR: 16 MHz / (3 + 1) = 4 Mbaud
mww 0xe00400f0 2              ;# TPIU_SPPR: async UART framing
mww 0xe0040304 0x102          ;# TPIU_FFCR: formatter
mww 0xe0041fb0 0xC5ACCE55     ;# ETM_LAR: unlock
mww 0xe0041000 0x00201d0e     ;# ETM_CR: programming mode
mww 0xe0041200 1              ;# ETM_TRACEIDR: source ID 1
mww 0xe0041008 0x0000406F     ;# ETM_TER: trigger event
mww 0xe0041020 0x0000006F     ;# ETM_TEE: trace-enable event
mww 0xe0041024 0x00000001     ;# ETM_TSSR: start trace
mww 0xe0041000 0x0000191E     ;# ETM_CR: leave programming mode
```

</details>

La velocità SWO è `HCLK / (TPIU_ACPR + 1)`. Con un HCLK di 16 MHz e `ACPR=3`, acquisisci a 4 Mbaud. In PulseView, posiziona il decodificatore ETM sopra un decodificatore UART sul canale dell'analizzatore SWO, imposta UART alla velocità effettiva sulla linea e usa l'ID sorgente ETM configurato sopra. L'esempio usava un campionamento a 24 MHz (sei campioni per bit), un trigger sul fronte di discesa e un'acquisizione pre-trigger del 25%. Dopo la configurazione, arresta o ripristina il target, avvia l'acquisizione, quindi esegui `resume`; verifica la sincronizzazione ETM e che il percorso PC sia plausibile rispetto al firmware, senza fidarti solo di un output che sembra decodificato.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="recover-from-clock-and-pin-mux-changes"></span>Ripristinare il funzionamento dopo modifiche al clock e al multiplexing dei pin

Due azioni firmware indipendenti possono interrompere una traccia valida. Una modifica del PLL aumenta HCLK e quindi la velocità di trasmissione SWO, mentre `ACPR` resta invariato; il livello UART recupera quindi byte errati e la riproduzione ETM diventa priva di senso. Esamina la configurazione RCC/PLL nell’[analisi del firmware](../firmware-analysis/) e, nell’esempio STM32F401, carica l’immagine Cortex-M all’indirizzo `0x08000000` e importa il relativo SVD in Ghidra, così le scritture nei registri di clock saranno associate ai loro nomi. Imposta un breakpoint hardware su un’istruzione Thumb di due byte *dopo* l’inizializzazione del clock. Nell’esempio, `bp 0x080001fa 2 hw` seguito da `resume` si ferma dopo la configurazione del PLL; mentre il core è in pausa, `mww 0xe0040010 31` imposta il nuovo divisore. Calcola e imposta la nuova velocità UART, avvia l’acquisizione, quindi esegui di nuovo `resume`. In questo modo acquisisci il percorso successivo alla transizione; non recuperi la transizione persa.<sup>[[1]](#references)</sup>

Separatamente, il firmware potrebbe rimappare il pin SWO su un’altra periferica. Nell’esempio, la configurazione della funzione alternativa GPIO ha impostato PB3 come SDA di I2C2, quindi nessuna impostazione del decodificatore avrebbe potuto ripristinare la traccia su quel filo. Individua nel firmware l’inizializzazione GPIO pertinente, quindi sostituisci i relativi punti di chiamata con NOP Thumb della stessa dimensione (`0xBF00` per semiparola) oppure arresta il core e ripristina tramite SWD la configurazione dei pin compatibile con la traccia. Entrambi gli approcci possono disabilitare la periferica che occupa il pin; inoltre, un ripristino in fase di esecuzione potrebbe essere sovrascritto di nuovo dal firmware. Quando ripristini il pin durante l’esecuzione, imposta il divisore SWO in base all’HCLK corrente.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Seguire le istruzioni: tracciamento ARM in tempo reale con ETM, ITM e TPIU](https://voidstarsec.com/blog/arm-tracing-etm-itm)
- [2] [wrongbaud/etm-examples: configurazione STM32F4 OpenOCD per ETM/TPIU](https://github.com/wrongbaud/etm-examples/blob/main/openocd-configs/prescaler.cfg)

{{#include ../../banners/hacktricks-training.md}}
