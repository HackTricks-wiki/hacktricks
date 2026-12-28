# <span class="translation-source-anchor" id="hardware-hacking"></span>Hacking hardware

{{#include ../../banners/hacktricks-training.md}}

Per un dispositivo a cui si ha accesso fisico, si parte dalle interfacce esposte dalla scheda o dai segnali: [console seriali UART](uart.md), [accesso debug JTAG/SWD](jtag.md), [tracciamento delle istruzioni CoreSight](arm-coresight-instruction-tracing.md), bus [I²C](i2c.md) e [SPI flash](spi.md). [L’analisi dei canali laterali](side_channel_analysis.md) e [l’iniezione di guasti](fault_injection_attacks.md) riguardano diverse attività di misurazione e glitching; [l’analisi dei segnali radio](radio.md) copre un punto di accesso via etere. Per procedure specifiche per il target relative a RFID/NFC, sub-GHz, infrarossi, BLE, LoRaWAN e iButton, consulta [Hacking radio e interfacce di prossimità](../radio-hacking/README.md). Prima di collegare gli strumenti, verifica i livelli elettrici del target e le limitazioni indicate nel capitolo pertinente.

## JTAG

JTAG (IEEE 1149.1) supporta i test boundary-scan tramite celle posizionate attorno ai pin I/O di un dispositivo. Molti processori espongono anche funzioni di debug specifiche del produttore attraverso la stessa porta di accesso al test (Test Access Port, TAP); il boundary scan e il debug della CPU sono usi correlati di JTAG, non sinonimi.<sup>[[1]](#references)</sup>

Lo standard JTAG definisce **comandi specifici per eseguire scansioni boundary-scan**, tra cui:

- **BYPASS** seleziona un registro di bypass a un bit, così da poter raggiungere gli altri dispositivi di una catena di scansione con un overhead minimo.
- **SAMPLE/PRELOAD** acquisisce i valori dei pin durante il normale funzionamento e può precaricare il registro boundary-scan prima di un’altra istruzione.
- **EXTEST** imposta e legge gli stati dei pin.

Può inoltre supportare altri comandi, come:

- **IDCODE** per identificare un dispositivo
- **INTEST** per il test interno del dispositivo

Potresti incontrare queste istruzioni usando uno strumento come JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>La porta di accesso al test

La **porta di accesso al test (TAP)** consente di accedere alla logica di test JTAG di un componente. Sono necessari quattro segnali; `TRST` è opzionale:<sup>[[1]](#references)</sup>

- Ingresso del clock di test (**TCK**) TCK è il **clock** che determina la frequenza con cui il controller TAP esegue una singola azione (in altre parole, passa allo stato successivo della macchina a stati).
- Ingresso di selezione della modalità di test (**TMS**) TMS controlla la **macchina a stati finiti**. A ogni impulso del clock, il controller TAP JTAG del dispositivo controlla la tensione sul pin TMS. Se la tensione è inferiore a una determinata soglia, il segnale è considerato basso e interpretato come 0; se invece è superiore a una determinata soglia, è considerato alto e interpretato come 1.
- Ingresso dei dati di test (**TDI**) Trasferisce in serie istruzioni o dati di test nel registro TAP selezionato. IEEE 1149.1 definisce il comportamento del trasferimento TAP, mentre i produttori definiscono le istruzioni opzionali e i registri di debug.
- Uscita dei dati di test (**TDO**) TDO è il pin che invia i **dati fuori dal chip**.
- Ingresso di reset del test (**TRST**) Il TRST opzionale riporta la macchina a stati finiti **in uno stato iniziale noto e valido**. In alternativa, mantenendo TMS a 1 per cinque cicli di clock consecutivi si attiva un reset, come avverrebbe con il pin TRST; per questo TRST è opzionale.

A volte riuscirai a trovare quei pin contrassegnati sul PCB. In altri casi potresti doverli **individuare**.

### <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Identificare i pin JTAG

Un’opzione rapida e progettata appositamente, ma relativamente costosa, per rilevare le porte JTAG è il **JTAGulator**, che può anche identificare i pinout UART.<sup>[[2]](#references)</sup>

Dispone di **24 canali** che possono essere collegati ai punti di test della scheda. Enumera le combinazioni di pin candidate usando scansioni **IDCODE** e **BYPASS** e segnala i canali corrispondenti ai segnali JTAG rilevati.

Un modo più economico, ma molto più lento, per identificare i pinout JTAG consiste nell’usare [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) caricato su un microcontrollore compatibile con Arduino.

Con **JTAGenum**, innanzitutto definisci i pin del microcontrollore usati per il probing. Consulta il relativo pinout, quindi collega quei pin ai punti di test candidati sulla scheda di destinazione.<sup>[[3]](#references)</sup>

Un **terzo metodo** per identificare i pin JTAG consiste nell’**ispezionare il PCB** alla ricerca di un’impronta nota. Alcune schede presentano un’impronta **Tag-Connect** , anche se Tag-Connect è un sistema di connettori che può trasportare JTAG, SWD, UART o un’altra interfaccia: non è di per sé una prova che i pin siano JTAG. Le schede tecniche dei componenti e le misurazioni di continuità possono quindi aiutare a identificare i segnali effettivi.<sup>[[5]](#references)</sup>

## SDW

SWD è l’interfaccia di debug a pacchetti a due pin di Arm.<sup>[[4]](#references)</sup>

L’interfaccia usa **SWDIO** bidirezionale per i dati e **SWCLK** per il clock. Molti dispositivi implementano una **porta di debug Serial Wire/JTAG (SWJ-DP)** che consente di scegliere tra SWD e JTAG su pin condivisi.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Gruppo di lavoro IEEE 1149.1 — JTAG e boundary scan](https://sagroups.ieee.org/1149/1/)
- [2] [Documentazione di JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [3] [JTAGenum — enumerazione dei pin JTAG con Arduino](https://github.com/cyphunk/JTAGenum/)
- [4] [Arm — Interfacce di debug a basso numero di pin per sistemi multidispositivo](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [5] [Tag-Connect — Impronte per cavi di debug e programmazione](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
