# SPI

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

SPI (Serial Peripheral Interface, interfaccia periferica seriale) è un bus seriale sincrono comunemente usato per la comunicazione a breve distanza tra circuiti integrati. Un controller fornisce il clock e seleziona una periferica, ad esempio una EEPROM, un sensore o un dispositivo di controllo, tramite un segnale di selezione del chip.<sup>[[1]](#references)</sup>

Più periferiche possono condividere le linee di clock e dati, normalmente con una linea di selezione del chip separata per ciascuna periferica. Il controller coordina i trasferimenti; normalmente le periferiche non comunicano direttamente tra loro tramite il bus SPI. La polarità e la temporizzazione della selezione del chip dipendono dal dispositivo; la selezione attiva a livello basso è comune, ma non universale. SPI non definisce il rilevamento dei dispositivi, gli indirizzi, i comandi né una lunghezza massima unica per i trasferimenti: consulta sempre la scheda tecnica del dispositivo di destinazione.<sup>[[1]](#references)</sup>

MOSI/COPI trasporta i dati dal controller alla periferica, mentre MISO/CIPO trasporta i dati dalla periferica al controller. I dati possono essere trasmessi simultaneamente in entrambe le direzioni. La relazione tra un comando, un indirizzo, i cicli fittizi e i dati restituiti è definita dalla periferica, non da SPI, e dipende dalla polarità e dalla fase del clock (modalità 0–3). Non dare per scontato che l'output inizi esattamente un ciclo di clock dopo la fine dell'input.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dumping-firmware-from-eeproms"></span>Estrazione del firmware dalle EEPROM

L'estrazione del firmware può essere utile per analizzarlo e individuare vulnerabilità. L'immagine corretta potrebbe non essere disponibile online o potrebbe differire in base al modello, alla revisione hardware o alla versione; estrarla direttamente dal dispositivo fisico fornisce quindi un obiettivo di valutazione esatto.

Una console seriale può essere utile, ma il suo file system potrebbe essere di sola lettura e il dispositivo di destinazione potrebbe non disporre di strumenti di analisi, comprese le utilità necessarie per inviare o ricevere traffico di test o estrarre comodamente i file binari. Un'immagine offline conserva l'intero layout della memoria flash e consente l'estrazione del file system e il reverse engineering senza modificare il dispositivo in esecuzione.

Durante una valutazione fisica autorizzata, un dump verificato può anche supportare test controllati di modifica e riscrittura della memoria flash. Ciò include la modifica di file o l'inserimento di un payload di test/backdoor per dimostrare la persistenza a livello firmware. Conserva più letture corrispondenti e l'immagine originale prima di qualsiasi scrittura: una tensione, una selezione del chip, un layout o un'immagine errati possono rendere inutilizzabile il dispositivo.

### <span class="translation-source-anchor" id="ch341a-eeprom-programmer-and-reader"></span>Programmatore e lettore EEPROM CH341A

Questo economico strumento USB può eseguire il dump e riscrivere dispositivi compatibili con EEPROM seriale e memoria flash SPI. È comunemente usato con i chip di memoria flash SPI NOR che memorizzano il firmware BIOS/UEFI dei PC ed è pratico quando il tempo di accesso fisico è limitato.

![disegno](../../images/board_image_ch341a.jpg)

Collega la memoria flash al CH341A, quindi collega il programmatore al computer. Se il programmatore non viene rilevato, controlla il cavo USB, i permessi del sistema operativo e il driver CH341A appropriato prima di cercare problemi nel chip di destinazione. Verifica la tensione del chip, il pin 1, il cablaggio dell'adattatore e l'uscita del programmatore consultando le schede tecniche o usando un multimetro: **non** fare affidamento su regole come posizionare VCC sul lato opposto al connettore USB. Un orientamento errato o l'applicazione di 5 V a un componente da 3,3/1,8 V possono distruggerlo. Le letture in-circuit possono fallire anche perché il resto della scheda carica o alimenta il bus.<sup>[[2]](#references)</sup>

![disegno](../../images/connect_wires_ch341a.jpg) ![disegno](../../images/eeprom_plugged_ch341a.jpg)

Per leggere il chip, usa software come `flashrom` o G-Flash. G-Flash è un'interfaccia grafica minimale e può rilevare automaticamente i dispositivi compatibili; questo può essere comodo durante un'acquisizione rapida, ma verifica personalmente il modello e la tensione rilevati. Specifica il programmatore esatto e, quando necessario, il modello esatto del chip; esegui almeno due letture e confrontane gli hash prima di considerare affidabile un dump.<sup>[[2]](#references)</sup>

![disegno](../../images/connected_status_ch341a.jpg)

Dopo aver scaricato il firmware, l'analisi può essere eseguita sui file binari. Per estrarre molte informazioni sul firmware e sull'intero file system si possono usare strumenti come strings, hexdump, xxd, binwalk e altri.

Per una prima analisi, Binwalk può cercare firme note ed estrarre i contenuti incorporati supportati:

```
binwalk -e <filename>
```

Il file di output può avere estensione `.bin`, `.rom` o un'altra; l'estensione non determina il formato.

> [!CAUTION]
> Tieni presente che l'estrazione del firmware è un processo delicato e richiede molta pazienza. Qualsiasi errore di manipolazione può potenzialmente corrompere il firmware o persino cancellarlo completamente, rendendo inutilizzabile il dispositivo. Si consiglia di studiare il dispositivo specifico prima di tentare di estrarre il firmware.

### Bus Pirate + flashrom

![Programmatore e lettore EEPROM CH341A - Bus Pirate + flashrom: Bus Pirate + flashrom](<../../images/image (910).png>)

Alcune schede tecniche indicano i pin del dispositivo come `DI` e `DO`: in un collegamento flash convenzionale con una sola linea dati, **MOSI/COPI del controller si collega a DI** e **MISO/CIPO del controller si collega a DO**. Verifica la scheda tecnica del dispositivo, perché nei componenti con I/O duale/quad i pin vengono riutilizzati in altre modalità.

![Programmatore e lettore EEPROM CH341A - Bus Pirate + flashrom: Tieni presente che, anche se il PINOUT del Bus Pirate indica i pin MOSI e MISO da collegare a SPI, alcuni SPI potrebbero...](<../../images/image (360).png>)

In Windows o Linux puoi usare il programma [**`flashrom`**](https://www.flashrom.org/Flashrom) per scaricare il contenuto della memoria flash eseguendo un comando simile a:

```bash
# In this command we are indicating:
# -VV Verbose
# -c <chip> Exact chip model (omit it to let flashrom probe candidates)
# -p <programmer> Programmer configuration; here, the Bus Pirate connection
# -r <file> Image to save in the filesystem
flashrom -VV -c "W25Q64.V" -p buspirate_spi:dev=COM3 -r flash_content.img
```

La documentazione recente di Bus Pirate mostra anche i parametri opzionali `serialspeed` e `spispeed`. Se i cavi sono lunghi o il carico in-circuit rende instabili le letture, inizia con impostazioni conservative.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="in-circuit-reads-when-the-controller-shares-the-flash-bus"></span>Letture in-circuit quando il controller condivide il bus flash

Una clip SOIC può alimentare il resto del PCB tramite l'alimentazione della flash. Se in questo caso l'MCU è alimentato e accede allo stesso chip, le sue trasmissioni SPI possono entrare in conflitto con quelle del programmatore esterno. Pertanto, il risultato `No EEPROM/flash device found` non dimostra che la flash sia assente o non supportata. Controlla prima la piedinatura, la tensione e il contatto, poi verifica se anche il controller sulla scheda è attivo.<sup>[[4]](#references)</sup>

Se è disponibile un pad di test per il reset, verifica con un multimetro la polarità e la tensione prima di attivarlo. Tenere l'MCU in reset può lasciare accessibile la flash e al contempo arrestare l'host SPI concorrente. Le alternative sono dissaldare il chip o registrare passivamente le letture dell'MCU; quest'ultima opzione non consente di accedere alle aree non lette né di scrivere sul chip, e il cablaggio aggiuntivo delle sonde può interferire con un bus veloce. Un intervento sull’oscillatore o sulla modalità di avvio è specifico per il target, non sostituisce la verifica dello schema e dei segnali.<sup>[[4]](#references)</sup>

Con l’MCU mantenuto inattivo, un Raspberry Pi con interfaccia `spidev` abilitata può leggere tramite il programmatore `linux_spi` di flashrom. Sostituire `-p` per usare un adattatore diverso. Ripetere la lettura e confrontare gli hash prima di considerarla attendibile; il rilevamento automatico SFDP e una lettura riuscita **non** dimostrano che le operazioni di cancellazione, scrittura, o protezione dalla scrittura funzionino su un componente altrimenti non supportato.<sup>[[4]](#references)[[2]](#references)</sup>

```bash
sudo flashrom -p linux_spi:dev=/dev/spidev0.0 -r flash-1.bin
sudo flashrom -p linux_spi:dev=/dev/spidev0.0 -r flash-2.bin
sha256sum flash-1.bin flash-2.bin
```

### <span class="translation-source-anchor" id="reconstructing-spi-flash-reads-with-a-logic-analyzer"></span>Ricostruzione delle letture della memoria flash SPI con un analizzatore logico

Quando non è possibile eseguire una lettura attiva, acquisire chip select, clock, dati dal controller alla flash e dati dalla flash al controller durante l’avvio o un’azione dell’interfaccia utente scelta. In PulseView, individuare prima l’intervallo attivo del chip select e il clock, quindi configurare i canali dati del decodificatore SPI in base al pinout della flash e verificare che a un comando/indirizzo plausibile seguano byte restituiti. Esportare i byte **MISO/uscita flash** con Binary Decoder Output View e conservare gli indirizzi di lettura decodificati, così da poter collocare ogni risposta all’offset corrispondente nella flash. Acquisire solo le letture richieste dai menu produce solo le regioni richieste, non un’immagine flash completa; non concatenare le risposte come se fossero contigue senza aver verificato gli indirizzi.<sup>[[4]](#references)</sup>

Se un dump sembra contenere grafica anziché codice eseguibile, proseguire con il [triage delle risorse grafiche grezze](../firmware-analysis/#raw-display-assets-in-external-flash).<sup>[[4]](#references)</sup>

#### <span class="translation-source-anchor" id="scapy-and-mixed-spiqspi-captures"></span>Scapy e acquisizioni SPI/QSPI miste

Per sonde senza etichette, distinguere MOSI da MISO osservando la linea che trasporta l’opcode prima dei dati di risposta, quindi verificare il comando nella scheda tecnica della flash. Gli impulsi più brevi di un ciclo di clock potrebbero essere rumore della sonda, non bit campionati; inoltre, i cavi aggiuntivi delle clip possono rendere inaffidabili le acquisizioni ad alta velocità.<sup>[[5]](#references)</sup>

L’esportazione CSV SPI di Saleae usa `enable` e `disable` per delimitare un intervallo di chip select, con i byte MOSI/MISO nelle righe `result`. Raggruppare i byte per intervallo prima di decodificarli; concatenare tutti i dati MISO fa perdere gli indirizzi delle transazioni.<sup>[[5]](#references)</sup> Un `Packet` Scapy può modellare l’intestazione MOSI con un opcode `ByteEnumField` e campi condizionali per l’indirizzo e i byte dummy. Nelle letture NOR a 24 bit, `0x03` comprende un opcode e tre byte di indirizzo, mentre `0x0B` aggiunge un byte dummy. `len(req.self_build())` restituisce la lunghezza dell’intestazione modellata: in una lettura a singola linea, `miso[header_length:]` contiene la risposta della flash, mentre i dati MOSI successivi all’intestazione sono dati indifferenti dal lato del controller.<sup>[[5]](#references)</sup> Collocare le risposte agli indirizzi decodificati in un’immagine riempita di `0xFF` e tenere traccia separata degli offset coperti. Un byte non osservato non dimostra che in quella posizione la flash contenesse `0xFF`.<sup>[[5]](#references)[[6]](#references)</sup>

Una lettura `0x6B` (1-1-4) di tipo W25Q usa una linea per l’opcode e l’indirizzo, ma IO0–IO3 per i dati di risposta. L’attività sui pin `/WP` e `/HOLD` precedentemente usati è un indizio più forte del passaggio alla modalità quad rispetto al solo aumento della frequenza di clock; un analizzatore a singola linea può decodificare in modo errato la risposta quad.<sup>[[5]](#references)</sup> Esportare quella fase con un analizzatore QSPI configurato per le larghezze di linea e i cicli dummy del comando, quindi unire le letture a singola e quad linea in base all’indirizzo flash.<sup>[[5]](#references)[[7]](#references)</sup> `spidump` rileva automaticamente entrambi i formati di esportazione, scarta le letture decodificate con una larghezza di linea errata e segnala la copertura delle letture.<sup>[[6]](#references)</sup> Dal repository, dopo aver installato le dipendenze, unire le acquisizioni con:<sup>[[6]](#references)</sup>

```bash
python main.py single_lane_boot.csv --merge quad_boot.txt -o recovered_flash.bin -v
```

Il risultato resta un’osservazione sparsa, non un dump completo del chip.<sup>[[5]](#references)[[6]](#references)</sup> Per esaminare separatamente le scritture, correlare write-enable `0x06`, polling dello stato `0x05`, opcode di cancellazione e comandi di programmazione pagina `0x02`. I dati di programmazione pagina seguono l’indirizzo su MOSI e non sono inclusi nella ricostruzione basata sulle sole letture.<sup>[[5]](#references)</sup> Analizzare l’immagine risultante con [l’analisi del firmware](../firmware-analysis/), conservando le informazioni sulla copertura delle letture.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Analog Devices — Introduzione all’interfaccia SPI](https://www.analog.com/en/resources/analog-dialogue/articles/introduction-to-spi-interface.html)
- [2] [Manuale di flashrom — programmatore SPI CH341A e opzioni di lettura/scrittura](https://flashrom.org/classic_cli_manpage.html)
- [3] [Documentazione di Bus Pirate — flashrom](https://docs.buspirate.com/docs/software/flashrom/)
- [4] [VoidStar Security — Ripasso di hacking hardware, parte 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [5] [VoidStar Security — Estendere Scapy per il reverse engineering hardware](https://voidstarsec.com/blog/scapy-spi-reconstruction)
- [6] [spidump — acquisizione e ricostruzione di tracce SPI/QSPI](https://github.com/wrongbaud/spidump)
- [7] [Analizzatore QSPI per Saleae Logic/KingstVIS](https://github.com/AddioElectronics/QSPI-Analyzer)

{{#include ../../banners/hacktricks-training.md}}
