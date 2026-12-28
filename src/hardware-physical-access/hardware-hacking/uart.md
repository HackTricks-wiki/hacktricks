# UART

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

UART è un'interfaccia seriale asincrona che trasferisce un flusso di bit incorniciato senza un clock condiviso. Non confondere UART a livello logico con RS-232: RS-232 utilizza livelli di tensione diversi, spesso negativi, e richiede un ricetrasmettitore.<sup>[[1]](#references)[[3]](#references)</sup>

In genere, la linea viene mantenuta alta (al valore logico 1) mentre UART è nello stato di inattività. Quindi, per segnalare l'inizio di un trasferimento dati, il trasmettitore invia al ricevitore un bit di start, durante il quale il segnale viene mantenuto basso (al valore logico 0). Poi, il trasmettitore invia da cinque a otto bit di dati contenenti il messaggio effettivo, seguiti da un bit di parità facoltativo e da uno o due bit di stop (con valore logico 1), a seconda della configurazione. Il bit di parità, usato per il controllo degli errori, si incontra raramente nella pratica. Il bit (o i bit) di stop segna la fine della trasmissione.

La configurazione più comune è 8N1: otto bit di dati, nessuna parità e un bit di stop. UART invia per primo il bit meno significativo, quindi il carattere ASCII `C` (`0x43`) viene trasmesso così: start `0`; dati `1, 1, 0, 0, 0, 0, 1, 0`; stop `1`.<sup>[[1]](#references)</sup>

![UART: La configurazione più comune è 8N1: otto bit di dati, nessuna parità e un bit di stop. Per esempio, se volessimo inviare il carattere C, ovvero 0x43 in ASCII, con UART 8N1](<../../images/image (764).png>)

Strumenti hardware per comunicare con UART:

- Adattatore da USB a seriale
- Adattatori con chip CP2102 o PL2303
- Strumento multifunzione come: Bus Pirate, Adafruit FT232H, Shikra o Attify Badge

### <span class="translation-source-anchor" id="identifying-uart-ports"></span>Identificazione delle porte UART

Un tipico header di debug espone **TX**, **RX** e **GND**; può esporre anche un pin **Vcc/Vref** , il reset o pin di controllo del flusso. Vcc non è un segnale UART e normalmente dovrebbe essere usato solo come riferimento di tensione, non collegato come sorgente di alimentazione, a meno che non si conoscano lo schema della scheda e i requisiti di corrente.<sup>[[2]](#references)[[3]](#references)</sup>

Inizia con il dispositivo **spento** e scollegato:

- Individua **GND** in modalità continuità, verificandolo rispetto a un piano di massa noto, alla schermatura del connettore o alla massa dell'alimentazione. Non usare mai la modalità continuità/resistenza su una scheda alimentata.
- Prima di alimentare il dispositivo, passa alla modalità tensione CC. Misura i pin candidati rispetto alla massa per identificare la tensione logica. Un'alimentazione stabile potrebbe essere Vcc/Vref; non presumere che sia sicuro collegarla.
- Osserva i pin candidati con un analizzatore logico o un oscilloscopio durante l'avvio. **TX** è comunemente inattivo alto e presenta raffiche di dati incorniciati. Un multimetro può mostrare una fluttuazione media, ma non consente di verificare la struttura dei frame o la velocità di trasmissione.
- **RX** potrebbe rimanere inattivo e non è possibile identificarlo in sicurezza solo perché è accanto a TX. Segui le piste del PCB, consulta la scheda tecnica del SoC o usa un analizzatore ad alta impedenza prima di pilotarlo.

Scambiare TX e RX normalmente non consente la comunicazione; confondere alimentazione, massa o livelli dei segnali può danneggiare permanentemente il dispositivo o l'adattatore. Collega prima la massa e inizia in modalità **solo ricezione** (TX del dispositivo a RX dell'adattatore).

I produttori potrebbero omettere l'header, lasciare non popolati i resistori in serie, disabilitare la console nel firmware o esporre solo TX. Traccia i pad di test e le piazzole delle resistenze nelle vicinanze fino al SoC e aggiungi un collegamento temporaneo ad alta impedenza solo dopo aver verificato il livello elettrico. La presenza di una garanzia non implica che debba esserci una UART accessibile.

### <span class="translation-source-anchor" id="recovering-a-low-looking-tx-pad"></span>Recuperare un pad TX apparentemente a livello basso

Il fatto che un pad TX etichettato rimanga a livello basso in una prima acquisizione all’oscilloscopio non basta a escludere la presenza di una UART. Dopo aver verificato la tensione logica del dispositivo e la massa comune, prova un debole pull-up (nell’esempio documentato sono stati usati **10 kΩ a 3,3 V**) e ripeti l’acquisizione mentre premi i pulsanti o avvii il dispositivo. Usa solo il rail logico verificato del dispositivo; non collegare un pull-up a un segnale sconosciuto o pilotato attivamente. Se compaiono transizioni con framing, misura il periodo di bit pulito più breve per stimare il baud rate prima di collegare il pad, solo in ricezione, a un adattatore seriale. Nell’esempio, questo ha permesso di recuperare i log degli eventi dei pulsanti a 115200 baud, ma non ha consentito di estrarre un dump del firmware.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-the-uart-baud-rate"></span>Identificare il baud rate della UART

Il modo più semplice per identificare il baud rate corretto è osservare l’**uscita del pin TX e provare a leggere i dati**. Se i dati ricevuti non sono leggibili, passa al baud rate successivo possibile finché i dati non diventano leggibili. Per farlo puoi usare un adattatore da USB a seriale o un dispositivo multifunzione come Bus Pirate, insieme a uno script di supporto, ad esempio [baudrate.py](https://github.com/devttys0/baudrate/). I baud rate più comuni sono 9600, 38400, 19200, 57600 e 115200.

> [!CAUTION]
> È importante notare che in questo protocollo bisogna collegare il TX di un dispositivo all’RX dell’altro!

### <span class="translation-source-anchor" id="automating-boot-time-uart-capture-with-scpi"></span>Automatizzare l’acquisizione UART all’avvio con SCPI

Se l’output di avvio è breve o il pad TX è ancora sconosciuto, automatizza gli avvii ripetuti invece di azionare manualmente l’alimentatore e l’oscilloscopio. Collega un alimentatore programmabile con limitazione di corrente all’ingresso di alimentazione verificato del dispositivo. Sonda ogni pad TX candidato con un ingresso dell’oscilloscopio ad alta impedenza e una massa comune; non pilotare il pad.<sup>[[5]](#references)</sup>

VISA apre sessioni strumentali seriali o Ethernet, mentre SCPI controlla l’uscita, il trigger e la lettura della forma d’onda.<sup>[[5]](#references)[[6]](#references)</sup> Installa `pyvisa` e `pyvisa-py` (oltre a `pyserial` per le risorse VISA seriali); `ResourceManager('@py')` seleziona esplicitamente il backend Python.<sup>[[5]](#references)[[7]](#references)</sup> Sostituisci le stringhe delle risorse e i comandi con quelli supportati dagli strumenti in uso.<sup>[[5]](#references)</sup>

Nell’esempio con il Rigol MSO5000, arma un trigger a fronte di discesa singolo prima di alimentare la scheda: un TX UART normalmente alto scende per primo sul bit di start.<sup>[[5]](#references)</sup> Imposta la soglia del trigger tra i livelli alto a riposo e basso misurati, e imposta la base dei tempi in modo che copra l’intervallo di avvio che interessa.<sup>[[5]](#references)[[6]](#references)</sup> `:TRIG:HOLD` può sopprimere i fronti ripetuti nelle acquisizioni continue, ma non sostituisce la verifica che un’acquisizione single-shot sia stata effettivamente completata.<sup>[[5]](#references)</sup> Il codice seguente acquisisce un avvio e salva sia i campioni come byte senza segno sia i relativi metadati di scalatura; allo scadere del timeout, il dispositivo viene spento invece di attendere all’infinito.<sup>[[5]](#references)[[6]](#references)</sup>

<details>
<summary>Accensione con PyVISA e acquisizione di forme d’onda UART a colpo singolo</summary>

```python
import time
from pathlib import Path
import pyvisa

rm = pyvisa.ResourceManager('@py')
psu = rm.open_resource('ASRL/dev/ttyUSB0::INSTR')
scope = rm.open_resource('TCPIP::192.0.2.10::INSTR')
psu.baud_rate = 115200
scope.timeout = 5000
try:
    print(psu.query('*IDN?').strip(), scope.query('*IDN?').strip())
    psu.write('OUTP OFF')
    psu.write('SOUR:VOLT 3.3')
    psu.write('SOUR:CURR 0.5')
    for cmd in (':CHAN1:DISP ON', ':CHAN1:SCAL 0.5',
                ':TIM:MAIN:SCAL 0.05', ':TRIG:MODE EDGE',
                ':TRIG:EDGE:SOUR CHAN1', ':TRIG:EDGE:LEV 1.5',
                ':TRIG:EDGE:SLOP NEG'):
        scope.write(cmd)
    scope.write(':SING')
    psu.write('OUTP ON')
    deadline = time.monotonic() + 30
    while scope.query(':TRIG:STAT?').strip() != 'STOP':
        if time.monotonic() >= deadline:
            raise TimeoutError('No single-shot trigger')
        time.sleep(0.5)
    scope.write(':WAV:SOUR CHAN1')
    scope.write(':WAV:MODE RAW')
    scope.write(':WAV:FORM BYTE')
    preamble = scope.query(':WAV:PRE?').strip()
    points = int(preamble.split(',')[2])
    scope.write(f':WAV:POIN {points}')
    scope.write(':WAV:STAR 1')
    scope.write(f':WAV:STOP {points}')
    scope.timeout = 120000
    raw = scope.query_binary_values(':WAV:DATA?', datatype='B', container=bytes)
    if len(raw) != points:
        raise ValueError('Incomplete waveform; use instrument-specific batch reads')
    Path('capture.bin').write_bytes(raw)
    Path('capture_preamble.txt').write_text(preamble + '\n')
finally:
    psu.write('OUTP OFF')
    scope.close()
    psu.close()
    rm.close()
```

</details>

Per esaminare i pad, ripetere l’acquisizione a colpo singolo dopo aver spostato la sonda, oppure lasciare aperta la sessione dell’alimentatore e commutarne l’uscita con un tempo di attesa all’avvio e un intervallo di spegnimento. Riarmare l’oscilloscopio prima di ogni accensione, in modo che ogni file corrisponda a un avvio e a un pad.<sup>[[5]](#references)</sup>

Il preambolo Rigol è `<format>,<type>,<points>,<count>,<xincrement>,...`.<sup>[[6]](#references)</sup> Il **terzo** valore indica il numero di punti, non la frequenza di campionamento come riportato nell’articolo.<sup>[[5]](#references)[[6]](#references)</sup> Nel suo esempio, punti `25,000,000` e `xincrement = 2e-8` secondi implicano `1 / xincrement = 50,000,000` campioni al secondo, non 25 MSa/s.<sup>[[5]](#references)[[6]](#references)</sup> Conservare il preambolo insieme al file binario e verificare che la lunghezza dei dati letti corrisponda a `<points>`; la guida descrive la lettura segmentata/a lotti per le acquisizioni di grandi dimensioni.<sup>[[6]](#references)</sup>

Per decodificare il segnale acquisito, importare `capture.bin` in PulseView come **Dati analogici grezzi senza intestazione**, scegliere valori senza segno a 8 bit (`U8`), e inserire la frequenza di campionamento calcolata da `xincrement`.<sup>[[5]](#references)[[6]](#references)</sup> Applicare **Logica tramite soglia** al canale analogico, scegliendo una soglia tra i valori di campionamento basso e alto.<sup>[[5]](#references)</sup> Misurare la larghezza di un bit di start pulito per stimare la velocità di trasmissione (circa 17,36 µs a 57.600 baud), quindi applicare il decodificatore UART di PulseView e verificare che più frame vengano decodificati in modo coerente.<sup>[[5]](#references)</sup> Un solo fronte di discesa non dimostra che un pad sia UART.

## <span class="translation-source-anchor" id="cp210x-uart-to-tty-adapter"></span>Adattatore CP210X da UART a TTY

I bridge USB-UART CP210x sono presenti in molte schede di prototipazione e in adattatori economici. I moduli più comuni espongono i pin di alimentazione insieme a GND, RXD e TXD, ma i connettori e i livelli I/O variano. Verificare la tensione effettiva consultando lo schema della scheda o la scheda tecnica. Di solito collegare solo GND e l’RX dell’adattatore al TX del dispositivo; collegare il TX dell’adattatore all’RX del dispositivo solo dopo aver verificato la sola ricezione. Non collegare il pin di alimentazione a 5 V/3,3 V dell’adattatore, a meno che non si intenda alimentare un dispositivo di cui è stata verificata la compatibilità.<sup>[[3]](#references)</sup>

Se l’adattatore non viene rilevato, verificare che nel sistema host siano installati i driver CP210X. Una volta rilevato e collegato l’adattatore, si possono usare strumenti come picocom, minicom o screen.

Per elencare i dispositivi collegati ai sistemi Linux/MacOS:

```
ls /dev/
```

Per interagire in modo basilare con l’interfaccia UART, usare il seguente comando:

```
picocom /dev/<adapter> --baud <baudrate>
```

Per minicom, usare il seguente comando per configurarlo:

```
minicom -s
```

Configurare impostazioni come la velocità di trasmissione e il nome del dispositivo nell’opzione `Serial port setup`.

Dopo la configurazione, eseguire `minicom` per aprire la console UART.

## <span class="translation-source-anchor" id="uart-via-arduino-uno-r3-removable-atmel-328p-chip-boards"></span>UART tramite Arduino UNO R3 (schede con chip Atmel 328p rimovibile)

Se non sono disponibili adattatori seriali da UART a USB, si può ricorrere a un rapido espediente con Arduino UNO R3. Poiché Arduino UNO R3 è solitamente facile da reperire, può far risparmiare molto tempo.

Arduino UNO R3 integra sulla scheda un adattatore da USB a seriale. Per ottenere una connessione UART, basta rimuovere dalla scheda il microcontrollore Atmel 328p. Questo espediente funziona con le varianti di Arduino UNO R3 che non hanno l’Atmel 328p saldato sulla scheda (in questo modello viene usata la versione SMD). Collega il pin RX di Arduino (pin digitale 0) al pin TX dell’interfaccia UART e il pin TX di Arduino (pin digitale 1) al pin RX dell’interfaccia UART.

Usa il **Monitor seriale** dell’IDE Arduino oppure un terminale dedicato alla velocità di trasmissione appropriata. I segnali seriali dell’Uno R3 classico usano una logica a 5 V: usa quindi un convertitore di livello o un partitore prima di collegarli a un dispositivo a 3,3 V o a tensione inferiore.

## Bus Pirate

La trascrizione seguente usa l’interfaccia legacy del firmware Bus Pirate per monitorare l’output UART. Le versioni più recenti del firmware Bus Pirate usano comandi come `m uart`, `{`/`}`, `monitor` o `bridge`; consulta la documentazione della versione installata.<sup>[[2]](#references)</sup>

```bash
# Check the modes
UART>m
1. HiZ
2. 1-WIRE
3. UART
4. I2C
5. SPI
6. 2WIRE
7. 3WIRE
8. KEYB
9. LCD
10. PIC
11. DIO
x. exit(without change)

# Select UART
(1)>3
Set serial port speed: (bps)
 1. 300
 2. 1200
 3. 2400
 4. 4800
 5. 9600
 6. 19200
 7. 38400
 8. 57600
 9. 115200
10. BRG raw value

# Select the speed the communication is occurring on (you BF all this until you find readable things)
# Or you could later use the macro (4) to try to find the speed
(1)>5
Data bits and parity:
 1. 8, NONE *default
 2. 8, EVEN
 3. 8, ODD
 4. 9, NONE

 # From now on pulse enter for default
(1)>
Stop bits:
 1. 1 *default
 2. 2
(1)>
Receive polarity:
 1. Idle 1 *default
 2. Idle 0
(1)>
Select output type:
 1. Open drain (H=Hi-Z, L=GND)
 2. Normal (H=3.3V, L=GND)

(1)>
Clutch disengaged!!!
To finish setup, start up the power supplies with command 'W'
Ready

# Start
UART>W
POWER SUPPLIES ON
Clutch engaged!!!

# Use macro (2) to read the data of the bus (live monitor)
UART>(2)
Raw UART input
Any key to exit
Escritura inicial completada:
AAA Hi Dreg! AAA
waiting a few secs to repeat....
```

## <span class="translation-source-anchor" id="dumping-firmware-with-uart-console"></span>Dump del firmware tramite console UART

Una console UART consente di accedere durante l’esecuzione ai log di avvio e, talvolta, a una shell del bootloader o del sistema operativo. Anche una console di sola lettura rivela mappe di memoria, driver della memoria flash, parametri di avvio, layout delle partizioni e versioni del firmware. Il firmware può risiedere in una memoria SPI NOR/NAND, eMMC o un altro dispositivo; in genere non viene eseguito da una EEPROM e i file scritti su un file system persistente montato non scompaiono necessariamente al riavvio.

Esistono diversi metodi di acquisizione; la sezione SPI tratta le letture dirette dalla memoria flash esterna. L’acquisizione assistita dalla console può essere meno invasiva se il bootloader offre già un comando di lettura sicuro, ma qualsiasi interruzione dell’avvio o comando per la memoria flash può compromettere la disponibilità. Registra quindi lo stato iniziale ed evita le operazioni di scrittura o cancellazione.

Il dump del firmware assistito dalla console inizia spesso interrompendo un bootloader. Molti dispositivi Linux embedded usano **Das U-Boot**, ma altri usano bootloader proprietari o disabilitano la console interattiva.

Per verificare la presenza di un bootloader interattivo, collega il percorso di ricezione UART e il terminale mentre il dispositivo è spento, avvia la registrazione e accendilo. Segui il prompt di autoboot visualizzato: a seconda della build, per interromperlo potrebbe essere necessario premere un tasto, digitare una breve sequenza oppure potrebbe essere del tutto disabilitato.

Se riesci a interromperlo, usa `help`, `printenv` e i comandi di esplorazione in sola lettura per comprendere il layout della memoria e dello spazio di archiviazione di quel produttore prima di accedere agli indirizzi.

In U-Boot, `md` visualizza la **memoria indirizzabile**, non automaticamente “la EEPROM”. Per prima cosa usa i comandi specifici della scheda, come `mtd list`, `sf probe`, `mmc info`, `part list`, le variabili d’ambiente, e i log di avvio per individuare l’indirizzo mappato corretto o caricare in RAM una regione della memoria flash. Quindi visualizza un intervallo noto byte per byte:<sup>[[4]](#references)</sup>

```
md.b <address> <byte_count>
```

Registra l’output seriale prima di iniziare. L’output di `md.b` contiene indirizzi e una colonna ASCII, quindi è una rappresentazione testuale e non un’immagine ROM grezza.

Rimuovi le colonne degli indirizzi e dell’ASCII, concatena solo i campi dei byte espressi in esadecimale e decodificali in binario (ad esempio con `xxd -r -p`). Verifica il numero di byte previsto e registra un hash prima dell’analisi:

```
xxd -r -p firmware.hex > firmware.bin
sha256sum firmware.bin
binwalk -e firmware.bin
```

Binwalk identifica quindi le firme note nel file binario ricostruito. Una lettura diretta della memoria flash tramite l’interfaccia SPI/eMMC/NAND appropriata è in genere più rapida e meno soggetta a errori quando la console non è in grado di trasferire dati in modo affidabile.

U-Boot potrebbe disabilitare l’interruzione, richiedere una sequenza di tasti specifica del produttore o bloccare i comandi per la memoria o la memoria flash. Segui il prompt di autoboot e il log di avvio invece di inviare caratteri alla cieca. Se non è possibile interrompere la console, conserva il log di avvio e passa a un metodo di acquisizione del firmware non invasivo.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Manuale di riferimento della famiglia Microchip PIC32 - UART](https://ww1.microchip.com/downloads/en/DeviceDoc/60001107H.pdf)
- [2] [Documentazione Bus Pirate - modalità UART e limiti elettrici](https://docs.buspirate.com/docs/command-reference/#uart)
- [3] [Scheda tecnica Silicon Labs - CP2102C](https://www.silabs.com/documents/public/data-sheets/cp2102c-datasheet.pdf)
- [4] [Documentazione U-Boot - comando di visualizzazione della memoria `md`](https://docs.u-boot.org/en/latest/usage/cmd/md.html)
- [5] [VoidStar Security — SCPI e strumentazione hardware per il reverse engineering, parte 1](https://voidstarsec.com/blog/scpi-and-hardware-instrumentation-for-reverse-engineers-part-1)
- [6] [Guida alla programmazione di Rigol MSO5000](https://www.batronix.com/files/Rigol/Oszilloskope/MSO5000/MSO5000_ProgrammingGuide_EN-V2.0.pdf)
- [7] [PyVISA — Configurazione del backend](https://pyvisa.readthedocs.io/en/latest/introduction/configuring.html)
- [8] [VoidStar Security — Ripasso dell'hacking hardware, parte 2](https://voidstarsec.com/blog/brushing-up-part-2)

{{#include ../../banners/hacktricks-training.md}}
