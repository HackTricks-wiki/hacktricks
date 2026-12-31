# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG e SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG e boundary scan

JTAG (IEEE 1149.1) supporta il test boundary-scan tramite celle posizionate attorno ai pin I/O di un dispositivo. Molti processori espongono inoltre funzioni di debug specifiche del produttore attraverso lo stesso Test Access Port (TAP); il boundary scan e il debug della CPU sono usi correlati di JTAG, ma non sono sinonimi.<sup>[[7]](#references)</sup>

Lo standard JTAG definisce **comandi specifici per eseguire scansioni boundary-scan**, tra cui:

- **BYPASS** seleziona un registro di bypass a un bit, così da poter raggiungere gli altri dispositivi di una catena di scansione con un overhead minimo.
- **SAMPLE/PRELOAD** acquisisce i valori dei pin durante il normale funzionamento e può precaricare il registro boundary-scan prima di un’altra istruzione.
- **EXTEST** imposta e legge gli stati dei pin.

Può inoltre supportare altri comandi, come:

- **IDCODE** per identificare un dispositivo
- **INTEST** per il test interno del dispositivo

Potresti incontrare queste istruzioni usando uno strumento come JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>La porta di accesso al test

Il **Test Access Port (TAP)** consente di accedere alla logica di test JTAG di un componente. Sono necessari quattro segnali e `TRST` è opzionale:<sup>[[7]](#references)</sup>

- Ingresso del clock di test (**TCK**) TCK è il **clock** che determina la frequenza con cui il controller TAP esegue una singola azione (in altre parole, passa allo stato successivo della macchina a stati).
- Ingresso di selezione della modalità di test (**TMS**) TMS controlla la **macchina a stati finiti**. A ogni impulso del clock, il controller TAP JTAG del dispositivo controlla la tensione sul pin TMS. Se la tensione è inferiore a una determinata soglia, il segnale è considerato basso e interpretato come 0; se invece è superiore a una determinata soglia, è considerato alto e interpretato come 1.
- Ingresso dei dati di test (**TDI**) Trasferisce in serie istruzioni o dati di test nel registro TAP selezionato. IEEE 1149.1 definisce il comportamento del trasferimento TAP, mentre i produttori definiscono le istruzioni opzionali e i registri di debug.
- Uscita dei dati di test (**TDO**) TDO è il pin che invia i **dati fuori dal chip**.
- Ingresso di reset del test (**TRST**) Il TRST opzionale riporta la macchina a stati finiti **in uno stato iniziale noto e valido**. In alternativa, mantenendo TMS a 1 per cinque cicli di clock consecutivi si attiva un reset, come avverrebbe con il pin TRST; per questo TRST è opzionale.

A volte riuscirai a trovare quei pin contrassegnati sul PCB. In altri casi potresti doverli **individuare**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Debug seriale via cavo (SWD)

SWD è l'interfaccia di debug a due pin e basata su pacchetti di Arm.<sup>[[10]](#references)</sup>

L'interfaccia usa **SWDIO** bidirezionale per i dati e **SWCLK** per il clock. Molti dispositivi implementano un **Serial Wire/JTAG Debug Port (SWJ-DP)** che consente di scegliere tra SWD e JTAG sui pin condivisi.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Ricerca dei pin più sicura e configurazione dell’hardware

- Per prima cosa, individua Vtref e GND con un multimetro. Molti adattatori richiedono Vtref per impostare la tensione di I/O.
- Traslazione dei livelli: preferisci traslatori bidirezionali progettati per segnali push-pull (le linee JTAG non sono open-drain). Evita i traslatori I2C a direzione automatica per JTAG.
- Adattatori utili: schede FT2232H/FT232H (ad es. Tigard), CMSIS-DAP, J-Link, ST-LINK (specifico del produttore), ESP-USB-JTAG (su ESP32-Sx). Collega almeno TCK, TMS, TDI, TDO, GND e Vtref; facoltativamente TRST e SRST.

Per un connettore non documentato, individua GND verificando la continuità con un piano di massa noto **mentre il dispositivo target è spento**. Dopo essere passato alla modalità tensione e averlo alimentato, non classificare come Vtref ogni pin con tensione alta: gli ingressi digitali alti possono apparire simili su un multimetro. Traccia i rail candidati fino ai condensatori di disaccoppiamento vicini e confronta le loro forme d’onda durante l’accensione e lo spegnimento con un oscilloscopio. Una salita o discesa più lenta, con andamento simile a quella di un condensatore, è un indizio di una rete di alimentazione/riferimento, ma verifica la tensione e il cablaggio prima di collegare una sonda con traslazione di livello. Su PiFex, è possibile selezionare un riferimento esterno a tensione inferiore per il target tramite `VCCA_IN`, anziché usare l’impostazione predefinita di 3.3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Identificare i pin JTAG

Un’opzione rapida e appositamente progettata, ma relativamente costosa, per rilevare porte JTAG è **JTAGulator**, che può anche identificare le piedinature UART.<sup>[[8]](#references)</sup>

Dispone di **24 canali** che possono essere collegati ai punti di test della scheda. Enumera le combinazioni di pin candidate usando scansioni **IDCODE** e **BYPASS** e segnala i canali corrispondenti ai segnali JTAG rilevati.

Un modo più economico, ma molto più lento, per identificare i pinout JTAG consiste nell’usare [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) caricato su un microcontrollore compatibile con Arduino.

Con **JTAGenum**, definisci innanzitutto i pin del microcontrollore di probing usati per l’enumerazione. Consulta la relativa piedinatura, quindi collega quei pin ai punti di test candidati sulla scheda target.<sup>[[9]](#references)</sup>

Un **terzo metodo** per identificare i pin JTAG consiste nell’**ispezionare il PCB** alla ricerca di un’impronta nota. Alcune schede presentano un’impronta **Tag-Connect** , anche se Tag-Connect è un sistema di connettori che può trasportare JTAG, SWD, UART o un’altra interfaccia: non è di per sé una prova che i pin siano JTAG. Le schede tecniche dei componenti e le misurazioni di continuità possono quindi permettere di identificare i segnali effettivi.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** è uno strumento che puoi caricare su un microcontrollore compatibile con Arduino o, in via sperimentale, su un Raspberry Pi per provare sistematicamente le piedinature JTAG sconosciute ed enumerare i registri di istruzione.<sup>[[3]](#references)</sup>

- Arduino: collega i pin digitali D2–D11 a un massimo di 10 pad/punti di test JTAG sospetti e GND di Arduino a GND del target. Alimenta il target separatamente, a meno che tu non sappia che il rail è sicuro. Preferisci una logica a 3.3 V (ad es. Arduino Due) oppure usa un traslatore di livello/resistenze in serie quando esegui il probing di target a 1.8–3.3 V.
- Raspberry Pi: la versione per Pi espone meno GPIO utilizzabili (quindi le scansioni sono più lente); controlla nel repository la mappatura dei pin e i vincoli attuali.

Dopo aver caricato il firmware, apri il monitor seriale a 115200 baud e invia `h` per visualizzare la guida. Flusso tipico:

- `l` trova i loopback per evitare falsi positivi
- `r` attiva o disattiva i pull-up interni, se necessario
- `s` scansione di TCK/TMS/TDI/TDO (e talvolta TRST/SRST)
- `y` forza gli IR per individuare opcode non documentati
- `x` istantanea boundary-scan degli stati dei pin

![JTAG - JTAGenum: x istantanea boundary-scan degli stati dei pin](<../../images/image (939).png>)

![JTAG - JTAGenum: x istantanea boundary-scan degli stati dei pin](<../../images/image (578).png>)

![JTAG - JTAGenum: x istantanea boundary-scan degli stati dei pin](<../../images/image (774).png>)



Se viene trovato un TAP valido, vedrai righe che iniziano con `FOUND!` e indicano i pin individuati.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Consigli di sicurezza per JTAGenum

- Collega sempre le masse e non pilotare mai pin sconosciuti con una tensione superiore a Vtref del target. In caso di dubbio, aggiungi resistenze in serie da 100–470 Ω ai pin candidati.
- Se il dispositivo usa SWD/SWJ invece di JTAG a 4 fili, JTAGenum potrebbe non rilevarlo; prova strumenti SWD o un adattatore che supporti SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Individuazione dei pin GPIO con go-jtagenum

Su un target alimentato, con massa comune verificata e tensione I/O compatibile, `go-jtagenum` può enumerare i segnali JTAG candidati dai GPIO di Raspberry Pi. La mappatura JSON `-pins` associa le etichette ai **numeri GPIO**, non alle posizioni fisiche sul connettore.<sup>[[5]](#references)</sup> Nell'esempio SSD, la prima scansione IDCODE ha inoltre segnalato una catena implausibilmente lunga di valori variabili: una linea TDO candidata variabile, da sola, non dimostra la presenza di un TAP valido. Verifica di nuovo un risultato plausibile con una scansione BYPASS, che sposta un pattern di bit noto da TDI a TDO attraverso il registro di bypass a un bit.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Per quella scheda, BYPASS ha confermato `TCK=10`, `TMS=14`, `TDI=9` e `TDO=15`; i pin aggiuntivi erano solo candidati **possibili** per nTRST. Se un candidato restituisce solo zeri o un pattern incoerente, controlla i contatti, l'alimentazione del target e le resistenze di pull-up, e i ritardi di clock/reset prima di assegnargli un segnale.<sup>[[4]](#references)[[5]](#references)</sup> Lo strumento accetta anche `-known-pins` insieme a `test_bypass` per ripetere il test con una mappatura recuperata.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Caratterizzare un TAP non documentato con UrJTAG

Aver individuato il pinout non basta a identificare gli opcode del registro di istruzione (IR) o le larghezze dei registri dati (DR) necessari per il debug. Con una build di UrJTAG che supporta il cavo GPIO di Raspberry Pi, imposta la mappatura recuperata ed esegui `idcode`, `detect` e poi `discover`. L'esempio SSD ha restituito un TAP, un IR a quattro bit e larghezze DR diverse per valori IR diversi. Una lunghezza DR pari a `-1` o “TDO bloccato a 0” non è una definizione di registro utilizzabile; esamina temporizzazione, cablaggio e istruzione selezionata invece di assegnargli una larghezza.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

Questa è una ricognizione del TAP, non l'identificazione automatica della CPU: confronta l'IDCODE ottenuto con la documentazione del dispositivo e con i target OpenOCD supportati. Il database locale dei produttori di UrJTAG potrebbe indicare come sconosciuto un ID altrimenti valido.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Primo contatto con OpenOCD (scansione e IDCODE)

OpenOCD è il software OSS de facto per JTAG/SWD. Con un adattatore supportato puoi eseguire la scansione della catena e leggere gli IDCODE:<sup>[[1]](#references)</sup>

- Esempio generico con un J-Link:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- USB-JTAG integrato nell’ESP32-S3 (non serve una sonda esterna):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Note

- Se ottieni un IDCODE «tutti 1/tutti 0», controlla il cablaggio, l’alimentazione, Vtref e che la porta non sia bloccata da fuse/byte delle opzioni.
- Per interagire manualmente con il TAP quando configuri catene sconosciute, consulta i comandi OpenOCD di basso livello `irscan`/`drscan`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Aggiungere a OpenOCD un target non documentato

Una volta noti l’ID TAP e la lunghezza IR, esamina gli script `cpu/`, `target/` e `board/` di OpenOCD per individuare un’**architettura CPU corrispondente**, quindi crea configurazioni separate per l’adattatore e il target.<sup>[[4]](#references)[[6]](#references)</sup> La mappatura GPIO del Pi e il target ARCv2 riportati di seguito sono l’esempio SSD verificato, non una configurazione JTAG universale. La scelta del target ARC e le impostazioni di debug erano ipotesi che hanno funzionato con questo dispositivo; su un’altra scheda, sostituiscile con l’ID, la lunghezza IR, l’architettura e i numeri GPIO misurati per il target.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

Esegui `openocd -f raspberrypi-io.cfg -f target.cfg` e verifica che l’esame del TAP riesca prima di leggere la memoria. L’esempio ha aperto Telnet sulla porta `4444` e un server GDB sulla porta `3333`; il solo fatto che un IDCODE venga riconosciuto non dimostra che il target CPU selezionato possa essere esaminato o sottoposto a debug.<sup>[[4]](#references)</sup> I GPIO del Raspberry Pi non devono necessariamente coincidere con i pin contrassegnati come JTAG su una scheda breakout quando l’adattatore consente la rimappatura tramite `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Arrestare la CPU e scaricare la memoria/flash

Una volta riconosciuto il TAP e scelto uno script target, puoi arrestare il core e scaricare le regioni di memoria o la flash interna. Esempi (adatta target, indirizzi base e dimensioni):<sup>[[1]](#references)</sup>

- Target generico dopo l’inizializzazione:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- SoC RISC-V (preferisci SBA quando disponibile):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, programma o leggi tramite l’helper di OpenOCD:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Consigli per il dump della memoria

- Usa `mdw/mdh/mdb` per verificare rapidamente la memoria prima dei dump lunghi.
- Per catene con più dispositivi, imposta BYPASS sui target non interessati oppure usa un file board che definisca tutti i TAP.

Per una mappa di memoria non documentata, durante la ricerca sull’SSD è stato verificato un dump da 1 MiB alla ricerca di stringhe riconoscibili del controller; poi è stato usato GDB, con supporto per l’architettura tramite OpenOCD, per esaminare `$pc`, disassemblato e registri. Quegli indirizzi rilevati in tempo reale hanno guidato il dump di una seconda regione, che è stato confrontato con istruzioni corrispondenti in una versione di Ghidra compatibile con ARC. Le stringhe da sole sono solo un controllo di plausibilità, non la prova che l’immagine sia completa o mappata correttamente.<sup>[[4]](#references)</sup> Vedi [Analisi del firmware](../firmware-analysis/) per una panoramica più ampia delle fasi di analisi statica.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Trucchi di boundary scan (EXTEST/SAMPLE)

Anche quando l’accesso al debug della CPU è bloccato, il boundary scan potrebbe essere comunque esposto. Con UrJTAG/OpenOCD puoi:<sup>[[1]](#references)</sup>
- Usare SAMPLE per acquisire uno snapshot degli stati dei pin mentre il sistema è in esecuzione (individuare l’attività del bus, verificare la mappatura dei pin).
- Usare EXTEST per pilotare i pin (ad esempio, emulare via software le linee della flash SPI esterna tramite l’MCU per leggerla offline, se il cablaggio della scheda lo consente).

Flusso UrJTAG minimo con un adattatore FT2232x:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Serve il BSDL del dispositivo per conoscere l’ordine dei bit del registro boundary. Attenzione: alcuni produttori bloccano le celle boundary-scan in produzione.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Note e dispositivi moderni

- ESP32-S3/C3 includono un bridge USB-JTAG nativo; OpenOCD può comunicare direttamente via USB senza una probe esterna. Molto comodo per il triage e l’acquisizione di dump.<sup>[[2]](#references)</sup>
- Il debug RISC-V (v0.13+) è ampiamente supportato da OpenOCD; per l’accesso alla memoria, preferisci SBA quando non è possibile arrestare il core in sicurezza.
- Molti MCU implementano l’autenticazione del debug e stati del ciclo di vita. Se JTAG sembra inattivo ma l’alimentazione è corretta, il dispositivo potrebbe essere stato configurato tramite fuse in uno stato chiuso oppure richiedere una probe autenticata.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Difese e protezioni (cosa aspettarsi sui dispositivi reali)

- Disabilitare o bloccare permanentemente JTAG/SWD in produzione (ad esempio, STM32 RDP livello 2, eFuse ESP che disabilitano PAD JTAG, APPROTECT/DPAP di NXP/Nordic).
- Richiedere un debug autenticato (ARMv8.2-A ADIv6 Debug Authentication, challenge-response gestito dall’OEM), mantenendo al contempo l’accesso per la produzione.
- Evitare di esporre facilmente i pad di test; nascondere le via di test, rimuovere o montare resistori per isolare il TAP, usare connettori con chiave di polarizzazione o fixture con pogo pin.
- Blocco del debug all’accensione: subordinare il TAP a una ROM iniziale che impone il secure boot.

Per altre interfacce della scheda e attività di analisi dei segnali, consulta la [panoramica sull’hacking hardware](README.md).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Guida utente di OpenOCD – Comandi JTAG e configurazione](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Debug JTAG di Espressif ESP32-S3 (USB-JTAG, uso di OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum – Scanner di pinout JTAG basato su Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — Hacking JTAG con Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — Enumerazione JTAG tramite GPIO](https://github.com/gremwell/go-jtagenum)
- [6] [Guida utente di OpenOCD — Configurazione dell’adattatore di debug](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Gruppo di lavoro IEEE 1149.1 — JTAG e boundary scan](https://sagroups.ieee.org/1149/1/)
- [8] [Documentazione di JTAGulator](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — Enumerazione dei pin JTAG con Arduino](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — Interfacce di debug a basso numero di pin per sistemi multi-dispositivo](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — Impronte per cavi di debug e programmazione](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
