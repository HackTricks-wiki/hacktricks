# <span class="translation-source-anchor" id="firmware-integrity"></span>Integrità del firmware

{{#include ../../banners/hacktricks-training.md}}

Quando una valutazione autorizzata rileva una verifica della firma del firmware debole o assente, un’immagine firmware modificata può dimostrarne l’impatto sull’integrità. Il seguente flusso di lavoro di laboratorio aggiunge una bind shell mantenendo i passaggi originali di estrazione, emulazione e ricompattazione.<sup>[[2]](#references)[[3]](#references)</sup>

1. Il firmware può essere estratto usando firmware-mod-kit (FMK).
2. È necessario identificare l’architettura e l’endianness del firmware di destinazione.
3. È possibile creare un compilatore cross-compilato usando Buildroot o altri metodi adatti all’ambiente.
4. La backdoor può essere compilata usando il compilatore cross-compilato.
5. La backdoor può essere copiata nella directory /usr/bin del firmware estratto.
6. È possibile copiare il binario QEMU appropriato nella rootfs del firmware estratto.
7. La backdoor può essere emulata usando chroot e QEMU.
8. È possibile accedere alla backdoor tramite netcat.
9. È necessario rimuovere il binario QEMU dalla rootfs del firmware estratto.
10. Il firmware modificato può essere ricompattato usando FMK.
11. È possibile testare il firmware con backdoor emulandolo con firmware analysis toolkit (FAT) e collegandosi all’indirizzo IP e alla porta della backdoor di destinazione tramite netcat.

Se è già stata ottenuta una shell root tramite analisi dinamica, manipolazione del bootloader o test di sicurezza hardware, è possibile eseguire binari di test precompilati, come impianti o reverse shell. Il `msfvenom` di Metasploit può generare un payload specifico per l’architettura per questo flusso di convalida:<sup>[[4]](#references)</sup>

1. È necessario identificare l’architettura e l’endianness del firmware di destinazione.
2. È possibile usare Msfvenom per specificare il payload di destinazione, l’indirizzo IP dell’host attaccante, il numero di porta in ascolto, il tipo di file, l’architettura, la piattaforma e il file di output.
3. Il payload può essere trasferito sul dispositivo compromesso, assicurandosi che disponga dei permessi di esecuzione.
4. È possibile preparare Metasploit a gestire le richieste in ingresso avviando msfconsole e configurando le impostazioni in base al payload.
5. È possibile eseguire la reverse shell meterpreter sul dispositivo compromesso.

## <span class="translation-source-anchor" id="unauthenticated-transport-bridges-to-privileged-update-protocols"></span>Bridge di trasporto non autenticati verso protocolli di aggiornamento privilegiati

Un errore comune nella progettazione dei sistemi embedded consiste nell’esporre lo **stesso protocollo di comando interno su più trasporti** , applicando però l’autenticazione soltanto su uno di essi. Per esempio, l’USB può richiedere una challenge-response, mentre il BLE inoltra semplicemente **scritture GATT** non autenticate allo stesso gestore privilegiato degli aggiornamenti del firmware.<sup>[[1]](#references)</sup>

Flusso di lavoro offensivo tipico:

1. Enumerare il database BLE GATT e individuare le caratteristiche scrivibili usate dall’app mobile ufficiale.
2. Analizzare il traffico dell’app e cercare **byte magici / opcode** corrispondenti al protocollo cablato.
3. Riprodurre comandi privilegiati via BLE **senza pairing** e verificare se le operazioni sensibili funzionano comunque.
4. Se gli opcode per l’aggiornamento del firmware, la scrittura della configurazione, il debug o i test di fabbrica sono accessibili, considerare BLE una **porta amministrativa raggiungibile via radio**.

Controlli rapidi:

```bash
# Enumerate services/characteristics
ble.enum <MAC>

# Replay a sniffed command
ble.write <MAC> <UUID> <HEX_DATA>

# gatttool equivalent
# gatttool -b <MAC> --char-write-req -a <HANDLE> -n <HEX_DATA>
```

Aspetti da verificare durante il reverse engineering:

- BLE richiede **pairing/bonding** o basta una semplice connessione?
- Tutti i trasporti vengono instradati alla stessa tabella interna di dispatcher?
- Gli opcode privilegiati vengono filtrati in modo diverso su USB / BLE / UART / Wi-Fi?
- L’app mobile può attivare da remoto i gestori dell’aggiornamento del firmware, del ripristino o della diagnostica?

## <span class="translation-source-anchor" id="checksum-only-firmware-containers-are-still-attacker-controlled-firmware"></span>I contenitori firmware protetti solo da checksum sono comunque firmware sotto il controllo dell’attaccante

Un contenitore firmware protetto soltanto da un **checksum non chiave** (CRC32, SHA-256, MD5, ecc.) rileva la corruzione, **ma non garantisce l’autenticità**. Se l’attaccante può raggiungere la routine di aggiornamento, può modificare l’immagine, ricalcolare il checksum e installare codice arbitrario.<sup>[[1]](#references)</sup>

Segnali d’allarme durante il reverse engineering:

- Il codice di aggiornamento convalida soltanto un blocco di checksum finale, ad esempio `CHK2`, `CRC` o `SHA256`.
- Non è presente alcuna verifica della firma né una radice di fiducia per l’avvio sicuro.
- Non vengono usati MAC / HMAC associati al dispositivo né cifratura autenticata.
- La modalità di ripristino accetta lo stesso formato di immagine non autenticato.

Procedura pratica di convalida:

1. Estrarre il contenitore firmware e individuare il bootloader, il firmware principale e i metadati d’integrità.
2. Modificare una stringa o un banner innocuo nell’immagine.
3. Ricalcolare il checksum esattamente come previsto dall’aggiornatore.
4. Reinstallare l’immagine tramite la procedura di aggiornamento normale.
5. Verificare la modifica all’avvio per dimostrare la sostituzione arbitraria del firmware.

Se ciò è possibile tramite un trasporto raggiungibile da remoto, come BLE/Wi-Fi, la vulnerabilità equivale di fatto alla **sostituzione non autenticata del firmware OTA**.

## <span class="translation-source-anchor" id="fragmented-update-state-and-writable-integrity-metadata"></span>Stato di aggiornamento frammentato e metadati di integrità scrivibili

Durante l’installazione, un updater può verificare un’intestazione del firmware firmata, ma avviare comunque le immagini basandosi soltanto su un hash di integrità memorizzato. Sul Cypherock X1, il Bootloader invocava task separati del Firewall per verificare l’intestazione e inserire versione/dimensione nella RAM, memorizzare la firma del firmware in RAM, verificare l’immagine scritta e infine calcolare l’hash dell’immagine nei dati persistenti del Primary Bootloader. La firma in sé non veniva memorizzata in modo persistente. Questi task potevano essere richiamati indipendentemente, anziché imporre un’unica transazione di aggiornamento autenticata.<sup>[[5]](#references)</sup>

Con l’esecuzione di codice sull’MCU e l’accesso in scrittura alla Flash, l’attacco segnalato riscriveva l’immagine dell’applicazione, modificava i valori di versione/dimensione nella RAM del Bootloader condivisa con il Firewall, quindi richiamava il task finale dei metadati per memorizzare l’hash dell’immagine malevola e ripristinare il normale stato di avvio. Il normale controllo di integrità all’avvio accettava quell’hash senza verificare nuovamente una firma. Quando esamini un updater simile, verifica **quale componente può invocare ciascun task**, dove risiedono i valori verificati e se la decisione presa all’avvio autentica la *stessa immagine* di cui viene memorizzato l’hash. È un problema più circoscritto rispetto a un formato di immagine basato solo sul checksum: la verifica della firma esisteva, ma la transizione di stato non era vincolata a essa.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="secure-element-signatures-over-untrusted-firmware-measurements"></span>Firme dell’elemento sicuro su misurazioni di firmware non attendibili

Un elemento sicuro non attesta il codice in esecuzione per il semplice fatto di firmare un hash fornito da quel codice. Nello stesso wallet, l’elemento sicuro firmava il numero di serie del dispositivo e poi lo XOR di un nonce cloud e di un hash del firmware forniti tramite l’MCU. Un firmware compromesso poteva fornire l’hash atteso da firmare mentre eseguiva byte diversi. Anche il client complementare inviava al cloud la versione del firmware, quindi il confronto del verificatore con l’hash atteso continuava a basarsi su una misurazione proveniente dall’MCU, anziché su una lettura indipendente della Flash.<sup>[[5]](#references)</sup>

Il risultato lato dispositivo costituiva un confine di fiducia distinto: il cloud controllava il dispositivo, ma il dispositivo non autenticava il verdetto del cloud. Un client modificato poteva segnalare un esito positivo locale a un dispositivo manomesso. Verifica separatamente la provenienza della misurazione e l’autenticazione della risposta: una firma valida dell’elemento sicuro e una schermata di successo non dimostrano, da sole, che l’applicazione installata sia autentica.<sup>[[5]](#references)</sup>

Per la divulgazione del codice protetto che ha reso possibile analizzare questo updater, consulta [Acquisizione del firmware tramite il task di copia del Firewall](index.html#disclosing-protected-code-through-a-firewall-copy-task).<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="turning-a-trusted-usb-peripheral-into-badusb-via-firmware-reflashing"></span>Trasformare una periferica USB attendibile in un dispositivo BadUSB tramite riscrittura del firmware

Quando l’host considera già attendibile il dispositivo di destinazione tramite USB, il firmware malevolo potrebbe non dover implementare uno stack USB completamente nuovo. Spesso è molto più semplice **riutilizzare il supporto HID esistente**.<sup>[[1]](#references)</sup>

Approccio utile:

1. Verifica se il dispositivo viene già enumerato come interfaccia **HID Consumer Control** / multimediale / HID del produttore.
2. Individua nel firmware il **descrittore di report HID** esistente.
3. Aggiungi o sostituisci voci del descrittore, in modo che il dispositivo dichiari anche la funzionalità di **tastiera** .
4. Riutilizza le routine del firmware esistenti che inviano già report HID, invece di scrivere una nuova implementazione del trasporto.
5. Inietta report di pressione e rilascio dei tasti per digitare comandi sull'host.

Questo trasforma la compromissione del firmware in **compromissione dell'host** , perché il PC considererà la periferica con firmware riscritto una tastiera legittima.

### <span class="translation-source-anchor" id="minimal-assessment-checklist"></span>Checklist di valutazione minima

- `dmesg`, Gestione dispositivi o i descrittori USB mostrano un'interfaccia HID esistente?
- C'è spazio libero vicino al descrittore del report o a una tabella di descrittori rilocabile?
- È possibile riutilizzare le routine esistenti per l'invio dei controlli multimediali per i report della tastiera?
- L'host accetta automaticamente la nuova interfaccia della tastiera dopo la riscrittura del firmware?

## <span class="translation-source-anchor" id="reliable-payload-execution-inside-rtos-firmware"></span>Esecuzione affidabile del payload all'interno del firmware RTOS

Invece di inserire trampolini fragili in percorsi di codice casuali, cerca **task RTOS esistenti** inutilizzati o con impatto minimo durante il normale funzionamento.<sup>[[1]](#references)</sup>

Perché è utile:

- Lo scheduler avvia il payload in modo naturale durante l'avvio.
- Eviti di corrompere il flusso di controllo critico.
- È meno probabile che i payload ritardati attivino reset del watchdog rispetto a quando vengono eseguiti all'interno di un handler USB/rete sensibile alla latenza.

Buoni obiettivi sono i task di diagnostica, test di fabbrica, telemetria o servizio del coprocessore che sembrano inattivi durante il normale utilizzo.

## <span class="translation-source-anchor" id="fast-exploit-iteration-repurpose-benign-protocol-handlers"></span>Iterazione rapida sugli exploit: riutilizzare handler di protocollo innocui

Una volta possibile applicare patch al firmware, un metodo compatto per accelerare il RE consiste nel sovrascrivere un handler di comando innocuo (ad esempio un **opcode echo/debug**) con primitive personalizzate per **leggere / scrivere / eseguire la memoria** . Questo evita di riscrivere completamente il firmware per ogni esperimento ed è particolarmente utile quando il dispositivo supporta l'handler modificato tramite una connessione cablata veloce.<sup>[[1]](#references)</sup>

Usalo per:

- Verificare le mappe di memoria caricate in modo sparso
- Ispezionare in tempo reale lo stato dell'heap e dei task
- Testare payload di piccole dimensioni prima di scriverli nella memoria flash
- Recuperare in sicurezza puntatori a funzioni, stringhe e tabelle di descrittori

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Pwnd Blaster: hackerare il PC usando gli altoparlanti senza neanche toccarlo](https://blog.nns.ee/2026/06/03/katana-badusb/)
- [2] [firmware-mod-kit](https://github.com/rampageX/firmware-mod-kit)
- [3] [Toolkit per l’analisi del firmware](https://github.com/attify/firmware-analysis-toolkit)
- [4] [Metasploit - Come usare `msfvenom`](https://docs.metasploit.com/docs/using-metasploit/basics/how-to-use-msfvenom.html)
- [5] [Come e perché abbiamo hackerato il wallet hardware Cypherock: la storia completa](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)

{{#include ../../banners/hacktricks-training.md}}
