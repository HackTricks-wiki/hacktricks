# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Strumenti di carving e recupero di file/dati

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Strumenti di carving e recupero

Esegui sempre il carving di una **copia verificata**, non del dispositivo originale. Consulta [Acquisizione e montaggio delle immagini](../image-acquisition-and-mount.md) per i flussi di lavoro di acquisizione in sola lettura e hashing.

Altri strumenti in [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### Autopsy

Lo strumento più comunemente usato in ambito forense per estrarre file dalle immagini è [**Autopsy**](https://www.autopsy.com/download/). Scaricalo, installalo e fagli acquisire il file per trovare i file «nascosti». Tieni presente che Autopsy è progettato per supportare immagini disco e altri tipi di immagini, ma non file semplici.

### Binwalk <a href="#binwalk" id="binwalk"></a>

**Binwalk** è uno strumento che analizza file binari per individuare contenuti incorporati. **Binwalk v3** è una riscrittura in Rust con estrazione automatica (`-e`), carving grezzo di oggetti noti e sconosciuti (`-c`), scansione ricorsiva/Matryoshka (`-M`) e thread di lavoro configurabili. Il progetto consiglia la versione Docker quando sono necessari tutti gli estrattori esterni; `cargo install binwalk` installa la CLI Rust, ma non tali dipendenze esterne.<sup>[[11]](#references)</sup>

**Comandi utili di v3**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

La ricetta legacy di v2 `--dd='.*'` **non** è l'equivalente di `-c` in v3; quando segui vecchi comandi di CTF o write-up, controlla prima `binwalk --version`.<sup>[[11]](#references)</sup>

⚠️  **Nota sulla sicurezza** – Le versioni dalla **2.1.2b alla 2.3.3** sono interessate da una vulnerabilità di **Path Traversal** (CVE-2022-4510); l'avviso non indica alcuna versione di pip corretta. Evita di estrarre campioni non attendibili con le versioni interessate oppure isola lo strumento in un container o con un UID non privilegiato.<sup>[[4]](#references)</sup>

### Foremost

Un altro strumento comune per trovare file nascosti è **foremost**. Il file di configurazione di foremost si trova in `/etc/foremost.conf`. Se vuoi cercare solo alcuni file specifici, rimuovi il commento dalle relative voci. Se non rimuovi alcun commento, foremost cercherà i tipi di file configurati per impostazione predefinita.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

**Scalpel** è un altro strumento che può essere usato per trovare ed estrarre **file incorporati in un file**. In questo caso, dovrai rimuovere il commento dal file di configurazione (_/etc/scalpel/scalpel.conf_) per i tipi di file che vuoi estrarre.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Carving di frammenti con Scalpel3

Quando il recupero basato prima sui metadati e i carver per dati contigui non riescono a ricostruire completamente i file suddivisi, **Scalpel3** può riassemblare i formati supportati usando validatori di file e blocchi. La sua base di codice è diversa da quella del comando legacy `scalpel` riportato sopra. Per prima cosa, crea la mappa dei blocchi richiesta usando la **stessa dimensione dei blocchi** usata per il carving; se nota, usa la dimensione del cluster del filesystem indicata da `fsstat`, oppure stabilisci un valore giustificabile prima di eseguire la scansione di un'immagine di partizione. Esegui l'operazione solo su una copia verificata e salva l'output su un volume separato.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Sostituisci `4096` con la dimensione del blocco selezionata. `-w` conserva i candidati **PROMISING** oltre a quelli convalidati, mentre `-b` scrive i vettori di blocchi per facilitare la verifica delle disposizioni ricostruite. Un file in PROMISING, o con un'estensione familiare, non dimostra che il recupero sia completo; convalida il contenuto prima di usarlo.<sup>[[13]](#references)[[14]](#references)</sup> Per individuare partizioni eliminate o spazi vuoti prima del carving, consulta [Individuare dati al di fuori delle partizioni elencate](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

Questo strumento è incluso in Kali, ma puoi trovarlo qui: <https://github.com/simsong/bulk_extractor>

Bulk Extractor può analizzare un'immagine forense ed estrarre **frammenti pcap**, **artefatti di rete (URL, domini, IP, MAC, e-mail)** e molti altri oggetti **in parallelo, usando più scanner**.

La versione 2.1.1 documenta una compilazione Autotools e l'impostazione `-S jpeg_carve_mode=2` per estrarre tutti i JPEG contigui.<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

Lo script incluso `bulk_diff.py` confronta due esecuzioni di bulk_extractor, mentre `bulk_extractor_reader.py` legge i file di report e delle funzionalità.<sup>[[3]](#references)</sup>

### PhotoRec

Puoi trovarlo in <https://www.cgsecurity.org/wiki/TestDisk_Download>

È disponibile in versione GUI e CLI. Puoi selezionare i **tipi di file** che vuoi che PhotoRec cerchi.

![Esegui ogni scanner, estrai i JPEG in modo aggressivo e genera un bodyfile - PhotoRec: è disponibile in versione GUI e CLI. Puoi selezionare i tipi di file che vuoi che PhotoRec cerchi](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>The Sleuth Kit `tsk_recover` (prima i metadati)

Prima di tentare l'estrazione basata sulle firme grezze, prova il ripristino consapevole del file system se i metadati del volume sono ancora analizzabili. Per impostazione predefinita, `tsk_recover` esporta solo i file non allocati; `-a` seleziona i file allocati e `-e` esporta entrambi. Per un'immagine dell'intero disco, passa a `-o` il **settore iniziale** della partizione indicato da `mmls` (non convertirlo in byte). Se l'input è già un'immagine di partizione, ometti `-o`.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Questa fase può conservare i nomi e i percorsi derivati dal file system, cosa che l'estrazione basata su header/footer non può fare; esegui successivamente Foremost, Scalpel o PhotoRec per le voci i cui metadati sono mancanti o inutilizzabili.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (creazione di immagini da unità guaste)

Quando un'unità fisica è instabile, è buona norma **crearne prima un'immagine** ed eseguire gli strumenti di estrazione solo sull'immagine. `ddrescue` (progetto GNU) è progettato per copiare in modo affidabile i dischi danneggiati, mantenendo un registro dei settori illeggibili.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

L'opzione **`--cluster-size`** controlla quanti settori vengono copiati alla volta; valori più bassi possono essere utili con le unità lente.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (recupero di file eliminati da EXT 3/4)

Se il file system di origine è basato su Linux EXT, potresti riuscire a recuperare i file eliminati di recente **senza un'estrazione completa**; questi strumenti basati sul journal funzionano su un file system smontato o su un'immagine di sola lettura.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Nota sulla compatibilità** – ext4magic è abbandonato; la pagina del progetto avverte che i file system attuali non sono più compatibili.<sup>[[10]](#references)</sup>

> 🛈 Se il file system è stato montato dopo l'eliminazione, i blocchi di dati potrebbero essere già stati riutilizzati: in tal caso è comunque necessario eseguire un'estrazione vera e propria (Foremost/Scalpel).

### binvis

Consulta il [codice](https://code.google.com/archive/p/binvis/) e lo [strumento web](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Funzionalità di BinVis

- Visualizzatore di **strutture** interattivo e visivo
- Grafici multipli per diversi punti di interesse
- Esaminare porzioni di un campione
- **Individuare stringhe e risorse**, ad esempio negli eseguibili PE o ELF
- Individuare **pattern** nei file per la crittoanalisi
- **Riconoscere** algoritmi di packing o codifica
- **Identificare** la steganografia tramite pattern
- Confronto binario **visivo**

BinVis è un ottimo **punto di partenza per familiarizzare con un obiettivo sconosciuto** in uno scenario black-box.

Dopo aver recuperato un file sospetto, segui il [flusso di lavoro di triage della steganografia](../../../stego/workflow/README.md#quick-triage-checklist) per distinguere i file incorporati o i byte aggiunti dai contenuti nascosti a livello di contenuto.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Strumenti specifici per il carving dei dati

### FindAES

Cerca chiavi AES individuando i relativi key schedule. È in grado di trovare chiavi a 128, 192 e 256 bit, come quelle usate da TrueCrypt e BitLocker.

Scarica [qui](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (triage degli artefatti estratti)

[YARA-X](https://github.com/VirusTotal/yara-x) è una riscrittura di YARA in Rust, introdotta nel 2024; VirusTotal segnala che alcune regole con espressioni regolari e cicli complessi possono essere eseguite molto più rapidamente.<sup>[[5]](#references)</sup> La sua CLI si chiama `yr`, e il comando `scan` supporta scansioni ricorsive, l'impostazione del numero di thread e l'output dei metadati.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Strumenti complementari

Puoi usare [**viu** ](https://github.com/atanunq/viu)per visualizzare immagini dal terminale.  \
Puoi usare lo strumento da riga di comando Linux **pdftotext** per convertire un PDF in testo e leggerlo.







## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Note di rilascio di Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [README di bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [README degli strumenti Python di bulk_extractor](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Path traversal in binwalk (CVE-2022-4510) - Database degli avvisi di GitHub](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [YARA è morto, lunga vita a YARA-X - Blog di VirusTotal](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [Comandi CLI di YARA-X](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [Manuale di GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [Manuale di ext4magic](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Stato del progetto ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [README di Binwalk v3](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: manuale di tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [README di Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Manuale di Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Flusso di lavoro di test di Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
