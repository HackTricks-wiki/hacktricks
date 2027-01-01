# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Dump della memoria in macOS

{{#include ../../../banners/hacktricks-training.md}}

Per le immagini acquisite della memoria di sistema o i piccoli dump di arresto anomalo, usa l’[indice multipiattaforma per l’analisi della memoria](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Questa pagina raccoglie in un unico posto l’acquisizione su macOS e l’ispezione di processi e heap.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Artefatti della memoria

### <span class="translation-source-anchor" id="swap-files"></span>File di swap

I file di swap, come `/private/var/vm/swapfile0`, fungono da **cache quando la memoria fisica è piena**. Quando la memoria fisica è esaurita, i suoi dati vengono trasferiti in un file di swap e poi riportati nella memoria fisica quando necessario. Potrebbero essere presenti più file di swap, con nomi come swapfile0, swapfile1 e così via.

### <span class="translation-source-anchor" id="hibernate-image"></span>Immagine di ibernazione

Il file che si trova in `/private/var/vm/sleepimage` è fondamentale durante la **modalità di ibernazione**. **Quando OS X entra in ibernazione, i dati della memoria vengono salvati in questo file**. Quando il computer si riattiva, il sistema recupera da questo file i dati della memoria, consentendo all’utente di riprendere da dove aveva interrotto.

Nei sistemi macOS moderni, questo file è in genere crittografato, rendendo difficile il recupero.

- Per verificare se la crittografia è abilitata per sleepimage, è possibile eseguire il comando `sysctl vm.swapusage`. Questo indica se il file è crittografato.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Registri della pressione della memoria

Un altro artefatto relativo alla memoria in macOS è il **registro della pressione della memoria**. Questi registri contengono informazioni sull’utilizzo della memoria e sugli eventi di pressione e possono aiutare a capire come il sistema ha gestito la memoria nel tempo. Nelle versioni meno recenti, i file pertinenti potrebbero trovarsi in `/var/log`; le versioni attuali rendono disponibili le informazioni sulla pressione della memoria anche tramite il registro unificato e i rapporti diagnostici.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Dump della memoria con osxpmem

Per acquisire un dump della memoria fisica nelle versioni meno recenti di macOS supportate, puoi usare [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Nota**: ormai si tratta perlopiù di un **flusso di lavoro obsoleto** . `osxpmem` richiede il caricamento di un’estensione del kernel e il progetto [Rekall](https://github.com/google/rekall) è archiviato, l’ultima versione risale al **2017** e il binario pubblicato è destinato ai **Mac Intel**. Nelle versioni attuali di macOS, soprattutto sui dispositivi con **Apple Silicon**, l’acquisizione dell’intera RAM tramite kext è in genere bloccata dalle moderne restrizioni sulle estensioni del kernel, da SIP e dai requisiti di firma della piattaforma. In pratica, sui sistemi moderni è più probabile che tu finisca per eseguire un **dump limitato a un processo** invece di creare un’immagine dell’intera RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Se trovi questo errore: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Puoi risolverlo così:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

Altri **errori** potrebbero essere risolti **consentendo il caricamento del kext** in «Sicurezza e Privacy --> Generali»: basta **consentirlo** .

Puoi anche usare questa **riga di comando** per scaricare l’applicazione, caricare il kext e acquisire un dump della memoria:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Dump dei processi in esecuzione con LLDB

Per le **versioni recenti di macOS**, in genere l’approccio più pratico consiste nel riversare la memoria di un **processo specifico** , anziché tentare di acquisire tutta la memoria fisica.

LLDB può salvare un file core Mach-O da un target in esecuzione:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Per impostazione predefinita, di solito viene creato un **core ridotto**. Per forzare LLDB a includere tutta la memoria mappata del processo:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Comandi utili da eseguire prima del dump:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Di solito è sufficiente quando l’obiettivo è recuperare:

- Blob di configurazione decrittografati
- Token, cookie o credenziali in memoria
- Segreti in testo semplice protetti solo quando sono inattivi
- Pagine Mach-O decrittografate dopo l’unpacking, il JIT o l’applicazione di patch in fase di esecuzione

Se il target è protetto dal **runtime hardened** o se `taskgated` nega l’attach, in genere è necessaria una delle seguenti condizioni:

- Il target include **`get-task-allow`**
- Il debugger è firmato con il corretto **entitlement di debug**
- Sei **root** e il target è un processo di terze parti non hardened

Per maggiori informazioni su come ottenere una porta task e su cosa è possibile farci:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Controlli rapidi prima dell’attach

Prima di dedicare tempo a LLDB/Frida, verifica rapidamente se è realistico **eseguire il dump** del target:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

In pratica, di solito significa che:

- Spesso è possibile eseguire direttamente con LLDB il dump di un’app di terze parti distribuita con **`get-task-allow`** ; il dump risultante potrebbe esporre dati protetti da TCC a cui l’app ha già avuto accesso.<sup>[[1]](#references)</sup>
- Un target **hardened** senza `get-task-allow` in genere rifiuta gli attach, anche se eseguiti come `root`, a meno che tu non abbia il controllo degli entitlement del debugger o del percorso delle policy pertinenti.
- I processi di terze parti non hardened restano i candidati più semplici per usare `lldb`, `vmmap`, Frida o strumenti personalizzati per leggere con `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Cerca helper annidati di cui è possibile eseguire il dump

Le ricerche recenti sulle app macOS notarizzate continuano a trovare **`get-task-allow` negli helper annidati** , anziché nel binario della GUI principale. Quando un’app di primo livello sembra hardened, prima di arrenderti, individua i suoi **servizi XPC**, **elementi di login**, **strumenti helper** e CLI incluse nel pacchetto:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Un eseguibile annidato con `get-task-allow` è spesso il punto più semplice in cui collegarsi con `lldb`, creare un dump core o acquisire la memoria con un client personalizzato `task_for_pid`, anche quando l’app principale è protetta meglio.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Dump selettivi con Frida o strumenti di lettura in userland

Quando un core completo è troppo rumoroso, spesso è più rapido scaricare solo gli **intervalli leggibili interessanti** . Frida è particolarmente utile perché funziona bene per l'**estrazione mirata** una volta che puoi collegarti al processo.

Approccio di esempio:

1. Enumerare gli intervalli leggibili/scrivibili
2. Filtrare per modulo, heap, stack o memoria anonima
3. Scaricare solo le regioni che contengono stringhe candidate, chiavi, protobuf, blob plist/XML o codice/dati decrittati

Esempio Frida minimale per scaricare tutti gli intervalli anonimi leggibili:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

È utile quando vuoi evitare file core enormi e raccogliere solo:

- Blocchi dell'heap dell'app che contengono segreti
- Regioni anonime create da packer o loader personalizzati
- Pagine di codice JIT / decompattato dopo la modifica delle protezioni

Quando il target continua ad **allocare / liberare** memoria mentre esegui il dump, per gli intervalli instabili preferisci la primitiva **`readVolatile()`** a `readByteArray()`. È più lenta, ma evita di terminare il target se una pagina diventa illeggibile durante la lettura. Per acquisizioni più grandi, può anche essere più semplice inviare i blocchi in streaming con `send(..., data)` e comprimerli sul lato del controller, invece di creare migliaia di piccoli file all'interno del target.

Esistono anche strumenti userland meno recenti come [`readmem`](https://github.com/gdbinit/readmem), ma sono utili soprattutto come **riferimenti al codice sorgente** per il dump diretto in stile `task_for_pid`/`vm_read` e non sono mantenuti adeguatamente per i flussi di lavoro moderni su Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Snapshot di heap / VM con `.memgraph`

Se ti interessano soprattutto gli **oggetti dell'heap**, la **provenienza delle allocazioni** o uno snapshot trasferibile su un'altra macchina, un `.memgraph` è spesso più pratico di un enorme core Mach-O. Gli strumenti `leaks` possono generarne uno da un processo attivo:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Poi analizzalo offline con gli strumenti Apple standard:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` è il motivo principale per conservare un'acquisizione `-fullContent`, perché le etichette che descrivono i contenuti della memoria non sono incluse in un `.memgraph` minimale.

È particolarmente utile quando:

- Vuoi uno **snapshot più piccolo e condivisibile** invece di un core completo
- `MallocStackLogging` era abilitato e vuoi gli **stack trace delle allocazioni**
- Conosci già un **indirizzo interessante nell'heap** e vuoi approfondire con `malloc_history`
- Ti serve una rapida **panoramica della VM/heap** prima di decidere se vale la pena eseguire un dump completo, nonostante il rumore

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Analisi differenziale dei memgraph

Se controlli il modo in cui si avvia il target, abilita la **registrazione storica delle allocazioni** prima dell’avvio, così gli snapshot successivi conserveranno utili backtrace di allocazione e liberazione:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Acquisisci quindi snapshot prima e dopo l’azione di interesse e confrontali offline:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

È un metodo pratico per isolare **oggetti successivi all’autenticazione**, **grandi buffer `CFData`** o **regioni VM anonime** che compaiono solo dopo una fase di decrittazione, decompressione o recupero di segreti.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Target con un uso intensivo di Swift: `swift-inspect`

Per le applicazioni che conservano dati di alto valore all’interno di **oggetti del runtime Swift**, `swift-inspect` può essere un valido complemento a LLDB o Frida. Invece di scaricare prima tutto, puoi interrogare strutture specifiche del runtime Swift da un processo in esecuzione:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

È utile per individuare:

- Grandi array Swift che memorizzano temporaneamente dati di interesse
- Allocazioni di metadati che rivelano i tipi caricati in fase di esecuzione
- Lo stato della concorrenza Swift (`Task`, relazioni tra actor e thread) prima di eseguire un dump più mirato

Per ulteriori analisi rapide degli oggetti a livello di runtime, una volta che puoi già ispezionare il processo, consulta [la pagina dedicata agli oggetti in memoria](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Note per un’analisi rapida

- `sysctl vm.swapusage` è ancora un metodo rapido per controllare l’**utilizzo dello swap** e verificare se lo swap è **crittografato**.
- `sleepimage` resta rilevante soprattutto negli scenari di **ibernazione/sospensione sicura** , ma i sistemi moderni in genere lo proteggono; va quindi considerato una **fonte di artefatti da controllare**, non un metodo di acquisizione affidabile.
- Nelle versioni recenti di macOS, il **dump a livello di processo** è generalmente più realistico dell’**acquisizione completa della memoria fisica** , a meno che tu non abbia il controllo della policy di avvio, dello stato di SIP e del caricamento dei kext.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [To Allow or Not to get-task-allow: Analisi della sicurezza di macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Pagina man di leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
