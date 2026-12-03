# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Metodologia di fuzzing

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Fuzzing grammaticale mutazionale: copertura e semantica

Nel **fuzzing grammaticale mutazionale**, gli input vengono mutati mantenendo la **validità grammaticale**. Nella modalità guidata dalla copertura, vengono salvati come semi del corpus solo i campioni che attivano una **nuova copertura** . Per i **target linguistici** (parser, interpreti, motori), questo può far sfuggire bug che richiedono **catene semantiche/di flusso dei dati** , in cui l'output di un costrutto diventa l'input di un altro.<sup>[[1]](#references)</sup>

**Modalità di errore:** il fuzzer trova semi che esercitano singolarmente `document()` e `generate-id()` (o primitive simili), ma **non preserva il flusso dei dati concatenato**, perciò il campione «più vicino al bug» viene scartato perché non aggiunge copertura. Con **3 o più passaggi dipendenti**, la ricombinazione casuale diventa costosa e il feedback sulla copertura non guida la ricerca.<sup>[[1]](#references)</sup>

**Implicazione:** per grammatiche con molte dipendenze, si può valutare di **combinare fasi mutazionali e generative** oppure orientare la generazione verso schemi di **concatenamento di funzioni** (non soltanto verso la copertura).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Insidie della diversità del corpus

La mutazione guidata dalla copertura è **greedy**: un campione che aumenta la copertura viene salvato immediatamente e spesso conserva ampie regioni invariate. Col tempo, i corpus diventano **quasi duplicati** , con una scarsa diversità strutturale. Una minimizzazione aggressiva può rimuovere contesto utile; un compromesso pratico consiste nella **minimizzazione consapevole della grammatica** , che **si arresta dopo aver raggiunto una soglia minima di token** (riduce il rumore mantenendo una struttura circostante sufficiente a favorire le mutazioni).<sup>[[1]](#references)</sup>

Una regola pratica per il corpus nel fuzzing mutazionale è: **preferire un piccolo insieme di semi strutturalmente diversi che massimizzino la copertura** rispetto a un grande ammasso di quasi duplicati. In pratica, questo di solito significa quanto segue.<sup>[[1]](#references)[[3]](#references)</sup>

- Partire da **campioni reali** (corpus pubblici, scansioni del web, traffico acquisito, insiemi di file dell'ecosistema di destinazione).
- Ridurre il corpus tramite la **minimizzazione del corpus basata sulla copertura** , invece di conservare ogni campione valido.
- Mantenere i semi **abbastanza piccoli** da far sì che le mutazioni agiscano su campi significativi, anziché sprecare la maggior parte dei cicli su byte irrilevanti.
- Ripetere la minimizzazione del corpus dopo modifiche sostanziali all'harness o alla strumentazione, perché il corpus «migliore» cambia quando cambia la raggiungibilità.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Programmi generati di grandi dimensioni e distorsione dovuta ai timeout

Nel fuzzing di compilatori e interpreti, un input potrebbe dover superare una **soglia dimensionale del codice generato** , anziché raggiungere un nuovo ramo del parser. Nell'[esempio dell'offset del gestore delle eccezioni di V8](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size), un caso di test valido doveva superare i 256 MiB di bytecode prima che l'offset troncato del gestore diventasse rilevante. Costrutti `yield*` ripetuti potevano raggiungere quel limite, ma compilare il caso di test richiedeva alcuni secondi in una build di debug. La preferenza per input piccoli e timeout di esecuzione brevi possono penalizzare questa categoria, anche quando la copertura della grammatica è elevata. Quando si verificano offset impacchettati o altri metadati sensibili alla lunghezza, è opportuno considerare separatamente le soglie dimensionali e la politica dei timeout; questo consiglio per la campagna è un'inferenza basata sulla modalità di errore segnalata.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Mutazione consapevole dei confronti per valori magici

Un motivo comune per cui i fuzzer smettono di fare progressi non è la sintassi, ma i **confronti difficili**: byte magici, controlli sulla lunghezza, stringhe di enumerazione, checksum o valori di dispatch del parser protetti da `memcmp`, tabelle switch o confronti a cascata. Le mutazioni puramente casuali sprecano cicli nel tentativo di indovinare questi valori un byte alla volta.

Per questi target, usate il **tracciamento dei confronti** (ad esempio, workflow basati su `CMPLOG` di AFL++ o sullo stile Redqueen), così il fuzzer può osservare gli operandi dei confronti falliti e indirizzare le mutazioni verso valori che li soddisfano.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Note pratiche:**

- È particolarmente utile quando il target protegge la logica più profonda dietro **firme di file**, **verbi di protocollo**, **tag di tipo** o **bit di funzionalità dipendenti dalla versione**.
- Abbinatelo a **dizionari** ricavati da campioni reali, specifiche di protocollo o log di debug. Un piccolo dizionario con token grammaticali, nomi di chunk, verbi e delimitatori è spesso più utile di una enorme lista generica di parole.
- Se il target esegue molti controlli sequenziali, risolvete prima i confronti “magici” iniziali e poi riducete nuovamente il corpus risultante, così le fasi successive partiranno da prefissi già validi.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Fuzzing delle API di file che nascondono un linguaggio per i nomi dei file

Un parametro chiamato `filename`, `path` o `URL` può essere un punto d'ingresso per un interprete, anziché una semplice ricerca letterale di un file. Ad esempio, la sintassi dei nomi file estesi (EFS) di CFITSIO valuta selettori tra parentesi quadre, espressioni su righe/pixel, colonne calcolate, istogrammi e trasformazioni prima di restituire l'oggetto aperto; alcune forme creano anche copie temporanee. Durante la mappatura della superficie d'attacco, classificate ogni API di apertura/importazione come **percorso letterale** o **percorso interpretato**, quindi eseguite il fuzzing sul punto d'ingresso di produzione effettivamente chiamato dalle applicazioni.<sup>[[20]](#references)[[22]](#references)</sup>

Per le primitive SSRF, di copia dei file e di gestione dei protocolli che ne derivano, e per le API più sicure che accettano percorsi letterali, consultate [Mini-linguaggi dei nomi file come primitive SSRF e per operazioni sui file](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Tenete separato l'oggetto di supporto dal programma sottoposto a fuzzing

Quando la grammatica risiede in un suffisso del nome file, mutare soltanto i byte del file referenziato non permette di analizzare il parser. Un piccolo harness può invece leggere un testcase come stringa e passarlo all'API di apertura interpretata; la campagna CFITSIO ha raggiunto la maggior parte dei parser e degli evaluator EFS chiamando `fits_open_file()` in modalità di sola lettura. Tenete disponibili separatamente file di supporto validi, così le mutazioni possono concentrarsi sul linguaggio dei selettori e delle espressioni, anziché compromettere continuamente il percorso di base.<sup>[[22]](#references)</sup>

Usate seed che raggiungano ciascuno una famiglia grammaticale diversa, quindi ricavate un dizionario compatto sia dalle specifiche sia dal sorgente del lexer/parser. Se la copertura si stabilizza mentre gli input continuano a fallire nello stesso percorso di errore sintattico, conservate i prefissi validi e aggiungete delimitatori, operatori, parole chiave, nomi di funzioni e nomi di campi rappresentativi, invece di aumentare soltanto il tempo dedicato alle mutazioni casuali.<sup>[[22]](#references)</sup>

Eseguite l'harness con il dizionario grammaticale, ad esempio:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Contenere gli effetti collaterali dell'harness “in sola lettura”

Un flag della libreria per la sola lettura non garantisce che un testcase sia privo di effetti collaterali: il linguaggio dei nomi file può riscrivere l'input, creare file di output o materializzare oggetti temporanei. Inizialmente, la campagna CFITSIO distruggeva i file seed e lasciava file imprevisti in tutto il filesystem, quindi sono state necessarie operazioni di pulizia e isolamento.<sup>[[22]](#references)</sup>

- Assegnate a ogni worker una directory di lavoro usa e getta e una directory temporanea privata.
- Fornite copie dei file di supporto canonici; non permettete mai al target di modificare l'unica copia del corpus.
- Disabilitate l'accesso alla rete, a meno che i backend remoti non siano il target previsto, e limitate i percorsi scrivibili con un container, un namespace di mount o una sandbox equivalente.
- Reimposta la directory dopo ogni esecuzione o batch di worker e considera le modifiche inattese al file system come risultati aggiuntivi.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Ciclo crash-correzione-fuzzing

Raggruppa i crash prima di correggerli, così migliaia di artefatti non si trasformano in migliaia di attività di correzione. Nella valutazione di CFITSIO, AFLTriage ha ridotto l’insieme iniziale di crash a poche cause radice; l’avviso risultante mostra guasti distinti, tra cui controlli errati delle dimensioni della destinazione, puntatori non aggiornati dopo `realloc()`, errori aritmetici e percorsi di pulizia non sicuri del parser.<sup>[[21]](#references)[[22]](#references)</sup>

1. Riduci al minimo un input rappresentativo per ogni gruppo e riproducilo con AddressSanitizer.
2. Registra l’accesso esatto che causa il guasto, la posizione nel sorgente, la cronologia di allocazione/liberazione e lo stato del parser che ha reso falsa l’invariante.
3. Applica una singola patch candidata, di portata limitata, e ricompila con la stessa strumentazione per la copertura e i sanitizer.
4. Riproduci il caso originale **e tutti gli input del relativo gruppo**; abilita anche il rilevamento delle perdite, perché una correzione per la sicurezza della memoria può compromettere la gestione della proprietà in un percorso di errore.
5. Esegui test funzionali con file reali, quindi riprendi dalla coda accumulata (oppure reimporta quella coda se il motore richiede una nuova directory di output dopo la modifica del binario).
6. Ripeti: spesso, rimuovendo il primo crash superficiale, i seed esistenti riescono a raggiungere uno stato più profondo del parser.

Un LLM può accelerare il passaggio 2 e preparare una bozza per il passaggio 3 se riceve l’input che causa il crash, il rapporto del sanitizer, l’harness e il sorgente pertinente, ma la sua patch resta da considerare non attendibile. Sono la riproduzione con il sanitizer e i controlli di regressione, non la spiegazione del modello, a determinare se la correzione viene accettata.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Feedback più ricco quando la copertura degli archi raggruppa percorsi diversi

La normale copertura degli archi non distingue due esecuzioni che attraversano lo stesso helper da chiamanti diversi o seguono combinazioni di rami differenti all’interno di una funzione. Questo è importante nei decoder condivisi, nei dispatcher di protocollo e negli helper degli interpreti, dove il **percorso** verso un arco determina lo stato corrente. Anche tracciare ingenuamente ogni contesto di chiamata è rischioso: la mappa di copertura e la coda possono crescere a dismisura. La ricerca sul fuzzing sensibile al contesto raccomanda quindi di affinare solo i contesti promettenti, invece di rendere sensibile al contesto l’intero grafo delle chiamate.<sup>[[14]](#references)</sup>

Le versioni recenti di AFL++ offrono la **copertura dei percorsi per funzione di Ball-Larus** , oltre alla normale copertura degli archi. Assegnano una funzionalità a ogni percorso aciclico attraverso una funzione; vengono rimossi gli archi di ritorno dei cicli, quindi questo feedback distingue le combinazioni di rami, ma **non il numero di iterazioni dei cicli**. Inizia con il livello permissivo `1`, quindi limita le modalità più rigorose al codice sospetto del parser o della macchina a stati, perché il numero di percorsi può crescere esponenzialmente.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Per un helper chiamato da molti punti rilevanti per la sicurezza, la modalità LTO può combinare ogni percorso della funzione con il relativo punto di chiamata immediato:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Indicazioni per la campagna:** applica con prudenza un feedback più ricco e monitora il costo in termini di mappa di copertura e coda.<sup>[[13]](#references)[[14]](#references)</sup>

- Esegui in parallelo un’istanza con la normale copertura degli archi; il feedback più ricco è utile solo se il costo aggiuntivo di coda e mappa non riduce il numero di esecuzioni al secondo.
- Usa `AFL_LLVM_ALLOWLIST` per limitare la strumentazione dei percorsi e dei chiamanti quando librerie con molti template o codice di utilità generico occupano gran parte della mappa.
- Le funzioni con percorsi aciclici eccessivi possono essere ignorate da AFL++; gli avvisi in fase di compilazione indicano che il target richiede un'allowlist o un livello meno rigoroso.
- La copertura combinata chiamante + percorso supporta un solo livello di chiamante. Non combinarla con stack di contesto più profondi.
- Gli ID dei percorsi possono cambiare tra le versioni principali di LLVM. Mantieni invariata la toolchain per tutta la campagna e non sincronizzare corpus basati su PATH come se i relativi ID delle funzionalità fossero stabili tra le build.
- Questo feedback integra `CMPLOG`: il tracciamento dei confronti determina **quale valore supera un controllo**, mentre il feedback su percorsi/chiamanti conserva **quale itinerario e combinazione di rami vi hanno condotto**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Fuzzing con stato: le sequenze sono seed

Per **i protocolli**, **i flussi di lavoro autenticati** e **i parser a più fasi**, spesso l'unità interessante non è un singolo blocco di dati, ma una **sequenza di messaggi**. Concatenare l'intera trascrizione in un unico file e mutarla alla cieca è generalmente inefficiente, perché il fuzzer modifica ogni passaggio allo stesso modo, anche quando solo il messaggio successivo raggiunge lo stato fragile.<sup>[[4]](#references)</sup>

Un approccio più efficace consiste nel trattare la **sequenza stessa come seed** e usare lo **stato osservabile** (codici di risposta, stati del protocollo, fasi del parser, tipi degli oggetti restituiti) come feedback aggiuntivo.<sup>[[4]](#references)</sup>

- Mantieni stabili i **messaggi di prefisso validi** e concentra le mutazioni sul messaggio che **determina la transizione** .
- Memorizza nella cache gli identificatori e i valori generati dal server nelle risposte precedenti, quando il passaggio successivo dipende da essi.
- Preferisci la mutazione o la giunzione dei singoli messaggi alla mutazione dell'intera trascrizione serializzata come blocco opaco.
- Se il protocollo espone codici di risposta significativi, usali come **oracolo di stato economico** per dare priorità alle sequenze che avanzano più in profondità.

È per lo stesso motivo che i bug di autenticazione, le transizioni nascoste o i bug del parser che si verificano “solo dopo l'handshake” spesso sfuggono al fuzzing standard basato su file: il fuzzer deve preservare **ordine, stato e dipendenze**, non solo la struttura.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: fuzzing del driver con più client

Una copertura elevata degli archi può comunque non rilevare i bug nei driver IPC, perché la copertura non descrive **la proprietà degli oggetti, i conteggi dei riferimenti, i messaggi in sospeso, l'ordine di pulizia o le interleaving dei thread**. La pagina [Internals di Android Binder IPC](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) descrive il modello degli oggetti del driver; questo esempio si concentra sull'harness del fuzzer. Android Binder è un modello utile: raggiungere sia i percorsi di allocazione sia quelli di rilascio non basta se il fuzzer non riesce a far operare più processi sullo stesso oggetto del kernel nell'ordine richiesto.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Modella il protocollo, non buffer `ioctl` isolati

Rappresenta un caso di test come una grammatica ordinata di **identità del client + operazione + argomenti strutturati**. Il fuzzer Binder LKL usa protobuf e `libprotobuf-mutator`, con un client persistente di gestione del contesto e due client ordinari. Un harness semantico preserva quindi le relazioni che la mutazione cieca dei byte distruggerebbe.<sup>[[15]](#references)</sup>

- Memorizza i valori restituiti dalle operazioni precedenti. Ad esempio, `BC_FREE_BUFFER` deve riutilizzare un puntatore al buffer di transazione restituito da una precedente chiamata a `ioctl`.
- Genera risposte predefinite valide, in modo che le transazioni sincrone possano completarsi e le operazioni successive restino raggiungibili.
- Rifiuta transizioni impossibili, come le transazioni verso se stessi o più transazioni in sospeso verso lo stesso destinatario.
- Mantieni lo stato singleton di bootstrap al di fuori del ripristino per ogni input. Binder consente una sola registrazione `BINDER_SET_CONTEXT_MGR` per avvio, quindi distruggere e ricreare ripetutamente quel client renderebbe non validi gli input successivi.

Un modello utile per le race condition legate al ciclo di vita consiste nel far trasferire un oggetto a un client, avviare la pulizia di un thread o di un processo e, contemporaneamente, far rilasciare al client ricevente il buffer della transazione. Nell'esempio CVE-2020-0423, il trasferimento di un `BINDER_TYPE_WEAK_BINDER` seguito da `BINDER_THREAD_EXIT`, in competizione con `BC_FREE_BUFFER`, poteva liberare un `binder_work` incorporato mentre il percorso di pulizia del thread in uscita lo stava ancora usando.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Reintrodurre interleaving controllati in un kernel userspace

[Linux Kernel Library (LKL)](https://github.com/lkl/linux) collega il codice reale del kernel a un harness userspace ed espone la sua interfaccia di chiamata di sistema tramite `lkl_syscall`. Questo permette di coordinare facilmente protobuf, la copertura e KASAN in un unico processo. Di norma, però, LKL esegue una chiamata di sistema senza che un altro thread del kernel la interrompa. Per le campagne di ricerca delle race condition, inserisci punti `schedule()` attorno a confini selezionati di lock/unlock e del ciclo di vita, poi lascia che l'harness scelga casualmente il client successivo a ogni yield. Mantieni questi punti mirati, perché ognuno aumenta lo spazio di ricerca della pianificazione. Lo scheduler randomizzato descritto dai ricercatori **non** fa parte del fuzzer Binder upstream.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Compilare e riprodurre seed di regressione serializzati

L'harness upstream fissa una versione compatibile di `libprotobuf-mutator`, abilita la strumentazione di fuzzing LKL e KASAN con `LKL_FUZZING=1` e abilita `CONFIG_MMU` per Binder con `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Dopo aver effettuato il checkout di una revisione deliberatamente vulnerabile o applicato le patch di rollback documentate upstream, un seed serializzato può riprodurre l'intera transizione di stato multi-client senza doverla ricostruire in una proof of concept C improvvisata:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Considera il conseguente use-after-free rilevato da KASAN come conferma che il seed ha raggiunto il percorso vulnerabile del ciclo di vita. **Non** dimostra le primitive successive necessarie per l'esecuzione di codice nel kernel o l'escalation dei privilegi.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Tecnica di diversificazione su una singola macchina (stile Jackalope)

Un modo pratico per combinare la **novità generativa** con il **riutilizzo della copertura** consiste nel **riavviare worker di breve durata** collegati a un server persistente. Ogni worker parte da un corpus vuoto, esegue la sincronizzazione dopo `T` secondi, lavora per altri `T` secondi sul corpus combinato, sincronizza di nuovo e poi termina. In questo modo si ottengono **strutture nuove a ogni generazione** , continuando al contempo a sfruttare la copertura accumulata.<sup>[[1]](#references)[[2]](#references)</sup>

**Server:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Worker sequenziali (ciclo di esempio):**

<details>
<summary>Ciclo di riavvio dei worker Jackalope</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Note:**

- `-in empty` forza un **corpus nuovo** a ogni generazione.
- `-server_update_interval T` approssima una **sincronizzazione ritardata** (prima la novità, poi il riutilizzo).
- Nella modalità di fuzzing della grammatica, la **sincronizzazione iniziale con il server viene saltata per impostazione predefinita** (non serve `-skip_initial_server_sync`).
- Il valore ottimale di `T` **dipende dal target**; in genere conviene cambiarlo dopo che il worker ha trovato la maggior parte della copertura «facile».

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Fuzzing con snapshot per target difficili da strumentare

Quando il codice da testare diventa raggiungibile solo **dopo una lunga fase di preparazione** (avvio di una VM, completamento di un accesso, ricezione di un pacchetto, analisi di un container, inizializzazione di un servizio), una valida alternativa è il **fuzzing con snapshot**: acquisire lo stato del processo o della VM una volta pronto, inserire ogni caso di test nel percorso di input del target, eseguire fino a un crash o a un timeout e ripristinare lo snapshot. Questo evita di ripetere l'inizializzazione o i prefissi del protocollo ed è utile per **servizi di rete**, **firmware**, **superfici d'attacco post-autenticazione** e **target disponibili solo in forma binaria**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Esegui il target finché lo stato di interesse non è pronto.
2. Acquisisci uno snapshot di **memoria e registri** in quel momento.
3. Per ogni caso di test, scrivi l'input mutato direttamente nel buffer pertinente del guest o del processo.
4. Esegui fino a un crash, un timeout o un ripristino.
5. Ripristina lo snapshot; per i target VM, se supportato, ripristina solo le **pagine modificate** , quindi ripeti.

Posiziona lo snapshot il più vicino possibile al primo passaggio costoso di analisi o dispatch, ad esempio dopo un `recv`/`read` o la deserializzazione di un pacchetto, e registra il buffer di input usato dal target. Questo segue il principio di posizionamento adattivo: spostare lo snapshot più avanti nell'elaborazione dell'input per evitare di ripetere il lavoro.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Snapshot incrementali per gli stati del protocollo

Uno snapshot fisso evita i costi di preparazione, ma da solo non esplora le transizioni che richiedono diversi messaggi validi. Un harness LibAFL-Qemu può monitorare le scritture in un campo dello stato del protocollo e salvare un nuovo snapshot quando lo stato cambia. Nell'[harness TCP di libslirp](https://github.com/quarkslab/slirp_snapshots_stateful), monitora `tcpcb.t_state`, calcola l'hash dello stato e dei flag di risposta per deduplicare gli snapshot e memorizza le pagine modificate rispetto a uno snapshot padre. Prima di mutare il successivo messaggio strutturato, ripristina lo snapshot selezionato risalendo la relativa catena di snapshot padre. Il testcase conserva un `SnapshotId` e i byte di input generati (`gen_bytes`); il gestore degli snapshot tiene traccia della relazione padre necessaria per la riproduzione.<sup>[[27]](#references)[[28]](#references)</sup>

Il `SnapshotModule` in modalità user di LibAFL-Qemu salva le mappature e la memoria del target, ma non i registri della CPU; se necessario, conservali separatamente. Il gestore descritto supporta un solo albero di snapshot con una radice e non può condividere gli ID degli snapshot tra i worker. La sua modalità multi-snapshot non può inoltre riutilizzare direttamente lo stato shadow di QASAN. Per il triage offline, ricostruisci la catena di input in un processo strumentato separato. Quando usi `AsanHostModule` e `DrCovModule`, `fuzzer.evaluate_input` esegue i callback richiesti `pre_exec`/`post_exec`; `qemu.run` da solo non lo fa.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Rileva le letture oltre i limiti logici dei buffer circolari

Una lettura oltre il *conteggio dei dati validi* di un buffer può rimanere all'interno dell'allocazione che lo contiene e sfuggire al normale ASAN. Anche [l'esempio dei dati urgenti di libslirp](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) causa un underflow in un conteggio di byte senza segno. Quando il codice sorgente è disponibile, la strumentazione per rilevare l'overflow di interi con segno/senza segno può individuare questo effetto collaterale; prima di ignorare le segnalazioni, distingui l'overflow intenzionale dei numeri di sequenza TCP. Un oracolo proposto, più efficace, consiste nel contrassegnare come non accessibile l'allocazione del buffer circolare personalizzato, rendere accessibili solo gli intervalli validi man mano che l'allocatore interno avanza e contrassegnare nuovamente come non accessibili gli intervalli rilasciati. LibAFL-Qemu espone un'API per contrassegnare la memoria come accessibile o non accessibile con ASAN nei target per cui la strumentazione del sorgente è impraticabile.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Esplorazione delle race condition nel kernel Linux con MAccConc

[MAccConc](https://github.com/googleprojectzero/MAccConc) trasforma le race condition del kernel Linux sensibili alle tempistiche in sequenze di accessi alla memoria ripetibili. Può enumerare automaticamente le esecuzioni **A-B-A** in due contesti oppure consentire a un analista di imporre vincoli di ordinamento tramite un'interfaccia terminale o grafica. È uno strumento di ricerca sperimentale, non un fuzzer completo per la concorrenza: al momento richiede LLVM 23+ e il kernel corretto del progetto; gli strumenti da riga di comando supportano due thread di test, e il livello proposto per il fuzzing in spazio utente non è implementato.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Raccogli i punti di comunicazione tra contesti

Compila il kernel strumentato con le callback outline di KASAN e il supporto corretto di KCOV per registrare gli accessi alla memoria. Il README del progetto consiglia inoltre di disabilitare l'ottimizzazione delle chiamate tra fratelli, in modo che gli stack delle chiamate rimangano utilizzabili.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

La modalità outline di KASAN (`asan-instrumentation-with-call-threshold=0`) converte gli accessi strumentati in chiamate helper. Le patch del kernel MAccConc disabilitano `asan-opt-same-temp` per evitare che gli accessi consecutivi vengano uniti; disabilita anche l'ottimizzazione `asan-opt-globals` se è necessario rendere visibili le race condition sulle variabili globali. KCOV trasmette i record risultanti allo spazio utente. Confronta gli accessi provenienti da contesti di esecuzione diversi e conserva le coppie i cui intervalli di byte si sovrappongono e in cui almeno una delle parti scrive; considera `kfree()` come una scrittura, in modo che anche le transizioni del ciclo di vita diventino candidate.<sup>[[17]](#references)</sup>

Per le operazioni che proseguono al di fuori del task iniziale, come l'elaborazione dei pacchetti o le callback RCU, il sottosistema deve propagare un handle KCOV di copertura remota. La copertura remota KCOV a monte è facoltativa e non è automaticamente disponibile per operazioni arbitrarie in background, quindi la mancata propagazione può rendere invisibile un'interazione reale.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Identifica lo stesso accesso dinamico a ogni esecuzione

Non effettuare il replay usando un indirizzo concreto dell'heap, che può cambiare dopo ogni allocazione, né soltanto un indirizzo di istruzione, che è ambiguo all'interno di helper come `memcpy()` e `spin_lock()`. MAccConc utilizza una **traccia dello stack arricchita con conteggi**: ogni frame identifica una funzione chiamata e il numero di invocazioni all'interno del chiamante, mentre l'elemento finale identifica l'istruzione di accesso alla memoria. I record di entrata/uscita delle funzioni di SanitizerCoverage consentono allo spazio utente di ricostruire questo identificatore dinamico, che rimane stabile anche quando cambiano gli indirizzi e in presenza di rumore dovuto a flussi di controllo non correlati.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Converti le coppie candidate in sequenze di esecuzione forzate

L’ioctl `KCOV_SET_DI` con patch associa un identificatore di accesso con conteggio a un’azione con flag condiviso.<sup>[[17]](#references)</sup>

| Azione | Semantica |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Imposta il flag *N* immediatamente prima dell’accesso selezionato. |
| `DI_STACK_WAIT` | Prima dell’accesso selezionato, attendi in un ciclo finché il flag *N* non viene impostato o finché non scade il limite configurato. |
| `DI_STACK_WAKE_POST` | Imposta il flag *N* immediatamente dopo l’accesso selezionato. |

Per un vincolo parziale **A accade prima di B** , associa `DI_STACK_WAKE_POST` ad A e `DI_STACK_WAIT` a B usando lo stesso flag. Per una pianificazione completamente specificata a due contesti, avvia B bloccato, quindi fai in modo che A risvegli B e attenda al primo punto di trasferimento; B esegue l’operazione inversa al trasferimento successivo. Quest’ultimo comportamento equivale al cambio deterministico di contesto ed è quello usato dall’esploratore automatico A-B-A.<sup>[[17]](#references)</sup>

Una campagna minima consiste nel compilare il caso di test con i quattro hook (`test_setup`, due funzioni thread e `test_end`) come libreria condivisa, raccogliere una traccia senza vincoli, quindi enumerare i candidati A-B-A o aggiungere vincoli manuali attorno agli accessi sospetti.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Interpreta i timeout separatamente dai riordinamenti riusciti: l’ordine richiesto potrebbe essere impossibile perché un lock o una dipendenza di inizializzazione/pubblicazione impedisce al secondo contesto di raggiungere il punto di iniezione. Tieni inoltre presenti i punti ciechi di KASAN: gli accessi diretti allo stack in genere non vengono agganciati, a meno che non possano uscire dai limiti; le variabili globali vengono omesse con l’ottimizzazione predefinita; inoltre, i compilatori attuali non possono generare contemporaneamente gli hook ASAN e TSAN. Infine, il prototipo perde il buffer KCOV quando un guest va in panic, quindi conserva una console/oracolo di crash indipendente.<sup>[[17]](#references)</sup>

Per il fuzzing futuro guidato dalla concorrenza, registra riepiloghi degli accessi alla memoria per input o per chiamata di sistema, accoppia le operazioni che potrebbero costituire punti di comunicazione tra contesti e poi esplora solo quelle combinazioni. Le snapshot delle VM stabilizzano lo stato globale e gli indirizzi; senza snapshot, i metadati dei siti di allocazione possono astrarre gli oggetti tra le esecuzioni. Si tratta di un’estensione proposta, non di una funzionalità degli attuali strumenti userspace di MAccConc.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Introspezione dell’harness: individuare presto i fuzzer superficiali

Quando una campagna si blocca, spesso il problema non è il mutatore, ma l’**harness**. Usa l’**introspezione di raggiungibilità/copertura** per individuare le funzioni staticamente raggiungibili dal target di fuzzing, ma raramente o mai coperte dinamicamente. Queste funzioni di solito indicano uno di tre problemi.<sup>[[12]](#references)</sup>

- L’harness raggiunge il target troppo tardi o troppo presto.
- Nel corpus dei seed manca un’intera famiglia di funzionalità.
- Il target ha davvero bisogno di un **secondo harness** invece di un unico harness sovradimensionato che «fa tutto».

Se usi flussi di lavoro in stile OSS-Fuzz / ClusterFuzz, Fuzz Introspector può confrontare la raggiungibilità statica con la copertura in fase di esecuzione e generare report a partire da un’esecuzione a tempo limitato o da un corpus pubblico.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Usa il report per decidere se aggiungere un nuovo harness per un percorso del parser non testato, ampliare il corpus per una funzionalità specifica o suddividere un harness monolitico in punti di ingresso più piccoli.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Selezione dei target di fuzzing basata sul grafo e classificazione dei mutanti sopravvissuti

Se hai già **risultati dell’analisi statica**, **mutanti sopravvissuti ai test di mutazione** e **report di copertura**, non classificarli come elenchi indipendenti. Crea prima un **grafo delle chiamate** , annota i nodi con la **complessità ciclomatica**, la **raggiungibilità dagli entry point e da input non attendibili** e gli eventuali risultati esterni, quindi poni domande sul grafo.<sup>[[5]](#references)[[6]](#references)</sup>

- Quali funzioni ad alta complessità sono raggiungibili da input non attendibili?
- Quali mutanti sopravvissuti si trovano sui percorsi dai parser/gestori al codice critico per la sicurezza?
- Quali funzioni sono colli di bottiglia architetturali con un **raggio d’impatto** insolitamente ampio?

Questo di solito consente di individuare target di fuzzing migliori rispetto alla sola «copertura più bassa». Un parser/decoder con **complessità elevata** e **raggiungibilità esterna** confermata è un candidato per un harness più valido di un helper interno isolato con copertura scarsa ma senza percorsi controllabili da un utente malintenzionato.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Flusso di lavoro pratico per la classificazione

1. Crea un **grafo del codice** a partire dalla codebase ed estrai le metriche di complessità e ramificazione per ogni funzione.
2. Elenca gli **entry point** che accettano input controllati da un utente malintenzionato: gestori di richieste, decoder, importatori, parser di protocollo, lettori di file/CLI.
3. Esegui **query sui percorsi** dagli entry point alle funzioni candidate per distinguere la superficie d’attacco raggiungibile dal codice morto o accessibile solo internamente.
4. Assegna la priorità ai nodi che combinano:
   - **complessità ciclomatica** elevata
   - **raggiungibilità da input non attendibili** confermata
   - **raggio d’impatto** elevato o numerose dipendenze a valle
   - prove a supporto, come risultati **SARIF** , note di audit o mutanti sopravvissuti
5. Scrivi prima harness mirati per i nodi con i punteggi migliori, in particolare per **parser/codec** come i decoder di esadecimale/Base64/IP/messaggi.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mutanti sopravvissuti: equivalenti o rilevanti

I test di mutazione producono spesso un elenco rumoroso di mutanti sopravvissuti. Prima di considerarli tutti una lacuna di sicurezza, usa il grafo per chiederti:

- La funzione modificata è raggiungibile da un entry point controllato da un utente malintenzionato?
- Tutti i percorsi di chiamata sono vincolati da invarianti più solide del controllo modificato?
- Il nodo si trova in codice morto, in una logica di sola formattazione o in un percorso aritmetico/di parsing ad alto impatto?

I mutanti sopravvissuti che restano irraggiungibili o sono strutturalmente vincolati sono spesso **mutanti equivalenti**. I sopravvissuti che restano **raggiungibili** e coinvolgono **condizioni al contorno**, **percorsi di overflow/riporto** o **aritmetica/parsing critici per la sicurezza** dovrebbero essere promossi a:

- nuovi harness di fuzzing
- test diretti di proprietà/invarianti
- vettori mirati per i casi limite

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Correlare i risultati esterni con il grafo

Se la pipeline SAST esporta **SARIF**, proietta i risultati sui nodi del grafo usando **file + intervallo di righe** e usa il grafo per ampliare l'analisi dell'impatto.<sup>[[6]](#references)</sup>

- calcolare il **raggio d'impatto** della funzione segnalata
- verificare se il risultato si trova su un percorso a partire da un punto d'ingresso
- raggruppare i risultati vicini che convergono sullo stesso punto critico

Questo è utile per decidere se dedicare tempo al fuzzing di una funzione specifica: un nodo **raggiungibile**, **complesso** e che presenta già **risultati SAST** è spesso un obiettivo migliore di un nodo semplicemente complesso senza percorsi accessibili a un attaccante.

Flusso di lavoro di esempio con Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

La metodologia importante consiste nell'intersezione tra **complessità x esposizione x impatto**. Usa il grafo per scegliere gli obiettivi di fuzzing con il più alto valore di sicurezza atteso, quindi usa i sopravvissuti alla mutazione per stabilire quali limiti e invarianti il tuo harness deve mettere alla prova.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Fuzzing differenziale delle codifiche delle chiavi crittografiche

Parti da chiavi serializzate valide o da vettori di test standard. Modifica i campi codificati senza compromettere la lunghezza e la struttura necessarie per raggiungere i percorsi di importazione e operazione, quindi invia gli stessi byte a implementazioni indipendenti. Confronta l'accettazione e gli errori. Le firme e i testi cifrati randomizzati richiedono oracoli di correttezza, non confronti byte per byte: verifica le firme oppure confronta i segreti condivisi ottenuti da un ciclo di incapsulamento/decapsulamento. I vettori di test stabiliscono la conformità per i casi noti; la mutazione differenziale esamina codifiche malformate che vanno oltre tali casi.<sup>[[23]](#references)[[26]](#references)</sup>

Per questi formati di chiave, usa oracoli specifici per il formato:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Chiavi di firma espanse ML-DSA:** modifica i coefficienti `s1` o `s2` impacchettati, portandoli fuori dall'intervallo `[-η, η]` e mantenendo al contempo la chiave analizzabile. Verifica se l'importazione o la firma vengono rifiutate e se la firma eventualmente prodotta supera la verifica. Le sole differenze di accettazione non costituiscono violazioni degli standard, perché FIPS 204 non impone controlli aggiuntivi sulle chiavi private. Vedi il [meccanismo di perdita condizionale](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **Coppie di chiavi ML-KEM:** distingui i controlli richiesti sulla chiave di incapsulamento e sull'input di decapsulamento dal controllo facoltativo di coerenza della coppia (PCT) su una coppia importata. Esegui l'incapsulamento con la chiave pubblica e il decapsulamento con quella privata, quindi confronta i segreti condivisi; una mancata corrispondenza può compromettere la comunicazione cifrata anche quando le singole chiavi superano i controlli sugli input. Verifica se l'API convalida gli input durante l'operazione o tramite una chiamata separata; libcrux espone `validate_public_key(pk)` e `validate_private_key(sk, ct)`, che non sostituiscono un PCT.
- **Chiavi raw XMSS/XMSSMT:** verifica i cicli di serializzazione delle chiavi di **firma e verifica** tra diversi set di parametri, non solo le operazioni con chiavi in memoria. XMSS e XMSSMT hanno namespace OID distinti di quattro byte, quindi un parser basato solo sull’OID che prova prima XMSS può classificare erroneamente una chiave XMSSMT con OID in conflitto e rifiutarne l’importazione. Il parser RustCrypto segnalato illustra un problema di interoperabilità/disponibilità, non una falsificazione della firma.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Fuzzing in Go con gosentry: motore più potente, input tipizzati e verifiche differenziali

Se un target Go dispone già di un harness nativo `testing.F`, un percorso di aggiornamento pratico consiste nell’eseguire lo stesso harness con [gosentry](https://github.com/trailofbits/gosentry), una toolchain Go derivata che mantiene `go test -fuzz` ma sostituisce il backend con **LibAFL**.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

È utile quando il fuzzer Go nativo si blocca su **confronti difficili**, **input tipizzati** o **formati che richiedono molta analisi sintattica**. La metodologia rimane la stessa:

- Continua a usare `f.Add(...)` per i seed e `f.Fuzz(...)` per la callback.
- Riutilizza lo stesso harness, ma eseguilo con il binario `go` di gosentry invece che con la toolchain standard.
- Considera la campagna risultante come una normale esecuzione guidata dalla copertura, ma con la pianificazione e le mutazioni di LibAFL e rilevatori aggiuntivi.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Trasforma i fallimenti silenziosi in risultati del fuzzing

Un problema ricorrente nelle valutazioni Go è che spesso i comportamenti pericolosi **non** causano un arresto anomalo per impostazione predefinita. Con gosentry puoi trasformare diverse categorie di stati «negativi ma silenziosi» in risultati del fuzzing.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` per fare in modo che i percorsi selezionati di logging/gestione degli errori si comportino come arresti anomali (utile per i percorsi di codice in stile `log.Fatal`, che altrimenti si limitano a registrare l’errore e proseguire).
- `--catch-races=true` per riprodurre con il rilevatore di race di Go le nuove voci scoperte nella coda.
- `--catch-leaks=true` per riprodurre le nuove voci della coda con `goleak` e interrompere l’esecuzione in caso di goroutine che non terminano.
- La gestione degli hang di LibAFL consente di mantenere **loop infiniti / input molto lenti** tra i risultati del fuzzing, invece di lasciarli scomparire come timeout.
- Controlli integrati per l’overflow aritmetico attivi per impostazione predefinita, oltre a controlli facoltativi di troncamento tramite strumentazione in stile go-panikint.

È particolarmente utile per i target in cui l’impatto sulla sicurezza consiste in un **errore del parser senza panic**, un **bug di concorrenza** o un **hang che causa solo un DoS** , anziché nella corruzione della memoria.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Fuzzing consapevole delle struct per le API Go tipizzate

Il fuzzing Go nativo si aspetta principalmente valori scalari come `[]byte`, `string` e numeri. Se il codice in esame utilizza oggetti tipizzati, gosentry può sottoporre direttamente al fuzzing **valori composti** (struct, slice, array, puntatori), continuando a mutare i byte sottostanti.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Usa questa modalità quando creare un formato wire fittizio solo per il fuzzing rischia di nascondere i bug logici dietro codice di parsing presente solo nell’harness. Per campagne differenziali o basate su grammatiche, mantieni l’input dell’harness come singolo `[]byte` o `string` e analizzalo all’interno della callback.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Fuzzing basato su grammatiche per parser e input di protocollo

Per parser, formati e linguaggi di input, gosentry può eseguire il **fuzzing grammaticale Nautilus** basato su LibAFL. La grammatica è un array JSON di regole di produzione e, di norma, l’harness dovrebbe accettare un solo argomento `[]byte` o `string`.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Note metodologiche:

- Usa la modalità grammaticale quando le mutazioni a livello di byte si fermano quasi sempre ai primi controlli sintattici.
- Mantieni la grammatica concentrata sul **sottoinsieme del linguaggio/protocollo rilevante per la sicurezza** , invece di modellare l’intera specifica.
- Usa valori limite elevati nei terminali/non terminali per mettere alla prova i limiti di interi, lunghezze e macchine a stati.
- La modalità grammaticale mantiene gli input validi secondo la grammatica, ma il target riceve comunque **byte/stringhe**, quindi il parsing e i controlli semantici restano all’interno del codice sottoposto a fuzzing.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Fuzzing differenziale: confrontare le implementazioni, non solo gli arresti anomali

Un approccio efficace per gli ecosistemi Go è il **fuzzing differenziale basato su grammatiche**: genera input strutturati validi e passali a due parser, client o motori di transizione di stato.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Considera i seguenti casi come risultati:

- un’implementazione genera un panic mentre l’altra rifiuta l’input senza errori
- discrepanze tra input accettati e rifiutati
- alberi di parsing o oggetti decodificati diversi
- transizioni di stato, nonce, saldi o radici di stato divergenti

È un modo pratico per individuare **discrepanze di consenso**, **ambiguità del parser** e **divergenze tra specifica e implementazione** che spesso sfuggono al fuzzing basato esclusivamente sugli arresti anomali.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Riutilizza il corpus della campagna per generare rapporti sulla copertura

Al termine di una campagna, riproduci il corpus della coda salvato per generare un rapporto sulla copertura Go senza esportare manualmente un corpus separato.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Esegui il comando dallo **stesso pacchetto** e con lo **stesso target `-fuzz`** , così gosentry individua lo stato memorizzato nella cache della campagna corretta.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Fuzzing mutazionale basato su grammatiche](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [Fuzzing AFL++ in dettaglio](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet, cinque anni dopo: fuzzing dei protocolli guidato dalla copertura](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark trasforma il codice in grafi](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Al fuzzing di Go mancava metà del toolkit. Abbiamo creato un fork della toolchain per rimediare.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: un fuzzer greybox rapido per protocolli di rete con stato, basato su snapshot](https://arxiv.org/abs/2202.03643)
- [10] [Senza grammatica, nessun problema: verso il fuzzing del kernel Linux senza descrizioni delle chiamate di sistema](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: fuzzing efficiente con snapshot adattivi e mutabili](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [Strumentazione LLVM di AFL++: copertura dei percorsi e dei chiamanti](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Fuzzing predittivo sensibile al contesto](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Blog di Android Offensive Security - fuzzing di Binder](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [Fuzzer LKL per Android Binder - documentazione di build e seed di regressione](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: esplorare le race condition del kernel Linux con interleaving controllati degli accessi alla memoria](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: copertura del codice per il fuzzing](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Sintassi dei nomi file estesi di CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Avviso Doyensec: CFITSIO Q4 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Fuzzing della sintassi dei nomi file estesi di CFITSIO: 16 vulnerabilità di sicurezza della memoria e triage assistito da Codex](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Fuzzing differenziale per la crittografia](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: standard per il meccanismo di incapsulamento delle chiavi basato su reticoli modulari](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [Bug nell'analisi OID di XMSSMT - issue #1442 di RustCrypto](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Stato delle implementazioni della crittografia post-quantistica](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Come siamo arrivati a CVE-2026-9539 con gli snapshot](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - Fuzzer contro IA: confronto tra Fuzzilli e BigSleep sui motori JavaScript](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
