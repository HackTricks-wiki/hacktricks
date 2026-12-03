# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Sfruttamento delle race condition nel kernel tramite percorsi lenti dell’Object Manager

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Perché è importante ampliare la finestra della race condition

Molte LPE del kernel di Windows seguono lo schema classico `check_state(); NtOpenX("name"); privileged_action();`. Sull’hardware moderno, una chiamata a freddo a `NtOpenEvent`/`NtOpenSection` risolve un nome breve in circa 2 µs, lasciando pochissimo tempo per modificare lo stato verificato prima che venga eseguita l’azione privilegiata. Costringendo deliberatamente la ricerca nello spazio dei nomi dell’Object Manager (OMNS) del passaggio 2 a durare decine di microsecondi, l’utente malintenzionato ottiene tempo sufficiente per vincere con regolarità race condition altrimenti instabili, senza dover effettuare migliaia di tentativi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Nozioni di base sul funzionamento interno delle ricerche dell’Object Manager

* **Struttura OMNS** – I nomi, ad esempio `\BaseNamedObjects\Foo`, vengono risolti directory per directory. Per ogni componente, il kernel individua e apre una *Object Directory* e confronta stringhe Unicode. Lungo il percorso possono essere attraversati collegamenti simbolici (ad es. lettere di unità).
* **Limite di UNICODE_STRING** – I percorsi OM sono contenuti in una `UNICODE_STRING`, il cui `Length` è un valore a 16 bit. Il limite assoluto è di 65 535 byte (32 767 code point UTF-16). Con prefissi come `\BaseNamedObjects\`, l’utente malintenzionato controlla comunque circa 32 000 caratteri.
* **Prerequisiti dell’attaccante** – Qualsiasi utente può creare oggetti all’interno di directory scrivibili, come `\BaseNamedObjects`. Quando il codice vulnerabile usa un nome al loro interno o segue un collegamento simbolico che vi punta, l’utente malintenzionato può controllare le prestazioni della ricerca senza privilegi speciali.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Primitiva di rallentamento n. 1 – Un singolo componente di lunghezza massima

Il costo della risoluzione di un componente è approssimativamente proporzionale alla sua lunghezza, perché il kernel deve confrontare una stringa Unicode con ogni voce della directory padre. La creazione di un evento con un nome lungo 32 kB aumenta immediatamente la latenza di `NtOpenEvent` da circa 2 µs a 35 µs su Windows 11 24H2 (piattaforma di test Snapdragon X Elite).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Note pratiche*

- È possibile raggiungere il limite di lunghezza con qualsiasi oggetto kernel dotato di nome (eventi, sezioni, semafori…).
- I collegamenti simbolici o i punti di analisi possono indirizzare un breve nome “vittima” a questo componente enorme, applicando così il rallentamento in modo trasparente.
- Poiché tutto si trova in spazi dei nomi scrivibili dall’utente, il payload funziona anche con un livello di integrità utente standard.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Primitiva di rallentamento n. 2 – Directory ricorsive profonde

Una variante più aggressiva alloca una catena di migliaia di directory (`\BaseNamedObjects\A\A\...\X`). Ogni passaggio attiva la logica di risoluzione delle directory (controlli ACL, ricerche hash, conteggio dei riferimenti), quindi la latenza per livello è superiore a quella di un singolo confronto di stringhe. Con circa 16 000 livelli (limite imposto dalle stesse dimensioni di `UNICODE_STRING`), i tempi misurati empiricamente superano la soglia di 35 µs raggiunta con singoli componenti lunghi.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Alterna il carattere a ogni livello (`A/B/C/...`) se la directory padre inizia a rifiutare i duplicati.
* Conserva un array di handle per poter eliminare ordinatamente la catena dopo lo sfruttamento ed evitare di inquinare lo spazio dei nomi.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Primitiva di rallentamento n. 3 – Directory shadow, collisioni hash e riesame dei collegamenti simbolici (minuti anziché microsecondi)

Le directory degli oggetti supportano le **directory shadow** (ricerche di ripiego) e tabelle hash a bucket per le voci. Sfrutta entrambe queste funzionalità, insieme al limite di 64 riesami dei collegamenti simbolici, per moltiplicare il rallentamento senza superare la lunghezza di `UNICODE_STRING`:

1. Crea due directory sotto `\BaseNamedObjects`, ad es. `A` (ombra) e `A\A` (destinazione). Crea la seconda usando la prima come directory ombra (`NtCreateDirectoryObjectEx`), così le ricerche non riuscite in `A` proseguono in `A\A`.
2. Riempi ogni directory con migliaia di **nomi in collisione** che ricadono nello stesso bucket hash (ad es., variando le cifre finali e mantenendo invariato il valore di `RtlHashUnicodeString`). Le ricerche diventano così scansioni lineari O(n) all'interno di una singola directory.
3. Crea una catena di circa 63 **collegamenti simbolici dell'Object Manager** che effettuano ripetutamente il reindirizzamento verso il lungo suffisso `A\A\…`, esaurendo il budget di reindirizzamento. Ogni reindirizzamento riavvia l'analisi dall'inizio, moltiplicando il costo delle collisioni.
4. La ricerca del componente finale (`...\\0`) richiede ora **minuti** su Windows 11 quando sono presenti 16 000 collisioni per directory, garantendo praticamente la vittoria della race condition per gli exploit LPE one-shot nel kernel.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Perché è importante*: un rallentamento di minuti trasforma le race condition one-shot alla base degli LPE in exploit deterministici.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Note sui nuovi test del 2025 e strumenti già pronti

- James Forshaw ha ripubblicato la tecnica con misurazioni aggiornate su Windows 11 24H2 (ARM64). Le aperture di riferimento restano intorno a 2 µs; un componente da 32 kB porta il valore a circa 35 µs e le catene con directory ombra, collisioni e 63 reindirizzamenti raggiungono ancora circa 3 minuti, confermando che le tecniche di base funzionano anche nelle build attuali. Il codice sorgente e l'harness per le misurazioni delle prestazioni sono nel post aggiornato di Project Zero.<sup>[[1]](#references)</sup>
- Puoi automatizzare la configurazione usando il pacchetto pubblico `symboliclink-testing-tools`: `CreateObjectDirectory.exe` per creare la coppia ombra/destinazione e `NativeSymlink.exe` in un ciclo per generare la catena di 63 passaggi. In questo modo eviti di scrivere a mano wrapper `NtCreate*` e mantieni coerenti gli ACL.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Misurare la finestra della race condition

Integra nel tuo exploit un semplice harness per misurare quanto si amplia la finestra sull'hardware della vittima. Il frammento qui sotto apre l'oggetto di destinazione `iterations` volte e restituisce il costo medio per apertura usando `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

I risultati alimentano direttamente la strategia di orchestrazione della race condition (ad es., il numero di thread worker necessari, gli intervalli di attesa e quanto in anticipo occorre modificare lo stato condiviso).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Flusso di sfruttamento

1. **Individua l'apertura vulnerabile** – Traccia il percorso nel kernel (tramite simboli, ETW, tracciamento dell'hypervisor o reverse engineering) finché non trovi una chiamata `NtOpen*`/`ObOpenObjectByName` che analizza un nome controllato dall'attaccante o un collegamento simbolico in una directory scrivibile dall'utente.
2. **Sostituisci quel nome con un percorso lento**
   - Crea il componente lungo o la catena di directory sotto `\BaseNamedObjects` (o un'altra radice OM scrivibile).
   - Crea un collegamento simbolico in modo che il nome previsto dal kernel venga ora risolto nel percorso lento. Puoi indirizzare la ricerca della directory del driver vulnerabile alla tua struttura senza modificare la destinazione originale.
3. **Attiva la race condition**
   - Il thread A (vittima) esegue il codice vulnerabile e rimane bloccato durante la ricerca lenta.
   - Il thread B (attaccante) modifica lo stato protetto (ad es., scambia un handle di file, riscrive un collegamento simbolico o cambia la sicurezza dell'oggetto) mentre il thread A è occupato.
   - Quando il thread A riprende e compie l'azione con privilegi elevati, rileva uno stato obsoleto ed esegue l'operazione controllata dall'attaccante.
4. **Pulisci** – Elimina la catena di directory e i collegamenti simbolici per evitare di lasciare artefatti sospetti o interferire con gli utenti legittimi dell'IPC.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Catena applicata: segnaposto mutabili di Cloud Files + commutazione dei percorsi dell'Object Manager

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), pubblicato come bypass per RoguePlanet (CVE-2026-50656), dimostra un modello di sfruttamento più ampio: indurre uno scanner con privilegi elevati a classificare una rappresentazione di un file logico, per poi modificarne sia i byte sia la risoluzione dello spazio dei nomi prima che la procedura di correzione lo utilizzi. La PoC combina una vulnerabilità TOCTOU durante l'idratazione di Cloud Files, un fallback a directory ombra dell'Object Manager, la cattura di un nome generato da CLFS e un collegamento a una condivisione amministrativa locale, trasformando così la pulizia di Defender in una scrittura di DLL protetta.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Sostituire il contenuto durante l'idratazione di Cloud Files

Registrare una directory scrivibile dall'aggressore come radice di sincronizzazione Cloud Files, collegare un callback `CF_CALLBACK_TYPE_FETCH_DATA` e creare un segnaposto le cui dimensioni dichiarate corrispondano a un trigger di rilevamento deterministico, come lo ZIP EICAR. La prima richiesta restituisce il trigger e modifica lo stato del callback; le richieste successive restituiscono il payload. Dopo che lo scanner ha classificato la prima rappresentazione, ottenere la chiave di trasferimento e riavviare l'idratazione con metadati delle dimensioni del payload, quindi forzare l'idratazione fino a EOF.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

Il confine di sicurezza viene meno se la scansione, il verdetto e la correzione fanno riferimento soltanto a un percorso o all'identità del segnaposto: nessuno dei due garantisce che una successiva idratazione restituisca i byte sottoposti a ispezione.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Modificare un percorso invariabile tramite un fallback a directory ombra

Creare una directory Object Manager di destinazione e una seconda directory con `NtCreateDirectoryObjectEx`, passando l'handle della destinazione come directory ombra/di fallback. Inserire una voce `WD_SCAN` con lo stesso nome in entrambi i livelli di risoluzione: la voce visibile punta alla directory di lavoro normale, mentre quella di fallback punta a `\CLFS\??\<working-directory>`. Fornire a Defender solo il percorso invariabile riportato di seguito; eliminando il collegamento visibile mentre l'operazione è in corso, la stessa stringa finisce per risolversi nella voce basata su CLFS.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

È una tecnica diversa dall'utilizzare le directory ombra solo per rallentare la ricerca: l'aggressore modifica il **significato** di un percorso già accettato senza modificarne la stringa.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Catturare il nome generato e installare un collegamento specifico per il nome del file

Monitorare la directory di lavoro con `ReadDirectoryChangesW`. Al primo `FILE_ACTION_ADDED`, rimuovere il collegamento visibile `WD_SCAN` per attivare la ricerca di fallback. Catturare il secondo nome file generato, aprire il file correlato a CLFS e bloccare l'intervallo `0..MAXLONGLONG` con `LockFileEx`. Mentre l'operazione con privilegi è bloccata, sostituire `WD_SCAN` nella directory visibile con una vera directory Object Manager e creare un collegamento simbolico figlio con il nome ricavato dal file osservato (la PoC ne rimuove gli ultimi quattro caratteri). Puntarlo alla destinazione protetta tramite SMB locale:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Il processo senza privilegi non può scrivere direttamente in quella destinazione, ma il contesto SYSTEM di Defender può attraversare la condivisione amministrativa loopback. Combinare l'osservazione del nome generato con un collegamento Object Manager specifico per il nome del file evita di dover prevedere in anticipo l'artefatto della correzione.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Stabilizzare la race della pulizia e attivare un loader con privilegi elevati

Prima della scansione, la PoC memorizza un PE valido (`ntdll.dll`) nel flusso di dati alternativo NTFS `:stream` del segnaposto. Dopo che il reindirizzamento crea il file base protetto, apre `phoneinfo.dll:stream` con accesso di esecuzione e mantiene attiva una mappatura `PAGE_EXECUTE_READ | SEC_IMAGE` mentre la pulizia riprende; gli oggetti file/sezione attivi limitano l'eliminazione o la sostituzione durante la race finale. L'idratazione riavviata restituisce ora la DLL del payload anziché EICAR, quindi il file base protetto contiene codice controllato dall'aggressore.<sup>[[4]](#references)</sup>

Una scrittura protetta viene quindi convertita in esecuzione come SYSTEM collocando un `Report.wer` appositamente creato in `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` e invocando `\Microsoft\Windows\Windows Error Reporting\QueueReporting` tramite l'API COM dell'Utilità di pianificazione. In questa catena, l'elaborazione WER con privilegi elevati carica il file `C:\Windows\System32\phoneinfo.dll` predisposto; una connessione named pipe viene usata come segnale dell'esecuzione del payload.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Indicatori per il rilevamento

Le correlazioni utili sono più specifiche di un singolo nome di file temporaneo e coprono tutte le transizioni di namespace nella catena:<sup>[[4]](#references)</sup>

- Un provider Cloud Files registrato di recente, seguito dal rilevamento di EICAR e da `CF_OPERATION_TYPE_RESTART_HYDRATION` sullo stesso segnaposto.
- Percorsi di Object Manager contenenti `WD_TARGET_*`, `WD_SHADOW_*` o `WD_SCAN`, in particolare un percorso di scansione sotto `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Creazione di un file CLFS, seguita da un blocco esclusivo dell'intero file e dall'accesso loopback a `\\127.0.0.1\C$\Windows\System32\*.dll` da parte di un processo di sicurezza con privilegi elevati.
- Creazione di una DLL in System32 insieme a un ADS NTFS, seguita dalla mappatura del flusso con `SEC_IMAGE`.
- Una voce nella coda WER creata dall'aggressore, seguita dall'esecuzione manuale insolita di `\Microsoft\Windows\Windows Error Reporting\QueueReporting` e dal caricamento dell'immagine della DLL predisposta.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Catena applicata: sostituzione del punto di montaggio sincronizzata tramite oplock durante la correzione con privilegi elevati

Un modello LPE riutilizzabile si verifica quando uno scanner con privilegi elevati controlla un file controllato dall'aggressore e in seguito interviene riaprendo il **percorso** , anziché continuare a operare tramite handle convalidati. FalconFlank è un esempio pubblico che prende di mira il flusso di lavoro di rimozione delle macro di Office di CrowdStrike Falcon; il repository dichiara di aver effettuato test su Windows 11 25H2 e Windows Server 2025 con i criteri pertinenti abilitati, ma non pubblica alcun CVE, intervallo di build interessate, avviso del fornitore o stato delle patch; pertanto, considera non verificata e dipendente dalla build l'affermazione specifica sul prodotto.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Struttura della race condition

1. Crea una struttura di directory scrivibile il cui nome relativo finale sia adatto alla destinazione prevista. L'esempio usa `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, ma inizialmente scrive in `bcrypt.dll` un documento con macro OLE, non una DLL PE. Il rilevamento basato sul contenuto attiva la correzione, mantenendo il nome di base controllato dall'aggressore per il successivo side-loading.<sup>[[5]](#references)</sup>
2. Apri le directory con condivisione ampia e `FILE_OPEN_REPARSE_POINT`, quindi richiedi un oplock RH asincrono sul file di attivazione usando `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` e `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Attendi l'evento overlapped e usa il suo completamento come segnale per la sostituzione del percorso. La notifica di interruzione di un oplock RH è indicativa, non dimostra che ogni operazione in conflitto sia bloccata; la possibilità di sfruttamento dipende quindi ancora dall'esatta sequenza di apertura e correzione della vittima.<sup>[[5]](#references)[[7]](#references)</sup>
3. Dopo l'interruzione, elimina la directory finale con `FileDispositionInformationEx` (classe di informazioni 64) usando i flag di eliminazione e semantica POSIX, chiudine l'handle e applica un `IO_REPARSE_TAG_MOUNT_POINT` alla directory padre ormai vuota con `FSCTL_SET_REPARSE_POINT_EX`. Il punto di montaggio reindirizza il suffisso invariato verso un albero protetto, ad esempio `\\SystemRoot\\System32\\WindowsPowerShell`; l'impostazione di un punto di analisi non riesce se la directory non è vuota, il che spiega il passaggio di eliminazione precedente.<sup>[[5]](#references)[[8]](#references)</sup>
4. Riprendi il flusso di lavoro con privilegi elevati. Se risolve nuovamente la stringa senza verificare che la catena di directory e l'oggetto finale siano quelli esaminati in precedenza, lo stesso percorso logico raggiunge ora la directory protetta scelta dall'aggressore. Nell'esempio, il successo viene verificato riaprendo `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` in lettura/scrittura dal processo originale; ciò distingue la primitiva di scrittura da confused deputy dalla successiva fase di esecuzione del codice.<sup>[[5]](#references)</sup>
5. Sostituire il file risultante con la DLL reale e attivare un loader con privilegi elevati. Il PoC usa `CreateTransaction` + `CreateFileTransacted`, tronca il file, mappa la sostituzione delle dimensioni della DLL, copia il PE ed esegue il commit; TxF associa l'handle del file e le successive operazioni basate su handle alla transazione, ma è un meccanismo di sostituzione successivo alla race, non la causa della violazione del confine dei privilegi.<sup>[[5]](#references)[[9]](#references)</sup>
6. Infine, eseguire un'attività pianificata esistente con privilegi elevati, il cui eseguibile verifica il nome file adiacente inserito. FalconFlank richiama `\\Microsoft\\Windows\\Application Experience\\MareBackup`, attende che la DLL si connetta a `\\??\\pipe\\FALCONFLANK` e quindi elimina il file inserito. Non presumere un token specifico risultante basandosi solo sul nome dell'attività: verificare il processo avviato, il percorso del modulo, il livello di integrità e il token nella build testata.<sup>[[5]](#references)</sup>

La domanda fondamentale dell'audit non è quindi «il servizio convalida il percorso di input originale?», ma «ogni modifica con privilegi elevati resta associata agli stessi oggetti file e directory aperti che sono stati convalidati?». Mantenere gli handle aperti durante la verifica e l'utilizzo, aprire gli oggetti figlio relativamente a un handle di directory attendibile, rifiutare tag di reparse imprevisti e riconvalidare l'identità del file prima della modifica consente di prevenire questa classe di bug di sostituzione del percorso.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Rilevamento e analisi del PoC

Un rilevamento ad alto valore correla la transizione dello spazio dei nomi con il componente che opera con privilegi elevati: un'intestazione OLE sotto un nome base DLL in un albero temporaneo con nome GUID, un'interruzione dell'oplock, la rimozione in stile POSIX della directory foglia, la creazione di un punto di montaggio diretto a una directory Windows protetta e la creazione o modifica dello stesso nome base sotto tale destinazione. Per l'esempio pubblico, aggiungere `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, l'esecuzione manuale di `MareBackup` e la named pipe `FALCONFLANK` come indicatori più specifici; nessuno di essi è sufficiente da solo.<sup>[[5]](#references)</sup>

Quando si riproduce il PoC, tenere conto di tre difetti di affidabilità nel sorgente pubblicato: chiama `FlushFileBuffers` passando il puntatore all'array di byte incorporato invece dell'handle del file, controlla un `HRESULT` non aggiornato dopo `GetFolder`, `GetTask` e `Run`, e usa cicli di ritentativo/attesa senza limiti per l'eliminazione della directory, la creazione del reparse point, l'evento oplock e la connessione alla pipe.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Considerazioni operative

- **Combinare le primitive** – È possibile usare un nome lungo *per ogni livello* di una catena di directory per ottenere una latenza ancora maggiore, fino a esaurire la dimensione di `UNICODE_STRING`.
- **Bug one-shot** – L'estensione della finestra (da decine di microsecondi a minuti) rende realistici i bug «a singolo trigger» se abbinata al blocco dell'affinità della CPU o alla preemption assistita dall'hypervisor.
- **Effetti collaterali** – Il rallentamento interessa solo il percorso malevolo, quindi le prestazioni complessive del sistema rimangono invariate; i difensori se ne accorgeranno di rado, a meno che non monitorino la crescita dello spazio dei nomi.
- **Pulizia** – Mantenere gli handle di ogni directory/oggetto creato per poter chiamare successivamente `NtMakeTemporaryObject`/`NtClose`. In caso contrario, le catene di directory senza limiti potrebbero persistere anche dopo il riavvio.
- **Race del file system** – Se il percorso vulnerabile viene infine risolto tramite NTFS, è possibile applicare un oplock (ad esempio `SetOpLock.exe` dello stesso toolkit) al file sottostante mentre è in corso il rallentamento OM, bloccando il componente per altri millisecondi senza modificare il grafo OM.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Note di sicurezza

- Il codice del kernel che si basa su oggetti con nome dovrebbe riconvalidare lo stato sensibile alla sicurezza *dopo* l'apertura oppure acquisire un riferimento prima del controllo (chiudendo la finestra TOCTOU).
- Imporre limiti superiori alla profondità/lunghezza del percorso OM prima di dereferenziare i nomi controllati dall'utente. Rifiutare i nomi troppo lunghi costringe gli aggressori a tornare alla finestra di microsecondi.
- Strumentare la crescita dello spazio dei nomi dell'Object Manager (ETW `Microsoft-Windows-Kernel-Object`) per rilevare catene sospette composte da migliaia di componenti sotto `\BaseNamedObjects`.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Project Zero – Tecniche di sfruttamento di Windows: vincere le race condition con le ricerche nei percorsi](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (revisione be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (revisione 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - Come usare NTFS transazionale](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
