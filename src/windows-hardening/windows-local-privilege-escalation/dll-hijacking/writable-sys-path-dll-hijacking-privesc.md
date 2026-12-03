# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Escalatione dei privilegi tramite PATH di sistema scrivibile e DLL hijacking

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Introduzione

Se puoi **scrivere in una directory del `PATH` a livello di sistema** (non soltanto nel tuo `PATH` utente), potresti riuscire a **escalare i privilegi** sul sistema.

Questo può essere sfruttato tramite **DLL hijacking** quando un servizio o processo con privilegi superiori tenta di caricare una DLL che non esiste nelle posizioni di ricerca precedenti e finisce per cercarla nella directory scrivibile del `PATH` di sistema.

Una voce scrivibile nel `PATH` del computer è solo una **condizione preliminare**, non la prova dell'esecuzione di codice. Per un'applicazione non pacchettizzata che usa l'ordine di ricerca standard, si arriva a `PATH` dopo reindirizzamento, API set, SxS, l'elenco dei moduli caricati, KnownDLLs, le directory dell'applicazione e di Windows e la directory corrente. Un percorso completo o una policy `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` possono escludere completamente `PATH`.<sup>[[4]](#references)</sup>

Per ulteriori informazioni sul **DLL hijacking**, consulta:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Escalazione dei privilegi tramite DLL hijacking

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Individuare una DLL mancante

Per prima cosa, **individua un processo** in esecuzione con **privilegi superiori** che tenta di **caricare una DLL da una directory scrivibile del `PATH` di sistema**.

Ricorda che questa tecnica dipende da una voce del **PATH del computer/sistema** , non soltanto dal tuo **PATH utente**. Pertanto, prima di dedicare tempo a Procmon, conviene enumerare le voci del **PATH del computer** e verificare quali sono scrivibili:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

Il testo degli ACL può essere fuorviante, perché l'appartenenza ai gruppi, le ACE di negazione e le autorizzazioni ereditate influiscono sul risultato. In un test autorizzato, una prova di creazione/eliminazione verifica **l'accesso effettivo del token corrente** (è invasiva e può generare avvisi):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Verifica il `PATH` effettivo del processo di destinazione

Il `PATH` del computer letto dal registro contiene dati di configurazione; il caricatore usa il blocco dell'ambiente del **processo di destinazione**. Ogni processo possiede un blocco dell'ambiente e, normalmente, un processo figlio eredita una copia dell'ambiente del genitore. Di conseguenza, un servizio in esecuzione da molto tempo può conservare un valore precedente, e un servizio avviato con un ambiente personalizzato può differire dal valore visualizzato nella shell. Considera una verifica Procmon osservata sulla directory esatta da parte del PID di destinazione come dato certo; dopo aver modificato `PATH` in un laboratorio, riavvia l'albero di processi pertinente o riavvia il computer prima di concludere che la ricerca non avviene.<sup>[[5]](#references)</sup>

In questi casi, il problema è che probabilmente quei processi sono già in esecuzione. Per individuare le DLL che i servizi tentano di caricare senza riuscirci, avvia Procmon il prima possibile (prima dell'avvio dei processi), quindi:

> [!WARNING]
> Aggiungere una directory scrivibile dall'utente al `PATH` del computer **crea la condizione di vulnerabilità**. Fallo solo in una VM di ricerca isolata per individuare quali processi privilegiati raggiungono il `PATH`; su un host sottoposto a valutazione, monitora la voce scrivibile esistente senza modificare la configurazione di sistema.<sup>[[1]](#references)</sup>

- **Crea** la cartella `C:\privesc_hijacking` e aggiungi il percorso `C:\privesc_hijacking` alla **variabile d'ambiente System Path**. Puoi farlo **manualmente** oppure con **PS**:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Avvia **`procmon`** e vai a **`Options`** --> **`Enable boot logging`** , quindi premi **`OK`** nella finestra di dialogo.
- Quindi, **riavvia**. Al riavvio del computer, **`procmon`** inizierà a **registrare** gli eventi il prima possibile.
- Quando **Windows** è **avviato, esegui di nuovo `procmon`** : ti dirà che è già in esecuzione e ti **chiederà se vuoi salvare** gli eventi in un file. Rispondi **sì** e **salva gli eventi in un file**.
- **Dopo** che il **file** è stato **generato**, **chiudi** la finestra di **`procmon`** aperta e **apri il file degli eventi**.
- Aggiungi questi **filtri** per trovare tutte le DLL che un **processo ha tentato di caricare** dalla cartella scrivibile del System Path:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **La registrazione di avvio è necessaria solo per i servizi che si avviano troppo presto** per poterli osservare altrimenti. Se puoi **avviare il servizio/programma di destinazione su richiesta** (ad esempio interagendo con la relativa interfaccia COM, riavviando il servizio o riavviando un'attività pianificata), di solito è più rapido mantenere una normale acquisizione di Procmon con filtri come **`Path contains .dll`**, **`Result is NAME NOT FOUND`** e **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>DLL non rilevate

Eseguendo questa operazione su una **macchina virtuale gratuita (VMware) con Windows 11** , ho ottenuto questi risultati:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

In questo caso, ignora i risultati `.exe`. I tentativi di caricamento delle DLL mancanti provenivano da:

| Servicio                         | DLL                | Riga di comando                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Utilità di pianificazione (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Servizio Criteri di diagnostica (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

L'esempio seguente usa la tecnica descritta in questo articolo su [**sfruttare `WptsExtensions.dll` per l'escalation dei privilegi**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Altri candidati da esaminare

`WptsExtensions.dll` è un buon esempio, ma non è l'unica **DLL fantasma** ricorrente che si trova nei servizi con privilegi elevati. Le moderne regole di ricerca e i cataloghi pubblici di hijacking continuano a tenere traccia di nomi come:<sup>[[2]](#references)</sup>

| Servizio / scenario | DLL mancante | Note |
| --- | --- | --- |
| Utilità di pianificazione (`Schedule`) | `WptsExtensions.dll` | Un classico candidato per **SYSTEM** sui sistemi client. Utile quando la directory scrivibile si trova nel **PATH del computer** e il servizio cerca la DLL durante l'avvio. |
| NetMan su Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Interessante nelle edizioni **server** , perché il servizio viene eseguito come **SYSTEM** e in alcune build può essere **attivato su richiesta da un utente normale** , risultando più utile nei casi in cui l'unica opzione è il riavvio. |
| Servizio Piattaforma dispositivi connessi (`CDPSvc`) | `cdpsgshims.dll` | Di solito restituisce inizialmente **`NT AUTHORITY\LOCAL SERVICE`** . Spesso è comunque sufficiente, perché il token dispone di **`SeImpersonatePrivilege`**, quindi è possibile concatenare l'attacco con [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Considera questi nomi **indizi per il triage**, non successi garantiti: dipendono da **SKU e build** e Microsoft può modificarne il comportamento tra una versione e l'altra. Il punto fondamentale è cercare **DLL mancanti nei servizi privilegiati che percorrono il PATH della macchina**, soprattutto se il servizio può essere **riattivato senza riavviare**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Convalida una possibile vulnerabilità prima di sfruttarla

Un evento `NAME NOT FOUND` da solo non è sufficiente. Prima di collocare un payload, verifica l'intera catena:<sup>[[1]](#references)[[4]](#references)</sup>

1. L'evento corrisponde al **PID, alla riga di comando, all'account del servizio e al livello di integrità** previsti, e il percorso mancante è esattamente una directory scrivibile del `PATH` della macchina.
2. Per lo stesso nome base della DLL, nessuna directory precedente restituisce `SUCCESS` e il modulo non è già disponibile nell'elenco dei moduli caricati, in KnownDLLs, tramite reindirizzamento o mediante un manifest SxS.
3. La verifica si ripete quando un utente con privilegi limitati avvia l'attivazione prevista. Una ricerca eseguita solo all'avvio è utilizzabile, ma molto meno pratica di una attivabile su richiesta.
4. L'architettura del payload corrisponde a quella del processo. Se in seguito l'applicazione risolve le esportazioni, crea un proxy della DLL legittima o esporta i simboli previsti; vedi [Creazione e compilazione di DLL](README.md#creating-and-compiling-dlls).
5. Per prima cosa usa una DLL canary innocua che registri PID, identità e timestamp. In Procmon, verifica che venga eseguito un **`Load Image`** riuscito dal percorso in cui l'hai collocata, invece di presumere che una precedente verifica del file ne abbia causato l'esecuzione.

### <span class="translation-source-anchor" id="exploitation"></span>Sfruttamento

Per **escalare i privilegi**, dirotta **`WptsExtensions.dll`**. Una volta noti il **percorso** e il **nome** , genera la DLL malevola.

Puoi [**provare a usare uno qualsiasi di questi esempi**](README.md#creating-and-compiling-dlls). Puoi eseguire payload come: ottenere una shell inversa, aggiungere un utente, eseguire un beacon...

> [!WARNING]
> Nota che **non tutti i servizi vengono eseguiti** come **`NT AUTHORITY\SYSTEM`**. Alcuni vengono eseguiti come **`NT AUTHORITY\LOCAL SERVICE`**, che dispone di **meno privilegi**; pertanto, abusare di uno di questi servizi potrebbe non consentirti di creare un nuovo utente.\
> Tuttavia, questo account dispone del diritto utente **`SeImpersonatePrivilege`** , quindi puoi usare la [**suite Potato per escalare i privilegi**](../roguepotato-and-printspoofer.md). In questo caso, una shell inversa è un'opzione migliore rispetto al tentativo di creare un utente.

Il servizio **Utilità di pianificazione** viene normalmente eseguito come **`NT AUTHORITY\SYSTEM`**, ma verifica la configurazione effettiva e non dedurre l'identità di esecuzione dal solo nome del servizio:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Dopo aver **generato la DLL malevola** (_nel mio caso ho usato una shell inversa x64 e ho ottenuto una shell, ma Defender l'ha terminata perché proveniva da msfvenom_), salvala nel percorso System scrivibile con il nome **WptsExtensions.dll** e **riavvia** il computer (oppure riavvia il servizio o fai ciò che serve per eseguire di nuovo il servizio/programma interessato).

Al riavvio del servizio, la **DLL dovrebbe essere caricata ed eseguita** (puoi **riutilizzare** il trucco di **Procmon** per verificare che la **libreria sia stata caricata come previsto**).

> [!NOTE]
> Pianifica la pulizia prima di attivare la procedura. Un servizio può mantenere la DLL mappata e bloccare il file finché non viene arrestato; per `WptsExtensions.dll`, arrestare l'Utilità di pianificazione richiede privilegi elevati. Dopo aver ottenuto il contesto previsto, arresta in sicurezza il processo di destinazione, rimuovi il payload e ripristina qualsiasi modifica a `PATH` apportata solo per il laboratorio.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Correzione / rilevamento

Rimuovi le autorizzazioni di scrittura troppo permissive da tutte le directory di `PATH` a livello di computer e rimuovi le voci obsolete. Gli sviluppatori dovrebbero caricare le librerie attendibili tramite il percorso completo oppure limitare la risoluzione usando `SetDefaultDllDirectories` / i flag di ricerca di `LoadLibraryEx`. I responsabili della difesa possono correlare le modifiche a `PATH` a livello di computer con i processi privilegiati che caricano DLL da directory non di sistema e scrivibili dagli utenti.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Il DLL hijacking in Windows (si spera) spiegato chiaramente](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [DLL sospetta caricata per persistenza o escalation dei privilegi](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [DLL hijacking – escalation dei privilegi in Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Ordine di ricerca delle librerie a collegamento dinamico](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Variabili d'ambiente](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
