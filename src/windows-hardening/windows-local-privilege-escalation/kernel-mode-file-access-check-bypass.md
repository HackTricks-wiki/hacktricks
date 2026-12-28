# <span class="translation-source-anchor" id="kernel-mode-file-access-check-bypasses"></span>Elusioni dei controlli di accesso ai file in modalità kernel

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="vulnerable-driver-pattern"></span>Schema del driver vulnerabile

Un driver non preserva il confine di sicurezza del chiamante limitandosi a impersonarlo. Le aperture di oggetti in modalità kernel normalmente ignorano i controlli di accesso. `OBJ_KERNEL_HANDLE` rende accessibile l'handle risultante solo dalla modalità kernel. Quando un driver apre o manipola un oggetto per conto della modalità utente, deve usare anche `OBJ_FORCE_ACCESS_CHECK`, affinché Object Manager verifichi l'accesso richiesto rispetto al token effettivo.<sup>[[3]](#references)[[4]](#references)</sup>

Verifica gli IOCTL di gestione dei file e le callback di creazione per individuare questa sequenza:<sup>[[3]](#references)[[4]](#references)</sup>

1. La modalità utente fornisce un percorso, un handle di origine, l'accesso desiderato o il tipo di operazione.
2. Il driver impersona il chiamante, ma chiama `IoCreateFileEx`, `ZwCreateFile` o una routine simile senza `OBJ_FORCE_ACCESS_CHECK`.
3. Un handle di file o directory utilizzabile solo dal kernel viene salvato nello stato per-handle.
4. Un'operazione successiva decide se impersonare in base a uno stato influenzabile dall'autore dell'attacco, come la maschera di accesso richiesta durante la prima apertura.
5. Il ramo privilegiato esegue una ridenominazione o crea un collegamento usando una classe di informazioni `BypassAccessCheck`.

Si tratta di una **primitiva di file con confused deputy**, non necessariamente di corruzione della memoria. Un'inversione dello stato particolarmente pericolosa è: «richiesta di scrittura significa impersonare; nessuna richiesta di scrittura significa mantenere i privilegi». Con questa progettazione, richiedere deliberatamente solo l'accesso in lettura può sbloccare il percorso più potente.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="vsmb-example-privileged-root-plus-privileged-rename"></span>Esempio vSMB: radice privilegiata e ridenominazione privilegiata

`storvsp.sys` implementa Virtual Server Message Block (vSMB). Quando la funzionalità **Piattaforma macchina virtuale** è abilitata, la modalità utente può accedere a `\Device\STORVSP` tramite `\\.\STORVSP`. Un percorso di file system vSMB ha la forma `\\.\STORVSP\VSMB\??\C:\path`. CVE-2025-59517 e CVE-2025-64673 hanno mostrato come due decisioni incoerenti sul controllo degli accessi potessero trasformare questa interfaccia in un'escalation dei privilegi locale.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

La corrispondenza tra funzioni e CVE indicata dalla fonte deriva dal reverse engineering del binario corretto, non dal codice sorgente Microsoft. I ricercatori avvertono che i due identificatori potrebbero corrispondere alle funzioni opposte.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="1-create-a-read-only-share-rooted-at-a-protected-directory"></span>1. Crea una condivisione di sola lettura con radice in una directory protetta

Il percorso di creazione vulnerabile registrava i diritti richiesti in flag persistenti come `HasReadAccess`, `HasWriteAccess` e `HasAppendAccess`. Apriva quindi il percorso sottostante con `OBJ_KERNEL_HANDLE`, ma senza `OBJ_FORCE_ACCESS_CHECK`. L'impersonazione tentata, quindi, non faceva sì che l'apertura del file rispettasse le autorizzazioni NTFS del chiamante.<sup>[[3]](#references)[[4]](#references)</sup>

Richiedi solo `FILE_READ_DATA`. In questo modo `HasWriteAccess` rimane disattivato, ma si ottiene comunque una condivisione la cui radice interna è una directory protetta:<sup>[[3]](#references)</sup>

```c
HANDLE root = CreateFileW(
    L"\\\\.\\STORVSP\\VSMB\\??\\C:\\Windows\\System32\\",
    FILE_READ_DATA,
    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
    NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS | FILE_ATTRIBUTE_DIRECTORY,
    NULL
);
```

L’artefatto importante non è un handle di directory System32 in modalità utente. È un handle di dispositivo vSMB associato a uno stato del driver che contiene un handle radice del kernel con privilegi elevati.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="2-turn-the-state-mismatch-into-protected-file-replacement"></span>2. Trasformare la discrepanza di stato nella sostituzione di un file protetto

L’IOCTL `0x240330` accettava un handle di file sorgente, una classe di informazioni e un buffer di informazioni a lunghezza variabile:<sup>[[3]](#references)</sup>

```c
#define IOCTL_VSMB_SET_INFORMATION_FILE_REQUEST 0x240330

typedef struct _VSMB_SET_INFO {
    DWORD Version;
    DWORD Reserved;
    UINT64 SourceHandle;
    DWORD InformationClass;
    DWORD BufferLength;
    BYTE Buffer[1];
} VSMB_SET_INFO;
```

Il gestore vulnerabile accettava `FileRenameInformation`, `FileLinkInformation` e `FileRenameInformationEx`. Per un normale percorso di ridenominazione, separava il percorso della directory padre dal componente finale, quindi apriva la directory padre relativamente all’handle radice memorizzato. Anche questa apertura usava `OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE` senza `OBJ_FORCE_ACCESS_CHECK`. Un `RootDirectory` non nullo, fornito dall’attaccante all’interno della struttura di ridenominazione, veniva rifiutato; il driver forniva quindi il proprio handle di directory privilegiato.<sup>[[3]](#references)</sup>

Il ramo sfruttabile veniva selezionato **non** richiedendo l’accesso in scrittura durante la fase 1:<sup>[[3]](#references)</sup>

- `HasWriteAccess == 1`: impersonare il contesto di sicurezza radice salvato.
- `HasWriteAccess == 0`: saltare l’impersonificazione e convertire `FileRenameInformation` o `FileRenameInformationEx` nella rispettiva variante `BypassAccessCheck`.

Il gestore duplicava l’handle sorgente fornito dall’attaccante in `PsInitialSystemProcess`, vi faceva riferimento come oggetto file, inseriva nella struttura di ridenominazione l’handle privilegiato della directory di destinazione e chiamava `ZwSetInformationFile`. Con `ReplaceIfExists = TRUE`, un file controllato dal chiamante poteva quindi sostituire un file esistente all’interno della radice protetta.<sup>[[3]](#references)</sup>

Quando esamini un gestore simile, segui **sia la provenienza degli handle sia il contesto di sicurezza** in ogni ramo. La convalida degli input, i controlli di overflow degli interi, `IO_STOP_ON_SYMLINK` e la limitazione delle classi di informazioni accettate non compensano la combinazione di un handle radice privilegiato e un’operazione che aggira i controlli di accesso.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="from-protected-write-to-system-execution"></span>Dalla scrittura protetta all’esecuzione come SYSTEM

Una primitiva di sostituzione di file protetti diventa esecuzione di codice quando in seguito un processo privilegiato carica il modulo sostituito. Nella catena dimostrata, la destinazione era `C:\Windows\System32\wuapi.dll`. L’attivazione della classe COM server locale `{72566E27-1ABB-4EB3-B4F0-EB431CB1CB32}` per l’interfaccia `{b4c1d279-966e-44e9-a9c5-ccaf4a77023d}` e la chiamata a `IWaaSRemediation::LaunchDetectionOnly()` facevano sì che un processo SYSTEM caricasse quella DLL.<sup>[[3]](#references)</sup>

Questa chiamata COM è un **trigger di attivazione**, non un [dirottamento del registro COM](com-hijacking.md). La primitiva sui file fornisce il modulo inserito e il caricatore privilegiato ne consente l’esecuzione. Per altre catene basate sulla scrittura di file protetti, individua l’immagine esatta, il percorso della DLL, i criteri di firma, l’architettura, le funzioni esportate e un trigger affidabile prima di scegliere una destinazione. Per il flusso generale di analisi del caricatore, consulta [concatenare una scrittura arbitraria di file al dirottamento di una DLL](dll-hijacking/#chaining-an-arbitrary-file-write-into-a-missing-dll-hijack).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="moving-a-session-0-token-to-the-interactive-desktop"></span>Spostare un token della Sessione 0 sul desktop interattivo

Un payload caricato da un servizio viene normalmente eseguito nella Sessione 0. Per creare un processo interattivo, può ottenere la sessione della console attiva con `WTSGetActiveConsoleSessionId`, abilitare i privilegi del token richiesti, duplicare il token SYSTEM corrente come token primario, e impostarne `TokenSessionId` sulla sessione attiva. `CreateProcessAsUserW` usa quindi quel token con `STARTUPINFO.lpDesktop = L"winsta0\\default"`.<sup>[[3]](#references)[[5]](#references)</sup>

```c
DWORD sid = WTSGetActiveConsoleSessionId();
DuplicateTokenEx(currentToken, MAXIMUM_ALLOWED, NULL,
                 SecurityImpersonation, TokenPrimary, &primary);
SetTokenInformation(primary, TokenSessionId, &sid, sizeof(sid));
si.lpDesktop = L"winsta0\\default";
CreateProcessAsUserW(primary, L"C:\\Windows\\System32\\cmd.exe",
                     NULL, NULL, NULL, FALSE, CREATE_NEW_CONSOLE,
                     NULL, NULL, &si, &pi);
```

Per impostare l'ID sessione di un token in questo scenario è necessario `SeTcbPrivilege`. Anche la stazione di finestre interattiva e il desktop devono concedere al token l'accesso. Per il flusso di lavoro più ampio di copia dei token, consulta [duplicazione dei token dalla Sessione 0](sedebug-+-seimpersonate-copy-token.md).<sup>[[3]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="patch-and-review-guidance"></span>Indicazioni per l'applicazione delle patch e la revisione

Gli aggiornamenti di Microsoft di dicembre 2025 hanno corretto la catena dimostrata. Il reverse engineering ha rilevato che il percorso di creazione vSMB corretto rifiuta le richieste di chiamanti non attendibili che richiedono la radice di una condivisione senza `FILE_WRITE_DATA`. Alle operazioni pertinenti è stato inoltre aggiunto un controllo degli accessi forzato. Questo impedisce l'inversione dello stato prima che un chiamante non privilegiato possa ottenere la radice privilegiata.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

Per il codice dei driver, applica queste regole:<sup>[[3]](#references)[[4]](#references)</sup>

- Aggiungi `OBJ_FORCE_ACCESS_CHECK` ogni volta che un oggetto viene aperto per conto di una richiesta in modalità utente. Non considerare `OBJ_KERNEL_HANDLE` un controllo di autorizzazione.<sup>[[4]](#references)</sup>
- Acquisisci e convalida la modalità del richiedente e il contesto soggetto effettivo. Non lasciare che i diritti richiesti determinino un ramo di esecuzione più privilegiato.
- Convalida gli handle utente con il tipo di oggetto, la maschera di accesso e `UserMode` corretti. Duplicare un handle nel processo di sistema non convalida l'autorizzazione dell'operazione richiesta.
- Mantieni la risoluzione della destinazione relativa a un handle attendibile, ma assicurati che l'handle attendibile stesso sia stato aperto applicando il controllo degli accessi imposto al richiedente.
- Evita le classi `File*BypassAccessCheck` per le operazioni avviate dall'utente. Se il codice interno ne ha davvero bisogno, proteggi quel percorso con una decisione di autorizzazione indipendente dai flag di accesso controllati dall'utente.
- Applica le patch ai sistemi interessati. La superficie vulnerabile è pertinente quando la Virtual Machine Platform carica `storvsp.sys`.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Centro di risposta di sicurezza Microsoft - CVE-2025-59517](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-59517)
- [2] [Centro di risposta di sicurezza Microsoft - CVE-2025-64673](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-64673)
- [3] [Exodus Intelligence - Da condivisione virtuale a shell fisica: sfruttare il controllo degli accessi incoerente di Windows per ottenere LPE](https://blog.exodusintel.com/2026/07/27/from-virtual-share-to-physical-shell-leveraging-windows-inconsistent-access-control-for-lpe/)
- [4] [Microsoft Learn - Handle degli oggetti](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/object-handles)
- [5] [Microsoft Learn - Funzione CreateProcessAsUserW](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)

{{#include ../../banners/hacktricks-training.md}}
