# <span class="translation-source-anchor" id="macos-net-applications-injection"></span>Iniezione di applicazioni macOS .NET

{{#include ../../../banners/hacktricks-training.md}}

**Questa è una sintesi del post [https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/](https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/). Consultalo per ulteriori dettagli!**<sup>[[1]](#references)</sup>

## `DOTNET_STARTUP_HOOKS`

.NET Core 3.0 e versioni successive supportano la variabile d'ambiente `DOTNET_STARTUP_HOOKS`. Ogni percorso deve identificare un assembly gestito contenente un tipo globale `StartupHook` con un metodo `public static void Initialize()`. L'host carica gli assembly e richiama sincronicamente i relativi inizializzatori prima del punto d'ingresso `Main` dell'applicazione, offrendo il controllo dell'ambiente e una DLL leggibile come primitiva per l'esecuzione diretta di codice prima di Main.<sup>[[2]](#references)</sup>

```csharp
// StartupHook.cs — compile as a class-library assembly.
using System.IO;

internal class StartupHook
{
    public static void Initialize()
    {
        File.WriteAllText("/tmp/dotnet-startup-hook-executed", "executed\n");
    }
}
```

```bash
dotnet new classlib -n StartupHookPayload -f net8.0
cp StartupHook.cs StartupHookPayload/Class1.cs
dotnet build StartupHookPayload -c Release

DOTNET_STARTUP_HOOKS="$PWD/StartupHookPayload/bin/Release/net8.0/StartupHookPayload.dll" \
  dotnet /path/to/TargetApplication.dll
```

L'assembly hook di avvio deve essere compatibile con il runtime e le dipendenze dell'applicazione. I percorsi relativi contenenti separatori di directory vengono rifiutati; usa un percorso assoluto o un nome di assembly risolvibile dal contesto di caricamento predefinito. Gli hook di avvio sono disabilitati per impostazione predefinita nelle applicazioni sottoposte a trimming, e gli host nativi personalizzati possono fornire direttamente le proprietà del runtime invece di ereditare l'ambiente.<sup>[[2]](#references)</sup>

I launcher difensivi dovrebbero cancellare `DOTNET_STARTUP_HOOKS`, impedire scritture non attendibili nei percorsi delle applicazioni e degli assembly condivisi e testare separatamente le distribuzioni self-contained e sottoposte a trimming.

## Debugging di .NET Core <a href="#net-core-debugging" id="net-core-debugging"></a>

### <span class="translation-source-anchor" id="establishing-a-debugging-session"></span>**Avvio di una sessione di debugging** <a href="#net-core-debugging" id="net-core-debugging"></a>

La gestione della comunicazione tra debugger e processo sottoposto a debug in .NET è affidata a [**dbgtransportsession.cpp**](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp). Questo componente configura due pipe denominate per ogni processo .NET, come mostrato in [dbgtransportsession.cpp#L127](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp#L127), che vengono avviate tramite [twowaypipe.cpp#L27](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/debug-pal/unix/twowaypipe.cpp#L27). A queste pipe vengono aggiunti i suffissi **`-in`** e **`-out`**.

Visitando la **`$TMPDIR`** dell'utente, è possibile trovare FIFO di debug disponibili per il debugging delle applicazioni .NET.

[**DbgTransportSession::TransportWorker**](https://github.com/dotnet/runtime/blob/0633ecfb79a3b2f1e4c098d1dd0166bc1ae41739/src/coreclr/debug/shared/dbgtransportsession.cpp#L1259) è responsabile della gestione della comunicazione proveniente da un debugger. Per avviare una nuova sessione di debugging, un debugger deve inviare un messaggio tramite la pipe `out`, che inizi con una struttura `MessageHeader`, descritta nel codice sorgente di .NET:

```c
struct MessageHeader {
    MessageType   m_eType;        // Message type
    DWORD         m_cbDataBlock;  // Size of following data block (can be zero)
    DWORD         m_dwId;         // Message ID from sender
    DWORD         m_dwReplyId;    // Reply-to Message ID
    DWORD         m_dwLastSeenId; // Last seen Message ID by sender
    DWORD         m_dwReserved;   // Reserved for future (initialize to zero)
        union {
            struct {
                DWORD         m_dwMajorVersion;   // Requested/accepted protocol version
                DWORD         m_dwMinorVersion;
            } VersionInfo;
          ...
        } TypeSpecificData;
    BYTE          m_sMustBeZero[8];
}
```

Per richiedere una nuova sessione, questa struttura viene popolata nel modo seguente, impostando il tipo di messaggio su `MT_SessionRequest` e la versione del protocollo su quella corrente:

```c
static const DWORD kCurrentMajorVersion = 2;
static const DWORD kCurrentMinorVersion = 0;

// Configure the message type and version
sSendHeader.m_eType = MT_SessionRequest;
sSendHeader.TypeSpecificData.VersionInfo.m_dwMajorVersion = kCurrentMajorVersion;
sSendHeader.TypeSpecificData.VersionInfo.m_dwMinorVersion = kCurrentMinorVersion;
sSendHeader.m_cbDataBlock = sizeof(SessionRequestData);
```

Questa intestazione viene quindi inviata al processo di destinazione usando la chiamata di sistema `write`, seguita dalla struttura `sessionRequestData`, che contiene un GUID per la sessione:

```c
write(wr, &sSendHeader, sizeof(MessageHeader));
memset(&sDataBlock.m_sSessionID, 9, sizeof(SessionRequestData));
write(wr, &sDataBlock, sizeof(SessionRequestData));
```

Un'operazione di lettura sulla pipe `out` conferma l'esito positivo o negativo dell'avvio della sessione di debugging:

```c
read(rd, &sReceiveHeader, sizeof(MessageHeader));
```

## <span class="translation-source-anchor" id="reading-memory"></span>Lettura della memoria

Una volta avviata una sessione di debugging, è possibile leggere la memoria usando il tipo di messaggio [`MT_ReadMemory`](https://github.com/dotnet/runtime/blob/f3a45a91441cf938765bafc795cbf4885cad8800/src/coreclr/src/debug/shared/dbgtransportsession.cpp#L1896). La funzione readMemory è descritta in dettaglio e svolge i passaggi necessari per inviare una richiesta di lettura e recuperare la risposta:

```c
bool readMemory(void *addr, int len, unsigned char **output) {
// Allocation and initialization
...
// Write header and read response
...
// Read the memory from the debuggee
...
return true;
}
```

La prova di concetto (POC) completa è disponibile [qui](https://gist.github.com/xpn/95eefc14918998853f6e0ab48d9f7b0b).

## <span class="translation-source-anchor" id="writing-memory"></span>Scrittura della memoria

Analogamente, è possibile scrivere nella memoria usando la funzione `writeMemory`. Il processo consiste nell'impostare il tipo di messaggio su `MT_WriteMemory`, specificare l'indirizzo e la lunghezza dei dati e quindi inviare i dati:

```c
bool writeMemory(void *addr, int len, unsigned char *input) {
// Increment IDs, set message type, and specify memory location
...
// Write header and data, then read the response
...
// Confirm memory write was successful
...
return true;
}
```

La POC associata è disponibile [qui](https://gist.github.com/xpn/7c3040a7398808747e158a25745380a5).

## Esecuzione di codice in .NET Core <a href="#net-core-code-execution" id="net-core-code-execution"></a>

Per eseguire codice, è necessario individuare una regione di memoria con permessi rwx; è possibile farlo usando vmmap -pages:

```bash
vmmap -pages [pid]
vmmap -pages 35829 | grep "rwx/rwx"
```

È necessario individuare un punto in cui sovrascrivere un puntatore a funzione; in .NET Core, è possibile farlo prendendo di mira la **Dynamic Function Table (DFT)**. Questa tabella, descritta in [`jithelpers.h`](https://github.com/dotnet/runtime/blob/6072e4d3a7a2a1493f514cdf4be75a3d56580e84/src/coreclr/src/inc/jithelpers.h), viene usata dal runtime per le funzioni helper della compilazione JIT.

Nei sistemi x64, è possibile usare la ricerca di firme per trovare un riferimento al simbolo `_hlpDynamicFuncTable` in `libcorclr.dll`.

La funzione di debug `MT_GetDCB` fornisce informazioni utili, tra cui l'indirizzo di una funzione helper, `m_helperRemoteStartAddr`, che indica la posizione di `libcorclr.dll` nella memoria del processo. Questo indirizzo viene quindi usato per avviare una ricerca della DFT e sovrascrivere un puntatore a funzione con l'indirizzo dello shellcode.

Il codice POC completo per l'iniezione in PowerShell è disponibile [qui](https://gist.github.com/xpn/b427998c8b3924ab1d63c89d273734b6).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Adam Chester (xpnsec) - Iniezione in macOS tramite framework di terze parti](https://blog.xpnsec.com/macos-injection-via-third-party-frameworks/)
- [2] [Progettazione dell'hook di avvio dell'host del runtime .NET](https://github.com/dotnet/runtime/blob/main/docs/design/features/host-startup-hook.md)

{{#include ../../../banners/hacktricks-training.md}}
