# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Scrittura DWORD arbitraria tramite tapsrv a RCE (modalità server TAPI)

{{#include ../../banners/hacktricks-training.md}}

Quando il servizio di telefonia di Windows (TapiSrv, `tapisrv.dll`) è configurato come **server TAPI**, espone l'**interfaccia MSRPC `tapsrv` tramite la named pipe `\pipe\tapsrv`** ai client SMB autenticati. CVE-2026-20931 nella distribuzione asincrona degli eventi consente a un utente malintenzionato di trasformare un handle di mailslot presunto in una **scrittura controllata di 4 byte in un file esistente scrivibile da `NETWORK SERVICE`**. La catena pubblicata sovrascrive l'elenco degli amministratori di Telefonia, quindi raggiunge il caricamento di una DLL riservato agli amministratori ed esegue codice come `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Superficie di attacco

- **Esposizione remota solo se abilitata**: `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` deve consentire la condivisione (oppure essere configurato tramite `TapiMgmt.msc` / `tcmsetup /c <server>`). Per impostazione predefinita, `tapsrv` è accessibile solo localmente.
- Interfaccia: MS-TRP (`tapsrv`) tramite **named pipe SMB**, quindi l'utente malintenzionato deve disporre di credenziali SMB valide.
- Account del servizio: `NETWORK SERVICE` (avvio manuale, su richiesta).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Primitiva: confusione del percorso mailslot → scrittura DWORD arbitraria
- `ClientAttach(pszDomainUser, pszMachine, ...)` inizializza la distribuzione asincrona degli eventi. In modalità pull, il servizio esegue:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  senza verificare che `pszDomainUser` sia un percorso mailslot (`\\*\MAILSLOT\...`). Viene accettato qualsiasi **percorso del file system esistente** scrivibile da `NETWORK SERVICE`.
- Ogni scrittura di un evento asincrono memorizza un singolo **`DWORD` = `InitContext`** (controllato dall'utente malintenzionato nella successiva richiesta `Initialize`) nell'handle aperto, ottenendo una **scrittura controllata (4 byte) in una posizione arbitraria**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Scritture deterministiche forzate
1. **Aprire il file di destinazione**: `ClientAttach` con `pszDomainUser = <existing writable path>` (ad es., `C:\Windows\TAPI\tsec.ini`).
2. Per ogni `DWORD` da scrivere, eseguire questa sequenza RPC su `ClientRequest`:
   - `Initialize` (`Req_Func 47`): impostare `InitContext = <4-byte value>` e `pszModuleName = DIALER.EXE` (o un'altra voce in cima all'elenco di priorità per utente).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (registra l'applicazione di linea e ricalcola il destinatario con la priorità più alta).
   - `TRequestMakeCall` (`Req_Func 121`): forza `NotifyHighestPriorityRequestRecipient`, generando l'evento asincrono.
   - `GetAsyncEvents` (`Req_Func 0`): rimuove dalla coda e completa la scrittura.
   - Di nuovo `LRegisterRequestRecipient` con `bEnable = 0` (annulla la registrazione).
   - `Shutdown` (`Req_Func 86`) per chiudere l'applicazione di linea.
- Controllo della priorità: il destinatario con la «priorità più alta» viene scelto confrontando `pszModuleName` con `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (letto durante la rappresentazione del client). Se necessario, inserire il nome del proprio modulo tramite `LSetAppPriority` (`Req_Func 69`).
- Il file **deve già esistere** , perché viene usato `OPEN_EXISTING`. Alcuni file candidati comuni scrivibili da `NETWORK SERVICE`: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Dalla scrittura DWORD a RCE all'interno di TapiSrv
1. **Concediti i privilegi di “amministratore” della telefonia**: usa `C:\Windows\TAPI\tsec.ini` come destinazione e aggiungi `[TapiAdministrators]\r\n<DOMAIN\\user>=1` usando le scritture a 4 byte descritte sopra. Avvia una **nuova** sessione (`ClientAttach`) affinché il servizio rilegga il file INI e imposti `ptClient->dwFlags |= 9` per il tuo account.
2. **Caricamento di DLL riservato agli amministratori**: invia `GetUIDllName` con `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` e specifica un percorso tramite `dwProviderFilenameOffset`. Per gli amministratori, il servizio esegue `LoadLibrary(path)`, quindi chiama l'esportazione `TSPI_providerUIIdentify`:
   - Funziona con percorsi UNC che puntano a una condivisione SMB Windows reale; alcuni server SMB degli aggressori restituiscono `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Alternativa: depositare lentamente una DLL locale usando la stessa primitiva di scrittura a 4 byte, quindi caricarla.
3. **Payload**: l'esportazione viene eseguita con i privilegi di `NETWORK SERVICE`. Una DLL minimale può eseguire `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` e restituire un valore diverso da zero (ad es. `0x1337`), in modo che il servizio scarichi la DLL, confermando l'esecuzione.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Note su mitigazione e rilevamento
- Installa l'aggiornamento di sicurezza Microsoft per CVE-2026-20931. Inoltre, disabilita la modalità server TAPI, a meno che non sia necessaria, e blocca l'accesso remoto a `\pipe\tapsrv`.
- Applica la convalida dello spazio dei nomi mailslot (`\\*\MAILSLOT\`) prima di aprire i percorsi forniti dai client.
- Proteggi gli ACL di `C:\Windows\TAPI\tsec.ini` e monitora le modifiche; genera un avviso per le chiamate a `GetUIDllName` che caricano percorsi non predefiniti.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Chi è in linea? Sfruttare l'esecuzione di codice remoto nel servizio di telefonia di Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Centro di risposta alla sicurezza Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
