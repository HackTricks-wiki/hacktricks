# <span class="translation-source-anchor" id="access-tokens"></span>Token di accesso

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>Token di accesso

Ogni processo ha un **token di accesso primario** che definisce il suo contesto di sicurezza. Un thread usa normalmente quel token, ma può avere anche temporaneamente un **token di rappresentazione** . I token contengono il SID dell'utente, i SID dei gruppi, i privilegi, le informazioni sull'integrità e un SID di accesso per la sessione di accesso. In genere, i processi ereditano un riferimento al token primario del processo padre; non ne ricevono una copia indipendente.<sup>[[4]](#references)</sup>

Puoi visualizzare queste informazioni eseguendo `whoami /all`

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

oppure usando _Process Explorer_ di Sysinternals (seleziona il processo e apri la scheda "Security"):

![Token di accesso - Token di accesso: oppure usando Process Explorer di Sysinternals (seleziona il processo e apri la scheda "Security")](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>Amministratore locale

Quando la **modalità di approvazione amministratore UAC** si applica a un amministratore, l'accesso interattivo crea un token di amministratore completo e un token filtrato. Explorer e i normali processi figli usano il token filtrato per impostazione predefinita. Una richiesta di elevazione, ad esempio **Esegui come amministratore** , chiede a UAC di avviare il programma con il token completo. Il comportamento esatto varia per l'account Amministratore integrato e quando la modalità di approvazione amministratore è disabilitata.<sup>[[5]](#references)</sup>

Consulta la [**pagina dedicata a UAC**](../authentication-credentials-uac-and-efs/uac-user-account-control.md) per le tecniche di aggiramento e i dettagli dei criteri.

In pratica, questo significa che una **shell amministrativa non elevata viene eseguita di solito con un token filtrato**. Ecco perché `whoami /groups` mostra spesso **`BUILTIN\Administrators` come `Deny only`** finché il processo non viene elevato. Internamente, Windows mantiene un **token elevato collegato** (`TokenLinkedToken`) e tiene traccia dello stato con campi come `TokenElevationType`.

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>Rappresentazione dell'utente con credenziali

Se disponi di **credenziali valide di un altro utente**, puoi **creare** una **nuova sessione di accesso** con tali credenziali:

```
runas /user:domain\username cmd.exe
```

Anche il **token di accesso** contiene un **riferimento** alle sessioni di accesso all'interno di **LSASS**; questo è utile se il processo deve accedere ad alcuni oggetti della rete.\
Puoi avviare un processo che **usa credenziali diverse per accedere ai servizi di rete** con:

```
runas /user:domain\username /netonly cmd.exe
```

È utile se disponi di credenziali valide per accedere agli oggetti della rete, ma tali credenziali non sono valide nell'host corrente, poiché verranno usate solo nella rete (nell'host corrente verranno usati i privilegi dell'utente attuale).

#### <span class="translation-source-anchor" id="runas-netonly-details"></span>Dettagli di `runas /netonly`

`runas /netonly` (e gli strumenti ausiliari C2 come `make_token`) crea un token **`LOGON32_LOGON_NEW_CREDENTIALS`** . È molto utile da comprendere durante il movimento laterale perché:<sup>[[3]](#references)</sup>

- **In locale**, il nuovo processo mantiene la **stessa identità locale**, i gruppi, il livello di integrità e la maggior parte delle stesse decisioni di accesso del token corrente.
- **Da remoto**, l'autenticazione in uscita può usare le **credenziali fornite** per SMB / WinRM / LDAP / HTTP / Kerberos / NTLM.
- Pertanto, `whoami` può continuare a mostrare l'**utente locale originale** , mentre l'accesso alla rete avviene come **account alternativo**.

È un'ottima soluzione quando le credenziali sono valide nel dominio o in un altro host, ma l'utente **non può o non dovrebbe accedere localmente** al computer corrente.

### <span class="translation-source-anchor" id="types-of-tokens"></span>Tipi di token

Sono disponibili due tipi di token:<sup>[[4]](#references)[[6]](#references)</sup>

- **Token primario**: rappresenta il contesto di sicurezza di un processo. Normalmente un processo figlio eredita il token primario del processo padre, mentre le API di creazione dei processi con token esplicito impongono requisiti propri relativi all'accesso al token e ai privilegi del chiamante.
- **Token di rappresentazione**: consente a un thread del server di usare temporaneamente il contesto di sicurezza di un client per i controlli di accesso. I suoi quattro livelli sono:
  - **Anonimo**: concede al server un accesso simile a quello di un utente non identificato.
  - **Identificazione**: consente al server di verificare l'identità del client senza utilizzarla per l'accesso agli oggetti.
  - **Rappresentazione**: consente al server di operare con l'identità del client.
  - **Delega**: consente al server di impersonare il client su sistemi remoti quando il meccanismo di autenticazione e la configurazione dell'account supportano la delega.

#### <span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>Analizzare un token acquisito prima di usarlo

Non selezionare un token basandoti solo sul nome utente. Lo stesso account può avere più token con sessioni di accesso, SID di servizio, privilegi, livelli di integrità, restrizioni e credenziali di rete.<sup>[[9]](#references)</sup> Interroga almeno **`TokenType`**, **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, e **`TokenStatistics.AuthenticationId`** con `GetTokenInformation`.<sup>[[7]](#references)</sup>

Un token con restrizioni può contenere SID di sola negazione, privilegi rimossi e SID di restrizione. Quando sono presenti SID di restrizione, Windows esegue un controllo di accesso con i SID abilitati e un altro con i SID di restrizione; **entrambi i controlli devono consentire l'accesso**. Pertanto, un SID utente apparentemente valido o un gruppo abilitato nell'output non dimostrano di per sé che il token possa accedere all'oggetto di destinazione.<sup>[[8]](#references)</sup>

Usa questo flusso decisionale per i requisiti documentati relativi ai token e alla creazione dei processi:<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. Un **token primario** richiede un handle con `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY` prima di poter essere passato a `CreateProcessWithTokenW` o `CreateProcessAsUserW`.
2. Converti un **token di rappresentazione** con `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)`. I token di livello Identificazione possono esporre i dati dell'identità, ma non possono eseguire controlli di accesso come quel client.
3. `CreateProcessWithTokenW` richiede `SeImpersonatePrivilege` e avvia il processo figlio nella sessione del chiamante. `CreateProcessAsUserW`, invece, usa la sessione del token, ma normalmente richiede `SeIncreaseQuotaPrivilege` e può richiedere `SeAssignPrimaryTokenPrivilege`. Se le credenziali sono disponibili e mancano questi privilegi, `CreateProcessWithLogonW` è l'alternativa documentata.

#### <span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>Cercare gli handle dei token, non solo i proprietari dei processi

Aprire il token primario di ogni processo può non rilevare **i token di impersonificazione conservati come normali handle** all'interno di servizi e processi broker. Un flusso di lavoro riutilizzabile per le tabelle degli handle consiste nell'enumerare gli handle di sistema, filtrare gli oggetti token, aprire ogni processo proprietario con `PROCESS_DUP_HANDLE`, duplicare l'handle candidato nel processo corrente e poi interrogare i campi sopra indicati. Verifica che l'handle duplicato includa `TOKEN_QUERY` e `TOKEN_DUPLICATE`; trovare un handle di token non significa che sia possibile duplicarlo ottenendo un token primario utilizzabile. I processi protetti e le DACL dei processi possono comunque impedire l'apertura dell'handle del processo proprietario.<sup>[[11]](#references)[[12]](#references)</sup>

`SharpToken` automatizza l'enumerazione sia dei token primari dei processi sia degli handle di token conservati. `list_token` mantiene un candidato preferito per ogni nome utente, mentre `list_all_token` mostra tutti i candidati. Un PID limita l'enumerazione a un solo processo proprietario.<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

Per l'ispezione manuale e il controllo degli accessi, **TokenUniverse** può aprire i token di processi/thread, cercare gli handle di token esistenti, esaminare restrizioni e sessioni di accesso, duplicare token e provare diversi metodi di creazione dei processi.<sup>[[13]](#references)</sup> Per la primitiva sottostante per gli handle tra processi, vedi:

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>Cercare i token di impersonificazione attivi dei thread

Un thread di servizio può impersonare temporaneamente un client anche quando il suo **token primario del processo** appartiene all'account del servizio, perciò le scansioni dei proprietari dei processi possono non rilevare il contesto del client.<sup>[[4]](#references)</sup> TokenUniverse può elencare i token accessibili di processi/thread; in System Informer, esamina la scheda **Thread** di un processo e la colonna **Impersonation** per individuare i thread candidati.<sup>[[13]](#references)[[14]](#references)</sup>

Per un controllo API mirato, acquisisci uno snapshot `TH32CS_SNAPTHREAD`, filtra `THREADENTRY32.th32OwnerProcessID` in base al PID del servizio, poi chiama `OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)` e `OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)` per ogni thread accessibile.<sup>[[15]](#references)[[16]](#references)</sup> `TRUE` fa sì che il controllo degli accessi per l'apertura del token utilizzi il contesto **del processo** chiamante, aspetto importante se lo scanner stesso sta impersonando al livello di identificazione.<sup>[[17]](#references)</sup> Interroga l'utente, il tipo del token, il livello di impersonificazione e l'ID di accesso prima di provare il flusso di duplicazione/creazione del processo descritto sopra.<sup>[[7]](#references)</sup> Un thread potrebbe smettere di impersonare tra l'enumerazione e l'apertura; l'assenza di un token, i token anonimi, i thread protetti, le DACL dei thread e le DACL dei token possono impedire la raccolta.<sup>[[16]](#references)[[17]](#references)</sup> A differenza della scansione degli handle di token conservati da un servizio, questo verifica il **token attualmente assegnato al thread**.

Per un percorso di attacco che ottiene un token di thread facendo connettere un client privilegiato alla tua pipe, invece di esaminare i thread esistenti, vedi [impersonificazione del client tramite named pipe](named-pipe-client-impersonation.md).

#### <span class="translation-source-anchor" id="impersonate-tokens"></span>Impersonare i token

Usando il modulo _**incognito**_ di Metasploit, se disponi di privilegi sufficienti puoi facilmente **elencare** e **impersonare** altri **token**. Può essere utile per eseguire **azioni come se fossi l'altro utente**. Puoi anche **escalare i privilegi** con questa tecnica.

Alcune note pratiche facili da dimenticare durante l'uso:<sup>[[1]](#references)</sup>

- **`CreateProcessWithTokenW`** richiede **`SeImpersonatePrivilege`** al chiamante e il nuovo processo verrà eseguito nella **sessione del chiamante**.
- **`CreateProcessAsUserW`** è una possibile alternativa quando `CreateProcessWithTokenW` restituisce `1314`, ma solo se il chiamante soddisfa i requisiti relativi ai privilegi. È inoltre la scelta corretta quando il processo figlio deve essere eseguito nella **sessione a cui fa riferimento il token**.<sup>[[9]](#references)[[10]](#references)</sup>
- **`LogonUser(LOGON32_LOGON_NETWORK)`** restituisce un **token di impersonificazione**. Convertirlo con **`DuplicateTokenEx(..., TokenPrimary, ...)`** prima di creare il processo. Anche dopo la conversione, il processo risultante non può usare quel logon di rete per accedere a condivisioni o stampanti remote autenticate: questo tipo di logon non memorizza nella cache le credenziali. Usa un logon interattivo o con credenziali in chiaro quando disponi delle credenziali e hai bisogno di accedere alla rete; non confonderlo con `LOGON32_LOGON_NEW_CREDENTIALS` (`runas /netonly`), che mantiene l'identità locale fornendo al contempo credenziali in uscita.<sup>[[18]](#references)</sup>
- Non tutti i token di impersonificazione sono ugualmente utili: **`SecurityIdentification`** consente di esaminare l'utente, ma **non di agire per suo conto**. Se una primitiva di coercizione o un client pipe/RPC ti fornisce solo un token di livello identificativo, controlla **`TokenImpersonationLevel`** e passa a una primitiva che restituisca **`SecurityImpersonation`** o un livello superiore.

#### <span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>Furto di token senza toccare LSASS

Se disponi già di un contesto di **servizio** o **SYSTEM** e un **utente privilegiato ha effettuato l'accesso**, rubare o duplicare il token di quell'utente è spesso meno evidente che eseguire il dump di **LSASS**. In molte intrusioni reali, questo basta per:<sup>[[2]](#references)</sup>

- eseguire azioni locali come quell'utente
- accedere alle risorse remote come quell'utente
- eseguire operazioni AD senza prima estrarre credenziali riutilizzabili

Per esempi di **dirottamento dei token di sessione/utente** da un contesto privilegiato, consulta [**WTS Impersonator**](../stealing-credentials/wts-impersonator.md). Ricorda che API come **`WTSQueryUserToken`** sono destinate a **servizi altamente attendibili** e normalmente richiedono **`LocalSystem` + `SeTcbPrivilege`**; sono quindi utili soprattutto quando si dispone già di un contesto a livello di servizio. Per i metodi specifici dei privilegi per ottenere prima **SYSTEM** , consulta le pagine seguenti.

### <span class="translation-source-anchor" id="token-privileges"></span>Privilegi dei token

Scopri quali **privilegi dei token possono essere sfruttati per aumentare i privilegi:**


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

Dai un'occhiata a [**tutti i possibili privilegi dei token e ad alcune definizioni in questa pagina esterna**](https://github.com/gtworek/Priv2Admin).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Comprendere e sfruttare gli Access Token — Parte II](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [Sfruttare i token di Windows per compromettere Active Directory senza toccare LSASS](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Fare chiarezza sul comando «make_token» di Cobalt Strike](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [Token di accesso - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [Come funziona il Controllo dell'account utente - Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [Livelli di impersonificazione - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [Enumerazione TOKEN_INFORMATION_CLASS - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [Token con restrizioni - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [Funzione CreateProcessWithTokenW - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [Funzione CreateProcessAsUserW - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [Funzione DuplicateHandle - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [Richiesta di funzionalità per i token di thread di System Informer](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [Esplorazione dell'elenco di thread - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
