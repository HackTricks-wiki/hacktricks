# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Checklist - Escalatione dei privilegi locali in Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**La mejor herramienta para buscar vectores de escalada de privilegios locales en Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Informazioni di sistema](windows-local-privilege-escalation/index.html#system-info)

- [ ] Ottieni [**informazioni di sistema**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Cerca **exploit del** [**kernel usando script**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Usa **Google per cercare** **exploit** del kernel
- [ ] Usa **searchsploit per cercare** **exploit** del kernel
- [ ] Informazioni interessanti nelle [**variabili d'ambiente**](windows-local-privilege-escalation/index.html#environment)?
- [ ] Password nella [**cronologia di PowerShell**](windows-local-privilege-escalation/index.html#powershell-history)?
- [ ] Informazioni interessanti nelle [**impostazioni Internet**](windows-local-privilege-escalation/index.html#internet-settings)?
- [ ] [**Unità**](windows-local-privilege-escalation/index.html#drives)?
- [ ] [**Exploit di WSUS**](windows-local-privilege-escalation/index.html#wsus)?
- [ ] [**Abuso di aggiornamenti automatici/IPC degli agenti di terze parti**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated)?

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Enumerazione di logging/antivirus](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Controlla le impostazioni di [**Audit** ](windows-local-privilege-escalation/index.html#audit-settings)e [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Controlla [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Controlla se [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)è attivo
- [ ] [**Protezione LSA**](windows-local-privilege-escalation/index.html#lsa-protection)?
- [ ] [**Credential Guard**](windows-local-privilege-escalation/index.html#credentials-guard)[?](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Credenziali memorizzate nella cache**](windows-local-privilege-escalation/index.html#cached-credentials)?
- [ ] Controlla se è presente un [**antivirus**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**criteri di AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy)?
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Protezione amministratore / elevazione invisibile tramite UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Propagazione del registro di accessibilità del desktop protetto (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Privilegi utente**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Controlla [**i privilegi** dell'utente **corrente** ](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Fai parte di [**qualche gruppo con privilegi**](windows-local-privilege-escalation/index.html#privileged-groups)?
- [ ] Controlla se questi [privilegi sono presenti nel token corrente](windows-local-privilege-escalation/access-tokens.md), anche se risultano **disabilitati**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Un privilegio disabilitato può essere abilitato solo se è già presente nel token.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Controlla la presenza di [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md), un diritto di manutenzione dei volumi. Di per sé non garantisce l'accesso in lettura al volume grezzo; anche l'apertura di un disco o di un volume richiede autorizzazioni specifiche.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Sessioni utente**](windows-local-privilege-escalation/index.html#logged-users-sessions)?
- [ ] Controlla le [**home degli utenti**](windows-local-privilege-escalation/index.html#home-folders) (accesso?)
- [ ] Controlla la [**politica delle password**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Cosa c'è[ **negli appunti**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard)?

### <span class="translation-source-anchor" id="network"></span>[Rete](windows-local-privilege-escalation/index.html#network)

- [ ] Controlla le [**informazioni** **di rete**](windows-local-privilege-escalation/index.html#network) **correnti**
- [ ] Controlla i **servizi locali nascosti** non accessibili dall'esterno

### <span class="translation-source-anchor" id="running-processes"></span>[Processi in esecuzione](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Autorizzazioni su [**file e cartelle dei binari dei processi**](windows-local-privilege-escalation/index.html#file-and-folder-permissions)
- [ ] [**Ricerca di password nella memoria**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Applicazioni GUI non sicure**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Ruba credenziali da **processi interessanti** tramite `ProcDump.exe`? (Firefox, Chrome, ecc.)

### <span class="translation-source-anchor" id="services"></span>[Servizi](windows-local-privilege-escalation/index.html#services)

- [ ] [Puoi **modificare qualche servizio**?](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Puoi **modificare** il **binario** **eseguito** da qualsiasi **servizio**?](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Puoi **modificare** il **registro** di qualsiasi **servizio**?](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Puoi sfruttare il **percorso** del binario di qualche **servizio non racchiuso tra virgolette** ?](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Trigger dei servizi: enumerare e attivare servizi con privilegi elevati](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Applicazioni**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Permessi di scrittura** [**sulle applicazioni installate**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Applicazioni all'avvio**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Driver** [**vulnerabili**](windows-local-privilege-escalation/index.html#drivers)

### [DLL Hijacking](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Puoi **scrivere in una qualsiasi cartella del PATH**?
- [ ] Esiste un binario di servizio noto che **tenta di caricare una DLL inesistente**?
- [ ] Puoi **scrivere** in una qualsiasi **cartella dei binari**?

### <span class="translation-source-anchor" id="network-1"></span>[Rete](windows-local-privilege-escalation/index.html#network)

- [ ] Enumerare la rete (condivisioni, interfacce, route, nodi adiacenti, ...)
- [ ] Prestare particolare attenzione ai servizi di rete in ascolto su localhost (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Credenziali di Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)credenziali
- [ ] Credenziali di [**Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) che potresti usare?
- [ ] [**Credenziali DPAPI**](windows-local-privilege-escalation/index.html#dpapi) interessanti?
- [ ] Password delle [**reti Wi-Fi salvate**](windows-local-privilege-escalation/index.html#wifi)?
- [ ] Informazioni interessanti nelle [**connessioni RDP salvate**](windows-local-privilege-escalation/index.html#saved-rdp-connections)?
- [ ] Password nei [**comandi eseguiti di recente**](windows-local-privilege-escalation/index.html#recently-run-commands)?
- [ ] Password del [**Gestione credenziali Desktop remoto**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager)?
- [ ] [**AppCmd.exe** è presente](windows-local-privilege-escalation/index.html#appcmd-exe)? Credenziali?
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm)? Caricamento laterale di DLL?

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[File e registro (credenziali)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**Credenziali**](windows-local-privilege-escalation/index.html#putty-creds) **e** [**Chiavi host SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Chiavi SSH nel registro**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry)?
- [ ] Password nei [**file di installazione automatizzata**](windows-local-privilege-escalation/index.html#unattended-files)?
- [ ] Backup di [**SAM e SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups)?
- [ ] Se è consentito in modo indipendente un handle leggibile per il volume raw, valuta la possibile esposizione di `SAM`, `SYSTEM`, materiale DPAPI e `MachineKeys`; non dedurre questo accesso dalla sola **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Credenziali cloud**](windows-local-privilege-escalation/index.html#cloud-credentials)?
- [ ] File [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml)?
- [ ] [**Password GPP memorizzata nella cache**](windows-local-privilege-escalation/index.html#cached-gpp-pasword)?
- [ ] Password nel [**file di configurazione Web di IIS**](windows-local-privilege-escalation/index.html#iis-web-config)?
- [ ] Informazioni interessanti nei [**log** **web**](windows-local-privilege-escalation/index.html#logs)?
- [ ] Vuoi [**chiedere le credenziali**](windows-local-privilege-escalation/index.html#ask-for-credentials) all'utente?
- [ ] Interessanti [**file nel Cestino**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin)?
- [ ] Altre [**chiavi del registro contenenti credenziali**](windows-local-privilege-escalation/index.html#inside-the-registry)?
- [ ] Nei [**dati del browser**](windows-local-privilege-escalation/index.html#browsers-history) (database, cronologia, segnalibri, ...)?
- [ ] [**Ricerca generica di password**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) in file e registro
- [ ] [**Strumenti**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) per cercare automaticamente le password

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Handle esposti](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Hai accesso a un handle qualsiasi di un processo eseguito da un amministratore?

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Impersonificazione del client della named pipe](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Verifica se puoi sfruttarlo



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Project Zero - Elusione della protezione dell'amministratore tramite abuso dell'accesso UI](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Privilegi](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Modifica dei privilegi in un token](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile per dischi fisici e volumi](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Gestione dei privilegi in un file system](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
