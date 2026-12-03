# <span class="translation-source-anchor" id="privilege-escalation-with-autoruns"></span>Escalatione dei privilegi con Autoruns

{{#include ../../banners/hacktricks-training.md}}



## WMIC

**Wmic** può essere usato per eseguire programmi all'**avvio**. Per vedere quali file binari sono configurati per essere eseguiti all'avvio, usare:

```bash
wmic startup get caption,command 2>nul & ^
Get-CimInstance Win32_StartupCommand | select Name, command, Location, User | fl
```

## <span class="translation-source-anchor" id="scheduled-tasks"></span>Attività pianificate

È possibile pianificare l'esecuzione delle **attività** con una **frequenza specifica**. Usare i comandi seguenti per vedere quali file binari sono pianificati per l'esecuzione:

```bash
schtasks /query /fo TABLE /nh | findstr /v /i "disable deshab"
schtasks /query /fo LIST 2>nul | findstr TaskName
schtasks /query /fo LIST /v > schtasks.txt; cat schtasks.txt | grep "SYSTEM\|Task To Run" | grep -B 1 SYSTEM
Get-ScheduledTask | where {$_.TaskPath -notlike "\Microsoft*"} | ft TaskName,TaskPath,State

#Requires an elevated caller to register a task as SYSTEM
#You can also write that content on a bat file that is being executed by a scheduled task
schtasks /Create /RU "SYSTEM" /SC ONLOGON /TN "SchedPE" /TR "cmd /c net localgroup administrators user /add"
```

Un'attività creata con `/sc ONLOGON /rl HIGHEST` richiede il livello di esecuzione più elevato **disponibile per l'entità registrata**; l'opzione, da sola, non modifica tale entità né aggira UAC. Un processo con privilegi limitati non può registrare un'attività con il livello di esecuzione più elevato né scegliere SYSTEM come identità dell'attività. Considerare l'esempio sopra come un'azione eseguita da un chiamante già elevato, non come un percorso che consente a un utente standard di ottenere SYSTEM.<sup>[[8]](#references)</sup>

Un'attività abilitata eseguita come SYSTEM merita di essere esaminata anche quando la definizione dell'attività e il file dell'azione sono protetti. [Per avviare un'attività su richiesta, l'Utilità di pianificazione richiede l'autorizzazione di esecuzione sull'attività](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks). Se un utente con privilegi limitati dispone di tale autorizzazione, esaminare l'azione esatta, in particolare gli script PowerShell che modificano gli ACL di Active Directory o reimpostano le impostazioni di protezione degli account. Controllare l'impostazione `AllowDemandStart` dell'attività e verificare gli input e gli effetti dello script; la sola autorizzazione ad avviare un'attività predefinita non implica l'esecuzione di codice arbitrario.

## <span class="translation-source-anchor" id="folders"></span>Cartelle

Tutti i file binari che si trovano nelle **cartelle di avvio verranno eseguiti all'avvio**. Le cartelle di avvio comuni sono quelle elencate di seguito, ma la cartella di avvio è indicata nel registro di sistema. [Leggi qui per scoprire dove.](privilege-escalation-with-autorun-binaries.md#startup-path)

```bash
dir /b "C:\Documents and Settings\All Users\Start Menu\Programs\Startup" 2>nul
dir /b "C:\Documents and Settings\%username%\Start Menu\Programs\Startup" 2>nul
dir /b "%programdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
dir /b "%appdata%\Microsoft\Windows\Start Menu\Programs\Startup" 2>nul
Get-ChildItem "C:\Users\All Users\Start Menu\Programs\Startup"
Get-ChildItem "C:\Users\$env:USERNAME\Start Menu\Programs\Startup"
```

Una voce di avvio appartenente a un utente con privilegi maggiori potrebbe avviare uno script protetto che apre ripetutamente file da una directory in cui un altro utente può scrivere. Prima di considerare tale directory un percorso di escalation, esaminare l'**identità effettiva all'accesso**, la directory di input e gli ACL dello script, nonché l'azione esatta. In particolare, [`hh.exe` apre file HTML Help compilati (`.chm`)](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/about-the-html-help-executable-program); uno script che gli passa file forniti dal chiamante oltrepassa un confine di attendibilità dei contenuti, anche se controlla il nome del file o i primi byte. Le [criteri di HTML Help possono limitare i collegamenti eseguibili](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/htmlhelp/system-policies-for-shortcut-and-winhelp-commands); verificare quindi i criteri installati e il comportamento dei contenuti accessibili. La sola estensione `.chm` o la presenza dei byte magici non dimostrano l'esecuzione di codice con privilegi maggiori. Esaminare la voce di avvio automatico, la riga di comando del processo e le autorizzazioni sul percorso senza aprire il file non attendibile durante l'inventario.

Lo stesso confine dei contenuti sussiste quando una persona con privilegi maggiori **apre manualmente** un file `.chm` da una cartella di documentazione che un altro utente può sostituire. Verificare le autorizzazioni di scrittura sul file esatto e sulla directory principale, l'identità effettiva del visualizzatore e l'evento di apertura, nonché i criteri HTML Help effettivi. Una cartella scrivibile o una richiesta di esaminare la documentazione non dimostrano che l'identità con privilegi maggiori abbia aperto contenuti controllati da un utente malintenzionato.

> **Nota**: le vulnerabilità di *path traversal* durante l'estrazione degli archivi (come quella sfruttata in WinRAR prima della versione 7.13 – CVE-2025-8088) possono essere usate per **depositare payload direttamente in queste cartelle di avvio durante la decompressione**, con conseguente esecuzione di codice al successivo accesso dell'utente. Per un approfondimento su questa tecnica, vedi:


{{#ref}}
../../generic-hacking/archive-extraction-path-traversal.md
{{#endref}}



## <span class="translation-source-anchor" id="registry"></span>Registro di sistema

> [!TIP]
> [Nota da qui](https://answers.microsoft.com/en-us/windows/forum/all/delete-registry-key/d425ae37-9dcc-4867-b49c-723dcd15147f): la voce di registro **Wow6432Node** indica che stai usando una versione a 64 bit di Windows. Il sistema operativo usa questa chiave per visualizzare una vista separata di HKEY_LOCAL_MACHINE\SOFTWARE per le applicazioni a 32 bit eseguite su versioni di Windows a 64 bit.

### <span class="translation-source-anchor" id="runs"></span>Esecuzioni

Registro AutoRun **comunemente noto** :

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run`
- `HKCU\Software\Wow6432Npde\Microsoft\Windows\CurrentVersion\RunOnce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Runonce`
- `HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunonceEx`

Le chiavi di registro denominate **Run** e **RunOnce** sono progettate per eseguire automaticamente i programmi ogni volta che un utente accede al sistema. La riga di comando assegnata come valore dei dati di una chiave è limitata a 260 caratteri.<sup>[[2]](#references)</sup>

**Esecuzioni dei servizi** (possono controllare l'avvio automatico dei servizi durante il boot):

- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce`
- `HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`
- `HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices`

**EseguiRunOnceEx:**

- `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnceEx`
- `HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnceEx`

In Windows Vista e nelle versioni successive, le chiavi di registro **Run** e **RunOnce** non vengono create automaticamente. Le voci in queste chiavi possono avviare direttamente i programmi oppure specificarli come dipendenze. Ad esempio, per caricare un file DLL all'accesso, si può usare la chiave di registro **RunOnceEx** insieme a una chiave "Depend". Questo viene illustrato aggiungendo una voce di registro per eseguire "C:\temp\evil.dll" all'avvio del sistema:<sup>[[2]](#references)</sup>

```
reg add HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\RunOnceEx\\0001\\Depend /v 1 /d "C:\\temp\\evil.dll"
```

> [!TIP]
> **Sfruttamento 1**: se puoi scrivere in una qualsiasi delle chiavi di registro menzionate in **HKLM** , puoi elevare i privilegi quando accede un altro utente.

> [!TIP]
> **Sfruttamento 2**: se puoi sovrascrivere uno qualsiasi dei file binari indicati in una qualsiasi delle chiavi di registro in **HKLM** , puoi modificarlo inserendovi una backdoor, che verrà eseguita quando accede un altro utente, permettendoti di elevare i privilegi.

```bash
#CMD
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce
reg query HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE

reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices
reg query HKCU\Software\Wow5432Node\Microsoft\Windows\CurrentVersion\RunServices

reg query HKLM\Software\Microsoft\Windows\RunOnceEx
reg query HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Microsoft\Windows\RunOnceEx
reg query HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx

#PowerShell
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\Run'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows NT\CurrentVersion\Terminal Server\Install\Software\Microsoft\Windows\CurrentVersion\RunE'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServicesOnce'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunServices'

Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKLM\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\RunOnceEx'
Get-ItemProperty -Path 'Registry::HKCU\Software\Wow6432Node\Microsoft\Windows\RunOnceEx'
```

### <span class="translation-source-anchor" id="startup-path"></span>Percorso di avvio

- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders`
- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders`

I collegamenti inseriti nella cartella **Startup** avviano automaticamente servizi o applicazioni all'accesso dell'utente o al riavvio del sistema. Il percorso della cartella **Startup** è definito nel registro sia per l'ambito **Computer locale** sia per quello **Utente corrente** . Ciò significa che qualsiasi collegamento aggiunto a queste posizioni **Startup** farà sì che il servizio o il programma collegato venga avviato dopo l'accesso o il riavvio, rendendo questo un metodo semplice per pianificare l'esecuzione automatica dei programmi.<sup>[[1]](#references)[[2]](#references)</sup>

> [!TIP]
> Se riesci a sovrascrivere una qualsiasi \[User] Shell Folder in **HKLM**, potrai indirizzarla a una cartella sotto il tuo controllo e inserirvi una backdoor, che verrà eseguita ogni volta che un utente accede al sistema, permettendoti di elevare i privilegi.

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders" /v "Common Startup"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v "Common Startup"

Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders' -Name "Common Startup"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders' -Name "Common Startup"
```

### <span class="translation-source-anchor" id="userinitmprlogonscript"></span>Script di accesso UserInitMprLogon

- `HKCU\Environment\UserInitMprLogonScript`

Questo valore di registro specifico per utente può puntare a uno script o a un comando eseguito quando l'utente accede. È principalmente una primitiva di **persistenza** , perché viene eseguita solo nel contesto dell’utente interessato, ma vale comunque la pena controllarla durante le verifiche post-sfruttamento e dei programmi ad avvio automatico.<sup>[[3]](#references)[[6]](#references)[[7]](#references)</sup>

> [!TIP]
> Se puoi scrivere questo valore per l’utente corrente, puoi riattivare l’esecuzione al successivo accesso interattivo senza bisogno di diritti di amministratore. Se puoi scriverlo nell’hive di un altro utente, potresti ottenere l’esecuzione di codice quando quell’utente accede.

```bash
reg query "HKCU\Environment" /v "UserInitMprLogonScript"
reg add "HKCU\Environment" /v "UserInitMprLogonScript" /t REG_SZ /d "C:\Users\Public\logon.bat" /f
reg delete "HKCU\Environment" /v "UserInitMprLogonScript" /f

Get-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
Set-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript" -Value 'C:\Users\Public\logon.bat'
Remove-ItemProperty -Path 'Registry::HKCU\Environment' -Name "UserInitMprLogonScript"
```

Notes:

- Preferisci i percorsi completi ai file `.bat`, `.cmd`, `.ps1` o ad altri file di avvio già leggibili dall’utente di destinazione.
- La modifica persiste dopo la disconnessione e il riavvio, finché il valore non viene rimosso.
- A differenza di `HKLM\...\Run`, questo **non** concede di per sé privilegi elevati: è una persistenza limitata all’utente.

### <span class="translation-source-anchor" id="winlogon-keys"></span>Chiavi Winlogon

`HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`

In genere, la chiave **Userinit** è impostata su **userinit.exe**. Tuttavia, se questa chiave viene modificata, anche l’eseguibile specificato verrà avviato da **Winlogon** all’accesso dell’utente. Analogamente, la chiave **Shell** dovrebbe puntare a **explorer.exe**, la shell predefinita di Windows.<sup>[[1]](#references)</sup>

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Userinit"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v "Shell"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Userinit"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name "Shell"
```

> [!TIP]
> Se riesci a sovrascrivere il valore del Registro di sistema o il file binario, potrai elevare i privilegi.

### <span class="translation-source-anchor" id="policy-settings"></span>Impostazioni dei criteri

- `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`
- `HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer`

Controlla la chiave **Run** .

```bash
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v "Run"
Get-ItemProperty -Path 'Registry::HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
Get-ItemProperty -Path 'Registry::HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name "Run"
```

### <span class="translation-source-anchor" id="alternateshell"></span>Shell alternativo

### <span class="translation-source-anchor" id="changing-the-safe-mode-command-prompt"></span>Modifica del prompt dei comandi in modalità provvisoria

Nel Registro di sistema di Windows, in `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot`, è presente un valore **`AlternateShell`** che per impostazione predefinita è `cmd.exe`. Ciò significa che quando all’avvio scegli «Modalità provvisoria con prompt dei comandi» (premendo F8), viene usato `cmd.exe`. È però possibile configurare il computer in modo che si avvii automaticamente in questa modalità senza dover premere F8 e selezionarla manualmente.

Procedura per creare un’opzione di avvio che avvii automaticamente il sistema in «Modalità provvisoria con prompt dei comandi»:<sup>[[5]](#references)</sup>

1. Modifica gli attributi del file `boot.ini` per rimuovere i flag di sola lettura, sistema e nascosto: `attrib c:\boot.ini -r -s -h`
2. Apri `boot.ini` per modificarlo.
3. Inserisci una riga simile a: `multi(0)disk(0)rdisk(0)partition(1)\WINDOWS="Microsoft Windows XP Professional" /fastdetect /SAFEBOOT:MINIMAL(ALTERNATESHELL)`
4. Salva le modifiche a `boot.ini`.
5. Ripristina gli attributi originali del file: `attrib c:\boot.ini +r +s +h`

- **Sfruttamento 1:** Modificando la chiave del Registro di sistema **AlternateShell** è possibile configurare una shell dei comandi personalizzata, potenzialmente per ottenere accessi non autorizzati.
- **Sfruttamento 2 (autorizzazioni di scrittura su PATH):** Disporre delle autorizzazioni di scrittura su qualsiasi parte della variabile di sistema **PATH** , soprattutto prima di `C:\Windows\system32`, consente di eseguire un `cmd.exe` personalizzato, che potrebbe fungere da backdoor se il sistema viene avviato in modalità provvisoria.
- **Sfruttamento 3 (autorizzazioni di scrittura su PATH e boot.ini):** L'accesso in scrittura a `boot.ini` consente l'avvio automatico in modalità provvisoria, facilitando l'accesso non autorizzato al riavvio successivo.

Per verificare l'impostazione corrente di **AlternateShell** , usa questi comandi:

```bash
reg query HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot /v AlternateShell
Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SafeBoot' -Name 'AlternateShell'
```

### <span class="translation-source-anchor" id="installed-component"></span>Componente installato

Active Setup è una funzionalità di Windows che **si avvia prima che l'ambiente desktop sia completamente caricato**. Dà priorità all'esecuzione di determinati comandi, che devono essere completati prima che prosegua l'accesso dell'utente. Questo processo avviene prima ancora dell'attivazione di altre voci di avvio, come quelle nelle sezioni del Registro di sistema Run o RunOnce.

Active Setup è gestito tramite le seguenti chiavi del Registro di sistema:

- `HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components`
- `HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components`

All'interno di queste chiavi sono presenti diverse sottochiavi, ciascuna corrispondente a un componente specifico. I valori delle chiavi di particolare interesse includono:

- **È installato:**
  - `0` indica che il comando del componente non verrà eseguito.
  - `1` significa che il comando verrà eseguito una volta per ogni utente, comportamento predefinito se il valore `IsInstalled` non è presente.
- **StubPath:** definisce il comando che Active Setup deve eseguire. Può essere qualsiasi riga di comando valida, ad esempio l'avvio di `notepad`.

**Informazioni sulla sicurezza:**

- Modificare o scrivere in una chiave in cui **`IsInstalled`** è impostato su `"1"` e che contiene uno specifico **`StubPath`** può portare all'esecuzione di comandi non autorizzati, con la possibilità di ottenere un'escalation dei privilegi.
- Anche alterare il file binario a cui fa riferimento un qualsiasi valore **`StubPath`** potrebbe consentire un'escalation dei privilegi, se si dispone di autorizzazioni sufficienti.

Per esaminare le configurazioni di **`StubPath`** nei componenti di Active Setup, è possibile usare questi comandi:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
reg query "HKCU\SOFTWARE\Wow6432Node\Microsoft\Active Setup\Installed Components" /s /v StubPath
```

### <span class="translation-source-anchor" id="browser-helper-objects"></span>Browser Helper Object

### <span class="translation-source-anchor" id="overview-of-browser-helper-objects-bhos"></span>Panoramica dei Browser Helper Object (BHO)

I Browser Helper Object (BHO) sono moduli DLL che aggiungono funzionalità a Internet Explorer di Microsoft. Vengono caricati in Internet Explorer e in Esplora risorse a ogni avvio. Tuttavia, è possibile impedirne l'esecuzione impostando su 1 la chiave **NoExplorer** , così da evitare che vengano caricati nelle istanze di Esplora risorse.<sup>[[1]](#references)</sup>

I BHO sono compatibili con Windows 10 tramite Internet Explorer 11, ma non sono supportati in Microsoft Edge, il browser predefinito nelle versioni più recenti di Windows.

Per esaminare i BHO registrati nel sistema, è possibile controllare le seguenti chiavi del Registro di sistema:

- `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`
- `HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects`

Ogni BHO è rappresentato nel registro dal proprio **CLSID** , che funge da identificatore univoco. Informazioni dettagliate su ciascun CLSID sono disponibili in `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`.

Per interrogare il registro alla ricerca di BHO, è possibile utilizzare questi comandi:

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Explorer\Browser Helper Objects" /s
```

### <span class="translation-source-anchor" id="internet-explorer-extensions"></span>Estensioni di Internet Explorer

- `HKLM\Software\Microsoft\Internet Explorer\Extensions`
- `HKLM\Software\Wow6432Node\Microsoft\Internet Explorer\Extensions`

Si noti che nel registro sarà presente una nuova voce per ogni DLL, rappresentata dal **CLSID**. Le informazioni sul CLSID sono disponibili in `HKLM\SOFTWARE\Classes\CLSID\{<CLSID>}`

### <span class="translation-source-anchor" id="font-drivers"></span>Driver dei caratteri

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers`
- `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers`

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers"
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Font Drivers'
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Font Drivers'
```

### <span class="translation-source-anchor" id="open-command"></span>Comando Apri

- `HKLM\SOFTWARE\Classes\htmlfile\shell\open\command`
- `HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command`

```bash
reg query "HKLM\SOFTWARE\Classes\htmlfile\shell\open\command" /v ""
reg query "HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command" /v ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Classes\htmlfile\shell\open\command' -Name ""
Get-ItemProperty -Path 'Registry::HKLM\SOFTWARE\Wow6432Node\Classes\htmlfile\shell\open\command' -Name ""
```

### <span class="translation-source-anchor" id="context-menu-com-handlers"></span>Gestori COM del menu contestuale

I gestori del menu contestuale di Explorer sono estensioni della shell registrate in chiavi come `HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers` e `HKLM\SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers`. Il valore predefinito di un gestore, o talvolta il nome della relativa chiave, è un CLSID. Seguire quel CLSID fino a `HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32`; il valore predefinito indica la DLL caricata quando viene richiamato il gestore.

```powershell
reg query "HKLM\SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers" /s
reg query "HKLM\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32" /ve
Get-Acl 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID\{CLSID}\InprocServer32' |
  Select-Object -ExpandProperty Access
```

Controllare le visualizzazioni del registro sia a 32 bit sia a 64 bit. `HKCR` unisce le registrazioni delle classi per utente e quelle a livello di computer: verificare quindi quale chiave sottostante verrà risolta dal processo. Un'identità con privilegi limitati in grado di modificare un valore `InprocServer32` a livello di computer potrebbe reindirizzare un processo con privilegi più elevati a un'altra DLL, ma l'escalation richiede che quel processo richiami il gestore. Un percorso DLL scrivibile può comportare un rischio analogo anche quando il valore del registro è protetto.

### <span class="translation-source-anchor" id="image-file-execution-options"></span>Opzioni di esecuzione dei file immagine

```
HKLM\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options
HKLM\Software\Microsoft\Wow6432Node\Windows NT\CurrentVersion\Image File Execution Options
```

## SysInternals

Si noti che **winpeas.exe ha già eseguito la ricerca in**[ **tutti i percorsi**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS/winPEASexe) in cui è possibile trovare esecuzioni automatiche. Tuttavia, per ottenere un **elenco più completo dei file eseguiti automaticamente** , è possibile usare [autoruns ](https://docs.microsoft.com/en-us/sysinternals/downloads/autoruns)di Sysinternals:

```
autorunsc.exe -m -nobanner -a * -ct /accepteula
```

## <span class="translation-source-anchor" id="more"></span>Altro

**Scopri altre esecuzioni automatiche, ad esempio quelle configurate nel registro, in** [**https://www.microsoftpressstore.com/articles/article.aspx?p=2762082\&seqNum=2**](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Meccanismi comuni di persistenza del malware](https://resources.infosecinstitute.com/common-malware-persistence-mechanisms/#gref)
- [2] [MITRE ATT&CK T1547.001 – Esecuzione automatica all'avvio o all'accesso: chiavi Run del registro / cartella Esecuzione automatica](https://attack.mitre.org/techniques/T1547/001/)
- [3] [MITRE ATT&CK T1037.001 – Script di inizializzazione all'avvio o all'accesso: script di accesso (Windows)](https://attack.mitre.org/techniques/T1037/001/)
- [4] [Autoruns – Categorie di avvio automatico (Risoluzione dei problemi con gli strumenti Windows Sysinternals, 2ª edizione)](https://www.microsoftpressstore.com/articles/article.aspx?p=2762082&seqNum=2)
- [5] [Come posso aggiungere un'opzione di avvio che avvii una shell alternativa?](https://www.itprotoday.com/cloud-computing/how-can-i-add-boot-option-starts-alternate-shell)
- [6] [Riepilogo di Metasploit 04/03/2026](https://www.rapid7.com/blog/post/pt-metasploit-wrap-up-04-03-2026)
- [7] [PR #21032 di Metasploit – windows/persistence/userinit_mpr_logon_script](https://github.com/rapid7/metasploit-framework/pull/21032)
- [8] [Microsoft Learn – Contesti di sicurezza per le attività](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks)

{{#include ../../banners/hacktricks-training.md}}
