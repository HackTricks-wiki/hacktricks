# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Elusione della protezione amministrativa tramite UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Panoramica
- AppInfo di Windows espone il percorso interno `RAiLaunchAdminProcess`, usato per avviare le applicazioni UIAccess per l'accessibilità. UIAccess consente interazioni selezionate attraverso i confini di User Interface Privilege Isolation (UIPI); non è un'elusione generale di tutti i confini di sicurezza dei processi.<sup>[[1]](#references)[[3]](#references)</sup>
- L'attivazione diretta di UIAccess richiede `NtSetInformationToken(TokenUIAccess)` con **SeTcbPrivilege**, quindi i chiamanti con privilegi bassi si affidano al servizio. Prima di impostare UIAccess, il servizio esegue tre controlli sul binario di destinazione:
  - Il manifest incorporato contiene `uiAccess="true"`.
  - Firmato da un certificato qualsiasi considerato attendibile dall'archivio radice del computer locale (senza requisiti EKU/Microsoft).
  - Collocato in un percorso del disco di sistema accessibile solo agli amministratori (ad es. `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, escluse specifiche sottocartelle scrivibili).
- `RAiLaunchAdminProcess` non mostra alcuna richiesta di consenso per gli avvii UIAccess (altrimenti gli strumenti di accessibilità non potrebbero interagire con la richiesta).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Modifica dei token e livelli di integrità
- Se i controlli hanno esito positivo, AppInfo **copia il token del chiamante**, abilita UIAccess e aumenta il livello di integrità (IL):
  - Utente amministratore con privilegi limitati (l'utente appartiene al gruppo Administrators ma è in esecuzione con privilegi filtrati) ➜ **IL elevato**.
  - Utente non amministratore ➜ IL aumentato di **+16 livelli** , fino al limite **Elevato** (il livello IL di sistema non viene mai assegnato).
  - Se il token del chiamante ha già UIAccess, il livello IL rimane invariato.
- Trucco del «cricchetto»: un processo UIAccess può disabilitare UIAccess per sé, riavviarsi tramite `RAiLaunchAdminProcess` e ottenere un ulteriore incremento di +16 livelli IL. Per passare da Medio a Elevato servono 255 riavvii (è vistoso, ma funziona).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Perché UIAccess consente di eludere la protezione amministrativa
- UIAccess consente a un processo con IL inferiore di inviare messaggi alle finestre con IL superiore (eludendo i filtri UIPI). Con **lo stesso IL**, le classiche primitive dell'interfaccia utente come `SetWindowsHookEx` **consentono l'iniezione di codice e il caricamento di DLL** in qualsiasi processo proprietario di una finestra (incluse le **finestre di soli messaggi** usate da COM). 
- Admin Protection avvia il processo UIAccess con **l'identità dell'utente con privilegi limitati** , ma con **IL elevato**, senza avvisare l'utente. Una volta eseguito codice arbitrario all'interno di quel processo UIAccess con IL elevato, l'aggressore può iniettare codice in altri processi con IL elevato sul desktop (anche appartenenti a utenti diversi), violando la separazione prevista.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Primitiva per ottenere un handle di processo da un HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- Da Windows 10 1803 in poi, l'API è stata spostata in Win32k (`NtUserGetWindowProcessHandle`) e può aprire un handle di processo usando un valore `DesiredAccess` fornito dal chiamante. Il percorso nel kernel usa `ObOpenObjectByPointer(..., KernelMode, ...)`, aggirando i normali controlli di accesso in modalità utente.<sup>[[2]](#references)</sup>
- In pratica, i prerequisiti sono: la finestra di destinazione deve trovarsi sullo stesso desktop e i controlli UIPI devono essere superati. In passato, un chiamante con UIAccess poteva aggirare un esito negativo dei controlli UIPI e ottenere comunque un handle in modalità kernel (corretto con CVE-2023-41772).
- Impatto storico: un handle di finestra diventava una **capability** per ottenere l'accesso al processo, ad esempio tramite `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` o `PROCESS_VM_OPERATION`, che il chiamante normalmente non avrebbe potuto ottenere. Prima delle correzioni documentate, ciò poteva superare i confini di sandbox e processi protetti quando la destinazione esponeva una finestra, incluse le finestre di soli messaggi.<sup>[[2]](#references)</sup>
- Flusso pratico dell’abuso: enumerare o individuare gli HWND (ad es. `EnumWindows`/`FindWindowEx`), risolvere il PID proprietario (`GetWindowThreadProcessId`), chiamare `GetProcessHandleFromHwnd`, quindi usare l’handle restituito per primitive di lettura/scrittura della memoria o di dirottamento del codice.
- Comportamento dopo la correzione: UIAccess non concede più aperture in modalità kernel in caso di errore UIPI e i diritti di accesso consentiti sono limitati al set di hook legacy; Windows 11 24H2 aggiunge controlli di protezione dei processi e percorsi più sicuri attivati tramite feature flag. Disabilitare UIPI a livello di sistema (`EnforceUIPI=0`) indebolisce queste protezioni.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Debolezze nella convalida delle directory sicure (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo risolve il percorso fornito tramite `GetFinalPathNameByHandle`, quindi applica **controlli stringa di consentito/vietato** rispetto a directory radice/esclusioni codificate in modo statico. Da questa convalida semplicistica derivano diverse classi di bypass:
- **Flussi denominati nelle directory**: è possibile aggirare le directory scrivibili escluse (ad es. `C:\Windows\tracing`) usando un flusso denominato sulla directory stessa, ad es. `C:\Windows\tracing:file.exe`. I controlli stringa rilevano `C:\Windows\` e non individuano il sottopercorso escluso.
- **File/directory scrivibile all’interno di una directory radice consentita**: `CreateProcessAsUser` **non richiede un’estensione `.exe`**. Sovrascrivere un qualsiasi file scrivibile sotto una directory radice consentita con un payload eseguibile funziona; in alternativa, copiarvi un EXE firmato con `uiAccess="true"` in una qualsiasi sottodirectory scrivibile (ad es. residui di aggiornamenti come `Tasks_Migrated`, se presenti) ne consente il superamento del controllo del percorso sicuro.
- **MSIX in `C:\Program Files\WindowsApps` (corretto)**: gli utenti non amministratori potevano installare pacchetti MSIX firmati che finivano in `WindowsApps`, percorso che non era escluso. Inserire un file binario UIAccess nell’MSIX e poi avviarlo tramite `RAiLaunchAdminProcess` generava un **processo UIAccess a IL elevato senza prompt**. Microsoft ha mitigato il problema escludendo questo percorso; la funzionalità MSIX ristretta `uiAccess` richiede già l’installazione da parte di un amministratore.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Flusso di attacco (IL elevato senza prompt)
1. Ottenere/creare un **file binario UIAccess firmato** (manifesto `uiAccess="true"`). Per una valutazione realistica, eseguire i test con materiale di attendibilità e percorsi esplicitamente autorizzati per il laboratorio; non aggiungere un certificato dell’attaccante all’archivio delle radici del computer locale di una macchina di produzione.
2. Collocarlo in un percorso accettato dalla lista consentita di AppInfo (oppure sfruttare un caso limite di convalida del percorso/un artefatto scrivibile come sopra).
3. Chiamare `RAiLaunchAdminProcess` per avviarlo **senza notifiche** con UIAccess e IL elevato.
4. Da questo punto d’appoggio a IL elevato, prendere di mira un altro processo a IL elevato sul desktop usando **hook di finestra/iniezione di DLL** o altre primitive allo stesso IL per compromettere completamente il contesto amministrativo.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Enumerazione dei percorsi scrivibili candidati
Eseguire lo script di supporto PowerShell per individuare oggetti scrivibili/sovrascrivibili all’interno di directory radice nominalmente sicure dal punto di vista del token scelto:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Eseguirlo come amministratore per una visibilità più ampia; impostare `-ProcessId` su un processo a privilegi bassi per riprodurre gli accessi di quel token.
- Esaminare manualmente i risultati per escludere le sottodirectory notoriamente non consentite prima di usare i percorsi candidati con `RAiLaunchAdminProcess`.

## <span class="translation-source-anchor" id="related"></span>Correlati

LPE tramite propagazione del Registro di sistema per l’accessibilità del desktop protetto (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Elusione della protezione amministratore tramite abuso di UI Access](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [Approfondimento su GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn: applicazioni UIAccess](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
