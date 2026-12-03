# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Uscire dai KIOSK

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Controllare il dispositivo fisico

| Componente   | Azione                                                             |
| ------------ | ------------------------------------------------------------------ |
| Pulsante di accensione | Spegnere e riaccendere il dispositivo potrebbe mostrare la schermata iniziale |
| Cavo di alimentazione | Verificare se il dispositivo si riavvia quando l'alimentazione viene interrotta brevemente |
| Porte USB    | Collegare una tastiera fisica per avere più scorciatoie             |
| Ethernet     | Una scansione della rete o lo sniffing potrebbero consentire ulteriori exploit |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Verificare le azioni possibili all'interno dell'applicazione GUI

Le **finestre di dialogo comuni** sono quelle relative al **salvataggio di un file**, all'**apertura di un file**, alla selezione di un carattere, di un colore... La maggior parte di esse **offre tutte le funzionalità di Explorer**. Questo significa che, se puoi accedere a queste opzioni, potrai usare le funzionalità di Explorer:

- Chiudi/Chiudi come
- Apri/Apri con
- Stampa
- Esporta/Importa
- Cerca
- Scansiona

Dovresti verificare se puoi:

- Modificare o creare nuovi file
- Creare collegamenti simbolici
- Accedere ad aree riservate
- Eseguire altre app

### <span class="translation-source-anchor" id="command-execution"></span>Esecuzione di comandi

Forse, **usando un'opzione `Open with`**, puoi aprire o eseguire una qualche shell.

#### Windows

Per esempio, _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ Trova altri binari utilizzabili per eseguire comandi (e compiere azioni impreviste) qui: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Altro qui: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Aggirare le restrizioni sui percorsi

- **Variabili d'ambiente**: molte variabili d'ambiente puntano a un percorso
- **Altri protocolli**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Collegamenti simbolici**
- **Scorciatoie**: CTRL+N (apre una nuova sessione), CTRL+R (esegue comandi), CTRL+SHIFT+ESC (Gestione attività), Windows+E (apre Explorer), CTRL-B, CTRL-I (Preferiti), CTRL-H (Cronologia), CTRL-L, CTRL-O (finestra di dialogo File/Apri), CTRL-P (finestra di dialogo Stampa), CTRL-S (Salva con nome)
  - Menu amministrativo nascosto: CTRL-ALT-F8, CTRL-ESC-F9
- **URI della shell**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Percorsi UNC**: percorsi per connettersi a cartelle condivise. Dovresti provare a connetterti alla condivisione C$ del computer locale ("\\\127.0.0.1\c$\Windows\System32")
  - **Altri percorsi UNC:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Uscire da desktop con restrizioni (Citrix/RDS/VDI)

- **Sfruttare le finestre di dialogo per navigare**: usa le finestre di dialogo *Apri/Salva/Stampa su file* come una versione ridotta di Explorer. Prova `*.*` / `*.exe` nel campo del nome file, fai clic con il pulsante destro sulle cartelle per selezionare **Apri in una nuova finestra** e usa **Proprietà → Apri percorso file** per ampliare le possibilità di navigazione.<sup>[[1]](#references)</sup>
- **Creare percorsi di esecuzione dalle finestre di dialogo**: crea un nuovo file e rinominalo `.CMD` o `.BAT`, oppure crea un collegamento che punti a `%WINDIR%\System32` (o a un binario specifico come `%WINDIR%\System32\cmd.exe`).
- **Modi alternativi per avviare una shell**: se puoi raggiungere `cmd.exe`, prova a **trascinare e rilasciare** su di esso un file qualsiasi per avviare un prompt. Se Gestione attività è accessibile (`CTRL+SHIFT+ESC`), usa **Esegui nuova attività**.
- **Aggirare le restrizioni tramite l'Utilità di pianificazione**: se le shell interattive sono bloccate ma è consentito pianificare attività, crea un'attività per eseguire `cmd.exe` (GUI `taskschd.msc` o `schtasks.exe`).
- **Allowlist poco restrittive**: se l'esecuzione è consentita in base al **nome del file o all'estensione**, rinomina il payload con un nome consentito. Se è consentita in base alla **directory**, copia il payload in una cartella di programmi consentita ed eseguilo lì.
- **Trovare percorsi di staging scrivibili**: inizia da `%TEMP%` e individua le cartelle scrivibili con Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Passaggio successivo**: se ottieni una shell, passa alla checklist LPE di Windows:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Scaricare i binari

Console: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorer: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Editor del registro: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Accedere al file system dal browser

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Scorciatoie

- Tasti permanenti – Premi SHIFT 5 volte
- Controllo puntatore – SHIFT+ALT+NUMLOCK
- Contrasto elevato – SHIFT+ALT+PRINTSCN
- Segnali acustici – Tieni premuto NUMLOCK per 5 secondi
- Filtro tasti – Tieni premuto il tasto SHIFT destro per 12 secondi
- WINDOWS+F1 – Ricerca di Windows
- WINDOWS+D – Mostra il desktop
- WINDOWS+E – Avvia Esplora risorse
- WINDOWS+R – Esegui
- WINDOWS+U – Centro accessibilità
- WINDOWS+F – Cerca
- SHIFT+F10 – Menu contestuale
- CTRL+SHIFT+ESC – Gestione attività
- CTRL+ALT+DEL – Schermata iniziale nelle versioni più recenti di Windows
- F1 – Guida F3 – Cerca
- F6 – Barra degli indirizzi
- F11 – Attiva o disattiva la modalità a schermo intero in Internet Explorer
- CTRL+H – Cronologia di Internet Explorer
- CTRL+T – Internet Explorer – Nuova scheda
- CTRL+N – Internet Explorer – Nuova pagina
- CTRL+O – Apri file
- CTRL+S – Salva CTRL+N – Nuova connessione RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Scorrimenti

- Scorri dal lato sinistro verso destra per vedere tutte le finestre aperte, riducendo a icona l'app KIOSK e accedendo direttamente all'intero sistema operativo;
- Scorri dal lato destro verso sinistra per aprire il Centro notifiche, riducendo a icona l'app KIOSK e accedendo direttamente all'intero sistema operativo;
- Scorri dal bordo superiore verso l'interno per rendere visibile la barra del titolo di un'app aperta a schermo intero;
- Scorri verso l'alto dal bordo inferiore per mostrare la barra delle applicazioni in un'app a schermo intero.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Trucchi per Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>«Barra degli strumenti Immagine»

È una barra degli strumenti che appare nell'angolo superiore sinistro di un'immagine quando ci fai clic. Potrai salvare, stampare, usare Mailto e aprire «Immagini» in Esplora risorse. Il chiosco deve usare Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Protocollo Shell

Digita questi URL per ottenere una visualizzazione di Esplora risorse:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Pannello di controllo
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Risorse del computer
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Risorse di rete
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Mostrare le estensioni dei file

Consulta questa pagina per maggiori informazioni: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Trucchi per i browser

Versioni di backup di iKat:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Crea una finestra di dialogo comune usando JavaScript e accedi a Esplora file: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Fonte: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Gesti e pulsanti

- Scorri verso l'alto con quattro (o cinque) dita / Tocca due volte il pulsante Home: per visualizzare la vista multitasking e cambiare app
- Scorri in una direzione o nell'altra con quattro o cinque dita: per passare all'app successiva o precedente
- Pizzica lo schermo con cinque dita / Tocca il pulsante Home / Scorri rapidamente verso l'alto con un dito dal bordo inferiore dello schermo: per accedere alla schermata Home
- Scorri lentamente verso l'alto con un dito dal bordo inferiore dello schermo per circa 2,5-5 cm: apparirà il Dock
- Scorri verso il basso con un dito dal bordo superiore dello schermo: per visualizzare le notifiche
- Scorri verso il basso con un dito dall'angolo superiore destro dello schermo: per visualizzare il Centro di Controllo di iPad Pro
- Scorri con un dito dal bordo sinistro dello schermo per circa 2,5-5 cm: per visualizzare la vista Oggi
- Scorri rapidamente con un dito dal centro dello schermo verso destra o sinistra: per passare all'app successiva o precedente
- Tieni premuto il pulsante di accensione/**spegnimento**/standby nell'angolo superiore destro dell'**iPad +** Sposta il cursore **per spegnere** completamente verso destra: per spegnere il dispositivo
- Premi per alcuni secondi il pulsante di accensione/**spegnimento**/standby nell'angolo superiore destro dell'**iPad e il pulsante Home**: per forzare lo spegnimento
- Premi brevemente il pulsante di accensione/**spegnimento**/standby nell'angolo superiore destro dell'**iPad e il pulsante Home**: per acquisire uno screenshot che apparirà nell'angolo inferiore sinistro dello schermo. Premi entrambi i pulsanti contemporaneamente e molto brevemente, perché tenerli premuti per alcuni secondi provocherà uno spegnimento forzato.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Scorciatoie

Dovresti avere una tastiera per iPad o un adattatore per tastiera USB. Qui verranno mostrate solo le scorciatoie che potrebbero aiutarti a uscire dall'applicazione.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Tasto | Nome         |
| --- | ------------ |
| ⌘   | Comando      |
| ⌥   | Opzione (Alt) |
| ⇧   | Maiuscole    |
| ↩   | Invio        |
| ⇥   | Tab          |
| ^   | Controllo    |
| ←   | Freccia sinistra |
| →   | Freccia destra |
| ↑   | Freccia su   |
| ↓   | Freccia giù  |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Scorciatoie di sistema

Queste scorciatoie riguardano le impostazioni visive e audio, a seconda dell'uso dell'iPad.

| Scorciatoia | Azione                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Riduce la luminosità dello schermo                                              |
| F2       | Aumenta la luminosità dello schermo                                             |
| F7       | Torna al brano precedente                                                       |
| F8       | Riproduce/mette in pausa                                                        |
| F9       | Passa al brano successivo                                                       |
| F10      | Disattiva l'audio                                                               |
| F11      | Abbassa il volume                                                               |
| F12      | Alza il volume                                                                  |
| ⌘ Space  | Mostra un elenco delle lingue disponibili; per sceglierne una, premi di nuovo la barra spaziatrice. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Navigazione su iPad

| Scorciatoia                                        | Azione                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Vai alla schermata Home                                  |
| ⌘⇧H (Command-Shift-H)                              | Vai alla schermata Home                                  |
| ⌘ (Space)                                          | Apri Spotlight                                          |
| ⌘⇥ (Command-Tab)                                   | Elenca le ultime dieci app utilizzate                   |
| ⌘\~                                                | Vai all'ultima app                                      |
| ⌘⇧3 (Command-Shift-3)                              | Screenshot (appare nell'angolo inferiore sinistro per salvarlo o eseguire altre azioni) |
| ⌘⇧4                                                | Acquisisci uno screenshot e aprilo nell'editor          |
| Tieni premuto ⌘                                   | Elenco delle scorciatoie disponibili per l'app          |
| ⌘⌥D (Command-Option/Alt-D)                         | Mostra il Dock                                          |
| ^⌥H (Control-Option-H)                             | Pulsante Home                                          |
| ^⌥H H (Control-Option-H-H)                         | Mostra la barra del multitasking                       |
| ^⌥I (Control-Option-i)                             | Selettore degli elementi                               |
| Escape                                             | Pulsante Indietro                                       |
| → (Right arrow)                                    | Elemento successivo                                     |
| ← (Left arrow)                                     | Elemento precedente                                     |
| ↑↓ (Up arrow, Down arrow)                          | Tocca contemporaneamente l'elemento selezionato         |
| ⌥ ↓ (Option-Down arrow)                            | Scorri verso il basso                                   |
| ⌥↑ (Option-Up arrow)                               | Scorri verso l'alto                                     |
| ⌥← or ⌥→ (Option-Left arrow or Option-Right arrow) | Scorri verso sinistra o destra                          |
| ^⌥S (Control-Option-S)                             | Attiva o disattiva la voce di VoiceOver                |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Passa all'app precedente                               |
| ⌘⇥ (Command-Tab)                                   | Torna all'app originale                                |
| ←+→, then Option + ← or Option+→                   | Naviga nel Dock                                        |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Scorciatoie di Safari

| Scorciatoia              | Azione                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Apri la barra degli indirizzi                    |
| ⌘T                      | Apri una nuova scheda                            |
| ⌘W                      | Chiudi la scheda corrente                        |
| ⌘R                      | Ricarica la scheda corrente                      |
| ⌘.                      | Interrompi il caricamento della scheda corrente |
| ^⇥                      | Passa alla scheda successiva                     |
| ^⇧⇥ (Control-Shift-Tab) | Passa alla scheda precedente                     |
| ⌘L                      | Seleziona il campo di testo/URL per modificarlo  |
| ⌘⇧T (Command-Shift-T)   | Apri l'ultima scheda chiusa (può essere usato più volte) |
| ⌘\[                     | Torna indietro di una pagina nella cronologia di navigazione |
| ⌘]                      | Avanza di una pagina nella cronologia di navigazione |
| ⌘⇧R                     | Attiva la modalità Lettura                       |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Scorciatoie di Mail

| Scorciatoia                | Azione                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Apri la barra degli indirizzi |
| ⌘T                         | Apri una nuova scheda        |
| ⌘W                         | Chiudi la scheda corrente    |
| ⌘R                         | Ricarica la scheda corrente  |
| ⌘.                         | Interrompi il caricamento della scheda corrente |
| ⌘⌥F (Command-Option/Alt-F) | Cerca nella casella di posta |

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Uscire da Citrix e da altri ambienti desktop con restrizioni](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Dammi un browser e ti darò una shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 gesti esclusivi dell'iPad che devi conoscere](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Guida alle scorciatoie per iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Le migliori scorciatoie da tastiera per iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Scorciatoie da tastiera per iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Mostrare le estensioni dei file in Esplora risorse](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
