# <span class="translation-source-anchor" id="windows-artifacts"></span>Artefatti di Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Artefatti generici di Windows

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Notifiche di Windows 10

Il database delle notifiche per utente si trova in `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (ad esempio, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Le prime versioni di Windows 10 utilizzavano `appdb.dat`; l’Aggiornamento dell’anniversario (1607) ha introdotto `wpndatabase.db`. Il database SQLite include una tabella `Notification` con i payload delle notifiche e i campi relativi alle tempistiche, anche se la conservazione e i dati disponibili variano a seconda della versione e dei criteri di pulizia.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Cronologia

La Cronologia di Windows è una funzionalità che registra le attività e può contenere record relativi alle applicazioni supportate, ai documenti e ad altre attività dell’utente; la copertura dipende dall’applicazione e dalla versione di Windows.<sup>[[4]](#references)</sup>

Il database si trova in `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Può essere aperto con SQLite o analizzato con [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd); l’output può essere esaminato con [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Istantanee di Windows Recall (PC Copilot+)

Recall è attivabile facoltativamente sui PC Copilot+ supportati con Windows 11. Le versioni correnti crittografano le istantanee e il relativo indice con chiavi associate a Windows Hello e a un enclave VBS. Non considerare una copia offline dell’archivio come un database SQLite in testo semplice: l’anteprima del 2024 e il progetto rilasciato presentano modalità di accesso diverse.<sup>[[77]](#references)</sup>

Per una **sessione di Recall attiva e abilitata**, il processo di rendering `AIXHost.exe` dello stesso utente costituisce una superficie di accesso distinta. La prova di concetto TotalRecall Reloaded inietta una DLL in tale processo e richiama le relative interfacce COM di Recall. L’estrazione dell’intera cronologia richiede comunque che l’utente si autentichi con Windows Hello; non si tratta di decrittazione offline né di un aggiramento di Hello. Il ricercatore ha documentato lo strumento su Windows 11 ARM64; verifica quindi la compatibilità con la build di destinazione prima di farci affidamento.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` utilizza `GetRecentCaptureThumbnail` per richiedere una versione ad alta risoluzione dell’acquisizione più recente senza Hello. Dopo l’autorizzazione, `--wait` può estrarre schermate, testo OCR e metadati per ogni acquisizione, inclusi il contesto dell’applicazione e della finestra. L’output viene scritto in una directory `extraction_*` con nome basato su data e ora. Questi risultati dipendono dalla build e provengono dalla prova di concetto; non garantiscono che Recall sia abilitato o che siano state acquisite tutte le schermate.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Stato della sessione di Blocco note di Windows 11 (testo non salvato)

Nelle build di Windows 11 con il ripristino di schede e sessioni abilitato, il Blocco note distribuito come pacchetto conserva lo stato per utente in `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` può contenere testo di una scheda non salvata o modifiche non salvate a una scheda associata a un file, anche quando tale testo non è presente nel file salvato. `WindowState` indica l’ordine delle schede aperte e quella attiva. Questo rende i file di stato una fonte utile dopo l’accesso per appunti temporanei, script e segreti incollati per errore; non è la stessa cosa della precedente [estrazione dei dati di memoria di Notepad](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[79]](#references)</sup>

Copia le directory **intere** `TabState` e `WindowState` prima di aprire, chiudere o modificare Notepad: queste azioni possono scaricare o rimuovere blocchi di modifiche non salvate.<sup>[[79]](#references)</sup> Poi analizza le copie offline con [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), che genera file CSV per le schede e lo stato delle finestre e, nella versione non minimale, visualizzazioni dei blocchi di modifiche.<sup>[[80]](#references)</sup> Esamina sia il contenuto recuperato delle schede sia i blocchi di modifiche: il testo eliminato può rimanere in questi ultimi anche se la scheda corrente sembra innocua.<sup>[[79]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Verifica la **versione e le impostazioni dell’app** Notepad prima di interpretare l’assenza di dati: l’archiviazione dello stato della sessione può essere disattivata.<sup>[[79]](#references)</sup> Nelle schede formattate in Markdown, il contenuto corrente viene archiviato senza i precedenti blocchi non salvati, registrati a ogni pressione di tasto, quindi non è possibile riprodurre le modifiche.<sup>[[82]](#references)</sup> Le ricerche su Notepad 11.2508.38.0 hanno inoltre rilevato che le schede dei file salvati non espongono più i precedenti campi `file_content`, hash e data dell’ultima scrittura; non dare per scontato che ogni versione conservi il file salvato completo.<sup>[[81]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (flussi di dati alternativi)

I file scaricati dall’esterno del perimetro di attendibilità locale possono contenere il **`Zone.Identifier`**, che registra informazioni sulla zona e può includere metadati sull’origine, come un URL. La sua presenza e i suoi campi dipendono dal programma che lo crea e dai criteri di sistema.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Backup dei file**

### <span class="translation-source-anchor" id="recycle-bin"></span>Cestino

In Vista e nelle versioni successive, il **Cestino** si trova nella cartella **`$Recycle.bin`** nella radice dell’unità (ad esempio, `C:\$Recycle.bin`).\
Quando si elimina un file in questa cartella, vengono creati due file specifici:

- `$I{id}`: informazioni sul file, tra cui l’ora dell’eliminazione e il percorso originale
- `$R{id}`: contenuto del file

![Backup dei file - Cestino: $R{id}: contenuto del file](<../../../images/image (1029).png>)

Con questi file, puoi usare [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) per estrarre il percorso originale e l’ora dell’eliminazione (usa la versione adatta alla versione di Windows di destinazione).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Backup dei file - Cestino: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Copie shadow dei volumi

Il servizio Copia Shadow del volume (VSS) può creare copie shadow dei volumi in un determinato istante mentre i file sono in uso; una copia shadow non sostituisce un’immagine forense.<sup>[[8]](#references)</sup>

I metadati delle copie sono normalmente associati a `\System Volume Information` nella radice del volume, con identificatori che variano da sistema a sistema:

![Cestino - Copie shadow dei volumi: questi backup si trovano solitamente nella cartella System Volume Information nella radice del file system e il nome è composto da UID visualizzati in...](<../../../images/image (94).png>)

Dopo aver montato un’immagine con un apposito strumento di montaggio forense, [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) può enumerare gli snapshot VSS disponibili e sfogliarne o copiarne i file.<sup>[[9]](#references)</sup>

![Cestino - Copie shadow dei volumi: montando l’immagine forense con ArsenalImageMounter, è possibile usare ShadowCopyView per esaminare una copia shadow e persino estrarre i file...](<../../../images/image (576).png>)

La configurazione del writer del registro VSS include `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, che può specificare file e chiavi da escludere dal backup:<sup>[[10]](#references)[[11]](#references)</sup>

![Cestino - Copie Shadow del volume: la voce del registro HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore contiene i file e le chiavi da non includere nel backup](<../../../images/image (254).png>)

La chiave `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` contiene anche la configurazione del servizio VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>File salvati automaticamente da Office

Le posizioni di AutoRecover variano in base all'applicazione Office, alla versione e alla configurazione. Per Word, Microsoft indica `%APPDATA%\Microsoft\Word` come posizione predefinita; controlla le impostazioni dell'applicazione per verificare il percorso attivo.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Elementi della shell

Un elemento della shell è un elemento che contiene informazioni su come accedere a un altro file.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Documenti recenti (LNK)

Windows crea comunemente collegamenti agli elementi recenti quando un utente apre o accede in altro modo a un elemento:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

L'accesso a una cartella può anche creare collegamenti alla cartella e alle relative cartelle padre.

Questi file di collegamento possono contenere il tipo di destinazione, i timestamp MAC della destinazione, informazioni sul volume e il percorso della destinazione. Questi metadati possono aiutare a identificare una destinazione rimossa, ma l'artefatto non costituisce di per sé una prova che la destinazione sia stata aperta da un utente specifico.<sup>[[13]](#references)[[14]](#references)</sup>

I timestamp del file system del file LNK e i timestamp incorporati della destinazione sono distinti. Non interpretare la creazione del collegamento come il primo utilizzo né la sua modifica come l'ultimo utilizzo senza riscontri da altri artefatti; il formato memorizza i timestamp della destinazione separatamente da quelli del file di collegamento.<sup>[[13]](#references)[[14]](#references)</sup>

Il collegamento esistente [**LinkParser**](http://4discovery.com/our-tools/) viene mantenuto come opzione storica, ma la relativa documentazione non era disponibile durante la revisione. Per un parser da riga di comando documentato, usa [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Questi strumenti espongono comunemente due gruppi di timestamp:

- **Timestamp della destinazione:**
  1. Data di modifica del file
  2. Data di accesso al file
  3. Data di creazione del file
- **Timestamp del file di collegamento:**
  1. Data di modifica del collegamento
  2. Data di accesso al collegamento
  3. LinkCreationDate.

Il primo insieme si riferisce alla destinazione; il secondo al file LNK stesso. Interpreta entrambi consultando la documentazione del parser e tenendo conto del contesto del filesystem.<sup>[[14]](#references)[[15]](#references)</sup>

Puoi ottenere le stesse informazioni eseguendo lo strumento CLI di Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

In questo caso, le informazioni verranno salvate in un file CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Jump List

Le Jump List sono elenchi specifici per applicazione di elementi recenti o associati a determinate attività e possono essere automatiche o personalizzate.<sup>[[13]](#references)</sup>

Le Jump List automatiche sono archiviate in `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` e usano nomi come `{id}.automaticDestinations-ms`, dove l'ID identifica l'applicazione.

Le Jump List personalizzate sono archiviate in `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`; l'applicazione controlla quali voci di attività o elementi crea.

Le date di creazione e modifica del filesystem descrivono il file della Jump List, non automaticamente il primo e l'ultimo accesso a ogni destinazione elencata. Correla le voci analizzate con i timestamp del file e con altri artefatti.<sup>[[13]](#references)</sup>

Puoi esaminare le Jump List usando [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Documenti recenti (LNK) - Jump List: puoi esaminare le Jump List usando JumplistExplorer](<../../../images/image (168).png>)

(_Nota: i timestamp forniti da JumplistExplorer si riferiscono al file della Jump List stesso_)

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

[**Segui questo link per scoprire cosa sono gli shellbag.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Utilizzo delle unità USB in Windows

L'utilizzo di unità USB può talvolta essere corroborato da artefatti creati quando si accede ai file da supporti rimovibili, tra cui:

- Cartella Documenti recenti di Windows
- Cartella Documenti recenti di Microsoft Office
- Jump List

Strumenti come [**USBDetective**](https://usbdetective.com) correlano questi artefatti con i dati dei dispositivi USB, ma la disponibilità degli artefatti dipende dalla versione di Windows e dall'applicazione.<sup>[[18]](#references)</sup>

Nei test documentati per i flussi di lavoro MTP di Windows XP e Windows 7, alcuni file LNK puntavano a una cartella `WPDNSE` anziché al percorso originale.<sup>[[16]](#references)</sup>

![Shellbag - Utilizzo delle unità USB in Windows: si noti che alcuni file LNK, invece di puntare al percorso originale, puntano alla cartella WPDNSE](<../../../images/image (218).png>)

Lo studio ha rilevato copie in `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`; nei test, i contenuti temporanei non sono sopravvissuti al riavvio e il GUID poteva essere correlato ai dati degli shellbag. Consideralo un comportamento dipendente dal sistema operativo, dal dispositivo e dall'applicazione, non una regola universale.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Informazioni del Registro

[Consulta questa pagina per scoprire](interesting-windows-registry-keys.md#usb-information) quali chiavi del registro contengono informazioni interessanti sui dispositivi USB collegati.

### setupapi

Su Vista e versioni successive, esamina `C:\Windows\inf\setupapi.dev.log` per le attività di installazione dei dispositivi. Le intestazioni delle sezioni includono timestamp `Section start`; documentano l'elaborazione dell'installazione e vanno correlate con altre prove di connessione, anziché essere considerate l'ora esatta dell'inserimento fisico.<sup>[[17]](#references)</sup>

![Informazioni sul registro - setupapi: controlla il file C: Windows inf setupapi.dev.log per ottenere i timestamp relativi al momento della connessione USB (cerca Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) può essere usato per ottenere informazioni sui dispositivi USB collegati a un'immagine.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: USBDetective può essere usato per ottenere informazioni sui dispositivi USB collegati a un'immagine](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Pulizia Plug and Play

L'attività pianificata denominata `Plug and Play Cleanup` rimuove le versioni obsolete dei driver. Anche una definizione di attività di Windows 10 documentata da Adam Harrison riguarda i driver inattivi da 30 giorni; pertanto, le tracce dei driver dei dispositivi rimovibili potrebbero essere eliminate. Prima di generalizzare questo comportamento, verifica la definizione dell'attività locale e la build di Windows.<sup>[[1]](#references)</sup>

L'attività si trova nel seguente percorso: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Definizione XML dell'attività pianificata di Windows Plug and Play Cleanup](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Componenti e impostazioni principali dell'attività:**

- **pnpclean.dll**: questa DLL è responsabile dell'effettivo processo di pulizia.
- **UseUnifiedSchedulingEngine**: impostato su `TRUE`, indica l'uso del motore generico di pianificazione delle attività.
- **MaintenanceSettings**:
  - **Period ('P1M')**: indica all'Utilità di pianificazione di avviare l'attività di pulizia ogni mese durante la manutenzione automatica regolare.
  - **Deadline ('P2M')**: indica all'Utilità di pianificazione che, se l'attività non riesce per due mesi consecutivi, dovrà eseguirla durante la manutenzione automatica di emergenza.

Questa configurazione pianifica la manutenzione regolare e riprova dopo errori consecutivi; l'XML esatto e il comportamento variano a seconda della versione.<sup>[[1]](#references)</sup>

**Per ulteriori informazioni, consulta:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Email

Le email contengono **2 parti interessanti: le intestazioni e il contenuto** . Nelle **intestazioni** puoi trovare informazioni come:

- **Chi** ha inviato le email (indirizzo email, IP, server di posta che hanno inoltrato l'email)
- **Quando** è stata inviata l'email

Inoltre, le intestazioni `References` e `In-Reply-To` possono contenere ID dei messaggi usati per associare le risposte a una conversazione.<sup>[[76]](#references)</sup>

![Pulizia Plug and Play - Email: quando è stata inviata l'email](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>App Posta di Windows

Questa applicazione salva i contenuti delle email in file ausiliari di testo o HTML in percorsi come `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; la struttura esatta delle cartelle numerate e dei file può variare in base all'artefatto.<sup>[[75]](#references)</sup>

I **metadati** delle email e dei **contatti** si trovano all'interno del **database ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[75]](#references)</sup>

`store.vol` usa il formato Extensible Storage Engine (ESE). Lavora su una copia e usa un parser ESE come [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); se uno strumento richiede l'estensione `.edb`, rinomina solo la copia, e verifica lo schema delle tabelle prima di fare affidamento su una tabella `Message`.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Quando si esaminano le proprietà MAPI di Outlook, tra le proprietà canoniche figurano:

- `PidTagClientSubmitTime`: l'ora UTC in cui il client ha inviato il messaggio.
- `PidTagConversationIndex`: la posizione relativa del messaggio in una conversazione.
- `PidTagEntryId`: un identificatore dell'oggetto messaggio.
- `PidTagMessageFlags`: flag di stato, ad esempio inviato, letto, non letto o con allegati.
- `PidTagLastVerbExecuted`: l'ultima operazione registrata per il messaggio, ad esempio apertura, risposta o inoltro.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

I percorsi dei file di dati di Outlook variano in base alla versione e al tipo di account. Microsoft documenta i seguenti percorsi comuni per i file PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Il percorso del registro `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` può identificare il profilo di Outlook e la configurazione dei file di dati associati.

I file PST possono contenere messaggi, contatti, dati del calendario e altri elementi di Outlook. Puoi esaminare una copia con [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[67]](#references)</sup>

![App Posta di Windows - Microsoft Outlook: puoi aprire il file PST usando lo strumento Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>File OST di Microsoft Outlook

Un **file OST** è una cache locale per gli account Exchange o Microsoft 365; la modalità Cached Exchange non si applica agli account POP o IMAP. Il periodo di disponibilità offline è configurabile e spesso è di 12 mesi per impostazione predefinita, mentre i limiti di dimensione PST/OST sono impostazioni configurabili separate. Per visualizzare un file OST, è possibile utilizzare [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Recupero degli allegati

Gli allegati persi potrebbero essere recuperabili da:

- Per le configurazioni legacy di Outlook/IE: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Per le configurazioni più recenti di Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>File MBOX di Thunderbird

**Thunderbird** archivia i dati del profilo in `%APPDATA%\Thunderbird\Profiles`; le cartelle di posta utilizzano comunemente file mbox senza estensione nelle directory `Mail` o `ImapMail` specifiche dell'account.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>Miniature delle immagini

- **Windows XP**: le anteprime delle miniature erano comunemente archiviate in file `thumbs.db` specifici di ogni cartella.
- **Cartelle di rete**: un file `thumbs.db` potrebbe essere ancora creato per una cartella UNC quando è abilitato il comportamento pertinente per le miniature; non presumere che venga creato in ogni versione di Windows o con ogni criterio.
- **Windows Vista e versioni successive**: la cache delle miniature di sistema è centralizzata in `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`, con file come **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) può analizzare i file `Thumbs.db` legacy, mentre [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) può analizzare i database moderni della cache delle miniature.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Informazioni sul Registro di sistema di Windows

Il Registro di sistema di Windows, che archivia i dati di configurazione del sistema e dell'utente, è contenuto nei file hive in:

- `%WINDIR%\System32\Config` per gli hive del computer alla base di varie sottochiavi `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` per l'hive `HKEY_CURRENT_USER` di un utente.
- Alcune installazioni meno recenti di Windows contengono copie in `%WINDIR%\System32\Config\RegBack\`; Windows 10 versione 1803 e successive non popolano automaticamente questa directory, a meno che non sia abilitato il backup periodico.<sup>[[34]](#references)[[35]](#references)</sup>
- Nelle versioni moderne di Windows, i dati della shell e della registrazione delle classi specifici dell'utente sono comunemente archiviati anche in `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Strumenti

Alcuni strumenti sono utili per analizzare gli hive del Registro di sistema; prima di fare affidamento sui risultati, verifica i formati hive e le versioni supportati da ciascuno strumento:

- **Editor del Registro di sistema**: è installato in Windows. È un'interfaccia grafica per esplorare il Registro di sistema di Windows della sessione corrente.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): consente di caricare il file del Registro di sistema e di esplorarlo tramite un'interfaccia grafica. Include anche segnalibri che evidenziano le chiavi contenenti informazioni interessanti.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): anche questo dispone di un'interfaccia grafica che consente di esplorare il Registro di sistema caricato e include plugin che evidenziano le informazioni interessanti al suo interno.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): un'altra applicazione con interfaccia grafica in grado di estrarre informazioni da un hive del Registro di sistema caricato.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Ripristino di un elemento eliminato

Le celle eliminate dell’hive possono rimanere finché il loro spazio non viene riutilizzato, ma il recupero dipende dallo stato dell’hive e dal parser; considera le chiavi eliminate recuperate come elementi probatori da convalidare, non come record garantiti.

### <span class="translation-source-anchor" id="last-write-time"></span>Ora dell’ultima scrittura

Le chiavi del Registro di sistema hanno un timestamp dell’ultima scrittura; Windows lo espone per la chiave o per una qualsiasi delle relative voci di valore, quindi un valore non ha necessariamente un timestamp di modifica indipendente.<sup>[[69]](#references)</sup>

### SAM

L’hive **SAM** contiene i dati degli account utente e gruppo locali, inclusi gli hash delle password protetti dal materiale della chiave di avvio del sistema.<sup>[[38]](#references)[[39]](#references)</sup>

In `SAM\Domains\Account\Users` puoi ottenere gli identificatori degli account e alcuni campi relativi all’accesso e ai criteri. Per estrarre gli hash offline è necessario anche l’hive `SYSTEM`, da cui recuperare il materiale della chiave di avvio pertinente.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Voci interessanti nel Registro di sistema di Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Programmi eseguiti

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Processi Windows di base

Un [articolo sui processi Windows comuni](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) è conservato come approfondimento; verifica le affermazioni sul comportamento dei processi consultando la documentazione Windows aggiornata e le prove locali.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>App recenti di Windows

Nelle versioni di Windows 10 in cui è disponibile, `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` contiene sottochiavi per ogni applicazione con campi quali l’ora dell’ultimo utilizzo e il numero di avvii; l’artefatto è stato rimosso nelle versioni successive, quindi verifica la build in esame.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Moderatore delle attività in background)

Nei sistemi in cui è disponibile il Background Activity Moderator, esamina `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` oppure il percorso più recente `...\bam\State\UserSettings\{SID}`. I valori sono indicizzati per SID utente e possono contenere percorsi di eseguibili monitorati e dati di esecuzione simili a FILETIME; l’artefatto dipende dalla versione e va corroborato con altre prove.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Prefetch di Windows

Il prefetch memorizza nella cache risorse e metadati di avvio, così i programmi possono avviarsi più rapidamente.

I file Prefetch sono archiviati come file `.pf` in `C:\Windows\Prefetch`; formato, conservazione e limiti al numero di file variano a seconda della versione di Windows. Microsoft documenta la conservazione degli orari delle ultime otto esecuzioni e di un massimo di 1024 file in Windows 8 e versioni successive; pertanto, non si dovrebbero generalizzare le vecchie descrizioni basate su limiti fissi.<sup>[[13]](#references)</sup>

Il nome del file segue comunemente il formato `{program_name}-{hash}.pf`, con l’hash ricavato dal contesto di esecuzione, ad esempio percorso e argomenti; Windows 10 e versioni successive possono comprimere il file. La presenza costituisce una prova utile dell’esecuzione, ma da sola non dimostra che sia stato l’utente a eseguire il programma e va correlata con altri artefatti.<sup>[[13]](#references)</sup>

Per esaminare questi file puoi usare [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), che documenta l’analisi delle directory, l’esportazione in CSV/HTML e il supporto alla decompressione per i file Prefetch pertinenti di Windows 10.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Background Activity Moderator) - Prefetch di Windows: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

**Superfetch/SysMain** integra Prefetch usando schemi storici di utilizzo per migliorare il caricamento. Nei sistemi che li generano, i relativi file di database si trovano comunemente in `C:\Windows\Prefetch\Ag*.db`; il formato e la presenza dipendono dalla versione.<sup>[[41]](#references)</sup>

Questi database possono contenere nomi di applicazioni, conteggi di utilizzo, file o volumi a cui è stato effettuato l'accesso, percorsi e intervalli temporali, ma non devono essere considerati un registro esatto delle esecuzioni.<sup>[[41]](#references)</sup>

Il collegamento esistente a [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) viene mantenuto come possibile parser; prima di usarlo, verifica che sia ancora disponibile e che l'output supportato corrisponda alla documentazione dello strumento.

### SRUM

**System Resource Usage Monitor** (SRUM) registra l'utilizzo delle risorse da parte di applicazioni e utenti. È stato introdotto in Windows 8 e archivia i dati nel database ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Fornisce le seguenti informazioni:

- AppID e percorso
- Utente/SID associato al record
- Byte inviati
- Byte ricevuti
- Interfaccia di rete
- Durata della connessione
- Durata del processo

La frequenza di raccolta e la conservazione dipendono dall'implementazione; non presumere che ogni record rappresenti un intervallo esatto di esecuzione di 60 minuti.<sup>[[13]](#references)</sup>

Puoi estrarre ed esaminare i dati con [**srum_dump**](https://github.com/MarkBaggett/srum-dump), usando le opzioni documentate per la versione corrente dello strumento.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

**AppCompatCache**, noto anche come **ShimCache**, fa parte dell'infrastruttura di compatibilità delle applicazioni di Windows e registra metadati dei file per le decisioni di compatibilità. Il percorso dell'hive, il formato dei record, la capacità di conservazione e i campi variano in base alla versione di Windows; nelle versioni moderne di Windows, ShimCache da solo non può dimostrare che un utente abbia eseguito un file. Analizza l'hive `SYSTEM` pertinente con lo [**strumento AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) e confrontane l'output con gli artefatti di esecuzione.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): per analizzare le informazioni archiviate, si consiglia di usare lo strumento AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

Il file **Amcache.hve** è un hive del registro che cataloga applicazioni e file rilevati da Windows. Si trova in genere in `C:\Windows\AppCompat\Programs\Amcache.hve`.

Può contenere voci di file associate e non associate, percorsi e valori SHA1, ma la sua presenza costituisce una prova di inventario e non dimostra di per sé che un processo sia stato eseguito.<sup>[[13]](#references)[[44]](#references)</sup>

Per estrarre e analizzare **Amcache.hve**, usa lo strumento [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Questo comando analizza l'hive e scrive i risultati in formato CSV.<sup>[[44]](#references)</sup>

Ad esempio:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Tra i file CSV generati, `Amcache_Unassociated file entries` può essere utile quando si indagano file non associati a un programma riconosciuto.<sup>[[44]](#references)</sup>

### RecentFileCache

Nei sistemi Windows 7, `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` può contenere informazioni sui file binari rilevati di recente; disponibilità e significato dipendono dalla versione.

Puoi usare [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) per analizzare il file.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Attività pianificate

Le tracce delle attività pianificate possono trovarsi in `C:\Windows\System32\Tasks` per quelle moderne e in `C:\Windows\Tasks` con file `.job` per quelle legacy; esamina il formato di definizione dell'attività appropriato per il sistema operativo.<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Servizi

Il database del Service Control Manager si trova in `SYSTEM\CurrentControlSet\Services` (per un hive SYSTEM offline, esamina la chiave del control set corrispondente); contiene la configurazione di servizi e driver, come i percorsi degli eseguibili e i tipi di avvio.<sup>[[72]](#references)</sup>

### **Windows Store**

Le applicazioni di Windows Store installate possono essere registrate in `\ProgramData\Microsoft\Windows\AppRepository\`, incluso il database **`StateRepository-Machine.srd`**. Schema e percorsi variano a seconda della versione di Windows.<sup>[[71]](#references)</sup>

Il database può contenere identificatori di applicazioni, numeri di pacchetto e nomi visualizzati. Le lacune negli identificatori non dimostrano, da sole, che un'applicazione sia stata disinstallata; verifica anche lo stato dei pacchetti e del registro.

Le registrazioni dei pacchetti possono comparire anche in `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Microsoft documenta una sottochiave `Deprovisioned`, specifica di alcune versioni, per le app rimosse dal provisioning; non presumere che una sottochiave `Deleted` esista in tutte le build.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Eventi di Windows

A seconda del provider, gli eventi di Windows possono contenere:

- Che cosa è successo
- Un timestamp `TimeCreated`, da interpretare in base allo schema dell'evento e al contesto temporale dell'host
- Utenti coinvolti
- Host coinvolti (nome host, IP)
- Risorse consultate (file, cartelle, stampanti o servizi).<sup>[[49]](#references)</sup>

Prima di Windows Vista, i registri eventi usavano in genere il formato binario legacy in `C:\Windows\System32\config`; da Vista in poi si usa il formato Windows Event Log, normalmente in `C:\Windows\System32\winevt\Logs`, con file `.evtx` contenenti dati degli eventi rappresentati in XML.<sup>[[46]](#references)[[47]](#references)</sup>

Il registro SYSTEM memorizza la configurazione dei canali in **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, inclusi il percorso del file configurato e le impostazioni di conservazione.<sup>[[47]](#references)</sup>

Possono essere visualizzati con Visualizzatore eventi di Windows (**`eventvwr.msc`**) o con strumenti come [**Event Log Explorer**](https://eventlogxp.com) e [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Comprendere la registrazione degli eventi di sicurezza di Windows

In Vista e versioni successive, il canale Security viene generalmente archiviato in `C:\Windows\System32\winevt\Logs\Security.evtx`. Le dimensioni massime e i criteri di conservazione sono configurabili; con la registrazione circolare, i record più vecchi possono essere sovrascritti quando il file raggiunge il limite. Il canale può registrare eventi di autenticazione, disconnessione, privilegi, criteri di controllo e accesso agli oggetti quando è abilitato il controllo pertinente.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>ID evento principali per l'autenticazione utente:

- **ID evento 4624**: accesso all'account riuscito.<sup>[[50]](#references)</sup>
- **ID evento 4625**: accesso all'account non riuscito.<sup>[[51]](#references)</sup>
- **ID evento 4634**: una sessione di accesso è stata terminata.<sup>[[52]](#references)</sup>
- **ID evento 4647**: un utente ha avviato la disconnessione.<sup>[[53]](#references)</sup>
- **ID evento 4672**: a un nuovo accesso sono stati assegnati privilegi speciali; è un caso comune per gli account di sistema e amministratore, quindi non è di per sé una prova di attività dannosa.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Tipi di accesso comunemente registrati negli eventi 4624, 4625, 4634 e 4647:

- **Interattivo (2)**: accesso locale interattivo.
- **Rete (3)**: accesso a una risorsa condivisa.
- **Batch (4)**: accesso di un processo batch.
- **Servizio (5)**: accesso di un servizio.
- **Sblocco (7)**: sblocco di una workstation.
- **NetworkCleartext (8)**: accesso di rete che fornisce le credenziali in testo non crittografato al pacchetto di autenticazione.
- **NewCredentials (9)**: accesso che usa credenziali alternative fornite per le connessioni in uscita.
- **RemoteInteractive (10)**: accesso tramite Desktop remoto o Servizi terminal.
- **CachedInteractive (11)**: accesso interattivo che usa credenziali di dominio memorizzate nella cache.
- **CachedRemoteInteractive (12)**: accesso interattivo remoto con credenziali memorizzate nella cache.
- **CachedUnlock (13)**: sblocco che usa credenziali memorizzate nella cache.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Codici di stato e sottostato per l'evento 4625:

- **0xC0000064**: utente inesistente.
- **0xC000006A**: Nome utente corretto, ma password errata.
- **0xC0000234**: Account bloccato.
- **0xC0000072**: Account disabilitato.
- **0xC000006F**: Accesso al di fuori degli orari consentiti.
- **0xC0000070**: Violazione delle restrizioni della workstation.
- **0xC0000193**: Account scaduto.
- **0xC0000071**: Password scaduta.
- **0xC0000133**: La differenza tra l'ora del client e quella del server è eccessiva.
- **0xC0000224**: L'account deve cambiare password.
- **0xC0000225**: `STATUS_NOT_FOUND`; il codice da solo non identifica un bug di sistema né un attacco.
- **0xC000015B**: All'account non è concesso il tipo di accesso richiesto.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID evento 4616:

- **Modifica dell'ora**: L'ora di sistema è stata modificata. Molti eventi riflettono una normale correzione da parte del servizio ora; prima di considerarla una manomissione, correlare l'autore e l'origine dell'ora.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>ID evento 12, 13, 1074, 6005, 6006, 6008 e 6009:

- **Contesto di alimentazione e servizi**: L'evento 12 registra l'avvio del sistema operativo, il 13 ne registra l'arresto, il 1074 registra un arresto o riavvio pianificato, il 6008 indica un arresto imprevisto e il 6009 registra la versione di Windows all'avvio. Gli eventi 6005 e 6006 indicano rispettivamente l'avvio e l'arresto del servizio Registro eventi; non costituiscono di per sé una prova dell'avvio e dell'arresto del sistema operativo.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID evento 1102:

- **Eliminazione del registro**: L'evento 1102 registra che il registro di controllo di sicurezza è stato cancellato; indagare sull'autore e sugli eventi circostanti anziché presumere l'intento sulla base del solo evento.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>ID evento per il tracciamento dei dispositivi USB:

- **20001 / 20003**: eventi di installazione dei dispositivi `UserPnp`, utili per stabilire il primo utilizzo o l'attività di installazione.
- **10000 / 10100**: eventi `DriverFrameworks-UserMode` che possono accompagnare l'attività del dispositivo.
- **ID evento 112**: attività di `DeviceSetupManager/Admin` che può fornire indicazioni temporali relative all'inserimento.
- Il provider, il canale e il significato degli eventi variano in base alla versione di Windows; esaminare il nome del provider e il payload dell'evento prima di attribuirgli un significato.<sup>[[59]](#references)</sup>

Per esempi pratici sui tipi di accesso e sui relativi materiali di autenticazione, consultare [la guida dettagliata di Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[60]](#references)</sup>

I dettagli dell’evento, inclusi il tipo di accesso, lo stato, il sottostato, l’indirizzo di origine e i campi del processo, forniscono un contesto per l’ID evento 4625; un codice di stato o uno schema di errori ripetuti è un elemento utile all’indagine, non una conclusione.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Ripristino degli eventi di Windows

Poiché i registri eventi sono spesso circolari, i record sovrascritti dal logger potrebbero non essere recuperabili. Crea un’immagine forense o una copia di lavoro prima di interagire con un sistema attivo; usa un parser o uno strumento di carving convalidato, come **Bulk_extractor** , solo dopo aver verificato che la versione dello strumento supporti i dati `.evtx` di destinazione, e non scollegare un sistema in esecuzione al solo scopo di tentare di recuperare gli eventi.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identificare gli attacchi comuni tramite gli eventi di Windows

Per un riferimento pratico agli ID evento, consulta il link esistente [Red Team Recipe](https://redteamrecipe.com/event-codes/) e verifica gli esempi rispetto alla documentazione del provider riportata sopra.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Attacchi brute force

Correla i ripetuti errori con ID evento 4625 a un successivo accesso riuscito 4624, al tipo di accesso, allo stato, all’origine e al contesto dell’account; la sequenza è un indicatore da approfondire, non la prova di un attacco.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Modifica dell’ora

L’ID evento 4616 registra le modifiche all’ora di sistema, che possono complicare l’analisi della cronologia; confrontalo con le evidenze del servizio orario e dell’host.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Tracciamento dei dispositivi USB

Gli ID evento USB dipendono dal provider; correla `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 e `DeviceSetupManager/Admin` 112 con gli artefatti di SetupAPI e del registro.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Eventi di alimentazione del sistema

Usa 12/13/1074/6008/6009 per ricostruire l’avvio, l’arresto e il riavvio del sistema operativo e il contesto di un’interruzione imprevista dell’alimentazione; 6005/6006 indicano l’avvio e l’arresto del servizio Registro eventi.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Eliminazione dei registri

L’ID evento di sicurezza 1102 registra la cancellazione del registro di controllo Sicurezza e va correlato all’account e al processo responsabili.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Pulizia di Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Analisi dei processi comuni di Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Una prospettiva forense digitale sulle notifiche di Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Strumenti forensi di Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier e flussi di dati alternativi](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Servizio Copia Shadow del volume](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Operazioni di backup e ripristino del Registro di sistema con VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Chiavi del Registro di sistema per il backup e il ripristino](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Problema di prestazioni di Word nella posizione di salvataggio automatico](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Manuale per la risposta agli incidenti](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: formato di file binario Shell Link](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Analisi forense USB MTP: identificazione degli artefatti di esfiltrazione dei dati](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Voci del registro di installazione dei dispositivi SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID e tipi correlati](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Trovare e trasferire file di dati di Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Attivare la modalità cache di Exchange](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Viene sincronizzato solo un sottoinsieme di elementi](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Configurare i limiti di dimensione per i file di dati di Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Profili - Dove Thunderbird archivia i dati utente](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Impostazioni dell'account Thunderbird e directory mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Interfaccia IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Visualizzatore miniature](https://thumbsviewer.github.io)
- [33] [Visualizzatore Thumbcache](https://thumbcacheviewer.github.io)
- [34] [Hive del Registro di sistema](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Registro di sistema non sottoposto a backup in RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Ripristino del Registro di sistema di Windows](https://www.mitec.cz/wrr.html)
- [38] [Modificare il Registro di sistema da remoto](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Panoramica tecnica delle password](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Prove di Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Formato dei file di registro eventi](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Chiave del Registro eventi](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [Proprietà evento TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [Evento 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [Evento 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [Evento 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [Evento 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [Evento 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: valori NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [Evento 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [Risolvere i riavvii imprevisti usando i log eventi di sistema](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [Risolvere il problema dell'arresto in corso](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Analisi forense dei dispositivi di archiviazione USB per Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Tipi di accesso a Windows straordinari](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [Esplora log eventi](https://eventlogxp.com)
- [62] [Evento 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [Moderatore delle attività in background](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [Registro - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [Stampa rapida non stampa gli allegati PDF in Outlook Desktop](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [File del Registro di Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Visualizzatore Kernel PST](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Visualizzatore Kernel OST](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [Impedire che le app rimosse vengano reinstallate durante un aggiornamento](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT: risultati dei test di FTK e Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [Database dei servizi installati](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [Attività](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [Le attività pianificate non riescono con l'errore «Il servizio Utilità di pianificazione non è disponibile»](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Esplorare il database di Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322: formato dei messaggi Internet](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Gestire Recall per i client Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [79] [La finestra di Blocco note di Windows è davvero vuota?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [80] [Stato del Blocco note e WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [81] [Esplorazione degli artefatti di Windows: file del Blocco note](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [82] [Supporto Markdown in Blocco note di Windows](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
