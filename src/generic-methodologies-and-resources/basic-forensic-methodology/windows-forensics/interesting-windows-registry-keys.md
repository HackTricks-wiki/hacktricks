# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Clés de Registre Windows intéressantes

{{#include ../../../banners/hacktricks-training.md}}

Gli hive del Registro di Windows sono uno dei modi più rapidi per passare da _che cosa è successo?_ a _quale utente, quando e da dove?_. Per l’analisi in tempo reale, preferisci `CurrentControlSet`; per l’analisi offline degli hive, determina prima quale `ControlSet00x` era attivo, invece di specificare direttamente `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Version de Windows et informations sur le propriétaire

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion` : édition et build de Windows, heure d’installation, propriétaire enregistré, nom du produit et autres métadonnées de build.
- `SYSTEM\Select` : associe `Current`, `Default` et `LastKnownGood` aux valeurs réelles de `ControlSet00x` utilisées par le système.

### <span class="translation-source-anchor" id="computer-name"></span>Nom de l’ordinateur

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName` : nom d’hôte actuel.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Paramètres de fuseau horaire

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation` : fuseau horaire configuré et valeurs liées à l’heure d’été.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Suivi des heures d’accès

- `SYSTEM\CurrentControlSet\Control\FileSystem` : `NtfsDisableLastAccessUpdate` indique si les horodatages de dernier accès NTFS sont mis à jour.
- Pour l’activer, utilisez : `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Détails de l’arrêt

- `SYSTEM\CurrentControlSet\Control\Windows` : heure du dernier arrêt.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display` : les systèmes plus anciens peuvent également exposer des compteurs d’arrêt.

### <span class="translation-source-anchor" id="network-configuration"></span>Configuration réseau

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}` : adresses IP des interfaces, baux DHCP, passerelle et données DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}` : nom/SSID du profil réseau, ainsi que les dates de première et de dernière connexion.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` et `...\Unmanaged\{GUID}` : données de corrélation du profil, telles que l’adresse MAC de la passerelle et le suffixe DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares` : dossiers partagés locaux publiés par l’hôte.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Historique des accès à distance et des partages réseau

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default` : liste MRU des connexions RDP sortantes (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: cronologia RDP in uscita per host. Le sottochiavi contengono spesso `UsernameHint`, e l'ora di `LastWrite` della chiave è un utile punto di riferimento.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2` : lecteurs réseau mappés, partages UNC et points de montage de supports amovibles associés à un utilisateur donné.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Programmi ad avvio automatico e persistenza pianificata

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` e `...\Tasks\{GUID}`: metadati delle attività pianificate. Se qui esiste un'attività ma manca il valore `SD` da `Tree\<TaskName>`, sospetta una manomissione nascosta delle attività in stile Tarrask e correla il dato con `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Ricerche, percorsi digitati e MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: termini di ricerca di Esplora file.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: percorsi digitati manualmente in Esplora file.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: gli ultimi 26 comandi `Win + R`. `MRUList` ne conserva l'ordine.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: documenti e cartelle aperti di recente.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: file recenti di Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Tracciamento dell'attività utente

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: cronologia delle esecuzioni avviate tramite interfaccia grafica. I nomi dei valori sono codificati con ROT13 e i dati binari includono i contatori di esecuzione e l'ora dell'ultima esecuzione.<sup>[[1]](#references)</sup>
- Considera `UserAssist` un elemento di prova a supporto significativo, non una conclusione definitiva: tiene traccia principalmente delle app o dei file `.lnk` avviati tramite Esplora file e può non rilevare le esecuzioni da riga di comando o tramite servizi. In Windows 10 e versioni successive, alcune voci non indicano necessariamente che il processo sia stato effettivamente eseguito.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` e `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: tracce di esecuzione delle versioni moderne di Windows 10/11, con attribuzione al SID e ora dell'ultima esecuzione. Sono particolarmente utili per i file binari eseguiti localmente, ma le voci meno recenti possono essere eliminate rapidamente e le esecuzioni da condivisioni di rete o supporti rimovibili sono meno attendibili.
- Per ulteriori artefatti di esecuzione, come Prefetch, Amcache, ShimCache e SRUM, consulta la [panoramica principale sull'analisi forense di Windows](./#programs-executed).

### <span class="translation-source-anchor" id="shellbags"></span>Shellbag

- Gli Shellbag sono archiviati sia in `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` sia in `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Le voci di `NTUSER.DAT` sono particolarmente utili per la navigazione in percorsi UNC/di rete, mentre in Windows Vista e versioni successive gli Shellbag delle cartelle locali o rimovibili sono comunemente archiviati in `UsrClass.dat`.
- Possono mostrare l'esistenza di una cartella, l'accesso ai suoi contenuti e le preferenze di visualizzazione anche dopo che la cartella è stata eliminata. L'accesso ai file di archivio tramite Esplora file o strumenti simili può lasciare tracce negli Shellbag.<sup>[[1]](#references)</sup>
- Non tutti gli Shellbag dimostrano che l'accesso alla cartella sia riuscito: verifica anche LNK, Jump List, timestamp o mappature dei volumi.
- Usa **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** o **SBECmd** per analizzarli.

### <span class="translation-source-anchor" id="usb-information"></span>Informazioni sui dispositivi USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: inventario principale dei dispositivi di archiviazione di massa USB (produttore, prodotto, revisione, numero di serie/istanza del dispositivo).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: inventario più ampio dei dispositivi USB, inclusi quelli non di archiviazione.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: nelle versioni recenti di Windows 10/11 è un punto di grande interesse per i timestamp del ciclo di vita dei singoli dispositivi, come installazione, prima installazione, ultimo collegamento e ultima rimozione.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: associa i volumi e gli identificatori dei dispositivi alle lettere di unità / ai GUID dei volumi. Potrebbe rimanere solo l’ultima associazione per una determinata lettera di unità.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: utile per risalire ai numeri di serie dei volumi e ai metadati dei supporti precedenti.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: cronologia specifica dell’utente relativa alle interazioni con lettere di unità e condivisioni.<sup>[[2]](#references)</sup>
- Gli smartphone e i tablet moderni collegati tramite MTP/PTP potrebbero **non** comparire in `USBSTOR`. Controllare anche `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` e `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Per associare un dispositivo a un utente, partire dagli identificatori del dispositivo o del volume e consultare artefatti specifici dell’utente, come shellbag, file LNK, Jump List, `RecentDocs` e `MountPoints2`.<sup>[[2]](#references)</sup>

Per correlare i dati con i record di log specifici del provider, vedere [Eventi di tracciamento dei dispositivi USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Promemoria di analisi forense del Registro di Windows 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Analisi forense dei dispositivi USB in Windows 10 e 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
