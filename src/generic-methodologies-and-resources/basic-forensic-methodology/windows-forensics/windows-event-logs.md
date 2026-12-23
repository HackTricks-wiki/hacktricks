# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Analisi dei registri eventi di Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Percorsi e visualizzatori dei registri

A seconda del provider, gli eventi di Windows possono contenere:

- Che cosa è successo
- Un timestamp `TimeCreated`, da interpretare in base allo schema dell'evento e al contesto temporale dell'host
- Utenti coinvolti
- Host coinvolti (nome host, IP)
- Risorse a cui è stato effettuato l'accesso (file, cartelle, stampanti o servizi).<sup>[[6]](#references)</sup>

Prima di Windows Vista, i registri eventi usavano generalmente il formato binario legacy in `C:\Windows\System32\config`; da Vista in poi viene usato il formato Registro eventi di Windows, normalmente in `C:\Windows\System32\winevt\Logs`, con file `.evtx` contenenti dati degli eventi visualizzati in formato XML.<sup>[[3]](#references)[[4]](#references)</sup>

Il registro SYSTEM memorizza la configurazione dei canali in **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, inclusi il percorso del file configurato e le impostazioni di conservazione.<sup>[[4]](#references)</sup>

È possibile visualizzarli con Visualizzatore eventi di Windows (**`eventvwr.msc`**) o con strumenti come [**Event Log Explorer**](https://eventlogxp.com) e [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Comprendere la registrazione degli eventi di sicurezza di Windows

In Vista e versioni successive, il canale Security viene generalmente archiviato in `C:\Windows\System32\winevt\Logs\Security.evtx`. Le dimensioni massime e i criteri di conservazione sono configurabili; con la registrazione circolare, i record più vecchi possono essere sovrascritti quando il file raggiunge il limite. Il canale può registrare eventi di autenticazione, disconnessione, privilegi, criteri di controllo e accesso agli oggetti quando è abilitato il controllo pertinente.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>ID evento principali per l'autenticazione utente:

- **ID evento 4624**: accesso all'account riuscito.<sup>[[7]](#references)</sup>
- **ID evento 4625**: accesso all'account non riuscito.<sup>[[8]](#references)</sup>
- **ID evento 4634**: una sessione di accesso è stata terminata.<sup>[[9]](#references)</sup>
- **ID evento 4647**: un utente ha avviato la disconnessione.<sup>[[10]](#references)</sup>
- **ID evento 4672**: a un nuovo accesso sono stati assegnati privilegi speciali; ciò è comune per gli account di sistema e amministratore e non costituisce, di per sé, prova di attività dannosa.<sup>[[11]](#references)</sup>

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
- **CachedUnlock (13)**: Sblocco tramite credenziali memorizzate nella cache.<sup>[[7]](#references)[[8]](#references)</sup>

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
- **0xC000015B**: Il tipo di accesso richiesto non è concesso all'account.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>ID evento 4616:

- **Cambio dell’ora**: l’ora di sistema è stata modificata. Molti eventi riflettono correzioni di routine del servizio di sincronizzazione oraria; prima di considerarli manomissioni, correla l’autore e la fonte oraria.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>ID evento 12, 13, 1074, 6005, 6006, 6008 e 6009:

- **Contesto di alimentazione e servizi**: L'evento 12 registra l'avvio del sistema operativo, il 13 ne registra l'arresto, il 1074 registra un arresto o riavvio pianificato, il 6008 indica un arresto imprevisto e il 6009 registra la versione di Windows all'avvio. Gli eventi 6005 e 6006 indicano rispettivamente l’avvio e l’arresto del servizio Registro eventi; da soli non dimostrano l’avvio o l’arresto del sistema operativo.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>ID evento 1102:

- **Eliminazione del registro**: l’evento 1102 registra la cancellazione del registro di controllo di sicurezza; analizza l’autore e gli eventi circostanti, anziché presumere l’intento basandoti solo su questo evento.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>ID evento per il tracciamento dei dispositivi USB:

- **20001 / 20003**: eventi di installazione dei dispositivi `UserPnp`, utili per stabilire il primo utilizzo o l'attività di installazione.
- **10000 / 10100**: eventi `DriverFrameworks-UserMode` che possono accompagnare l'attività del dispositivo.
- **ID evento 112**: attività di `DeviceSetupManager/Admin` che può fornire indicazioni temporali relative all'inserimento.
- Il significato dei provider, dei canali e degli eventi varia a seconda della versione di Windows; esamina il nome del provider e il payload dell’evento prima di attribuirgli un significato.<sup>[[16]](#references)</sup>

Per esempi pratici sui tipi di accesso e sui relativi materiali di credenziali, consulta [la guida dettagliata di Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

I dettagli dell’evento, tra cui il tipo di accesso, lo stato, il sottostato, l’indirizzo di origine e i campi del processo, forniscono contesto per l’ID evento 4625; un codice di stato o uno schema di errori ripetuti è una pista investigativa, non una conclusione.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Ripristino degli eventi di Windows

Poiché i registri eventi sono spesso circolari, i record sovrascritti dal logger potrebbero non essere recuperabili. Crea un’immagine forense o una copia di lavoro prima di interagire con un sistema attivo; usa un parser o un carver convalidato, come **Bulk_extractor** , solo dopo aver verificato che la versione dello strumento supporti i dati `.evtx` di destinazione, e non scollegare un sistema in funzione solo per tentare di recuperare gli eventi.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Identificare gli attacchi comuni tramite gli eventi di Windows

Per un riferimento pratico agli ID evento, consulta il link esistente [Red Team Recipe](https://redteamrecipe.com/event-codes/) e verifica gli esempi rispetto alla documentazione del provider riportata sopra.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Attacchi brute force

Correla gli errori ripetuti dell’ID evento 4625 con un successivo accesso riuscito 4624, il tipo di accesso, lo stato, la fonte e il contesto dell’account; questa sequenza è un indicatore da approfondire, non una prova di attacco.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Modifica dell’ora

L’ID evento 4616 registra le modifiche all’ora di sistema, che possono complicare l’analisi della cronologia; confrontalo con le evidenze del servizio orario e dell’host.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Tracciamento dei dispositivi USB

Gli ID evento USB sono specifici del provider; correla `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 e `DeviceSetupManager/Admin` 112 con [SetupAPI](README.md#setupapi) e [artefatti del registro](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Eventi di alimentazione del sistema

Usa 12/13/1074/6008/6009 per il contesto di avvio, arresto e riavvio del sistema operativo e di interruzione imprevista dell'alimentazione; 6005/6006 indicano rispettivamente l'avvio e l'arresto del servizio Registro eventi.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Eliminazione dei registri

L'ID evento di sicurezza 1102 registra che il registro di controllo di sicurezza è stato cancellato e va correlato all'account e al processo responsabili.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Artefatti Windows correlati

Per le evidenze relative a file system, applicazioni e registro, consulta il [catalogo degli artefatti Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Strumenti forensi di Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [Voci del registro di installazione dei dispositivi SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Formato dei file del registro eventi](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Chiave del registro Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Proprietà evento TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Evento 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Evento 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Evento 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Evento 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Evento 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: valori NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Evento 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Risoluzione dei riavvii imprevisti tramite i registri eventi di sistema](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Risoluzione dei problemi di arresto in corso](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Analisi forense dei dispositivi di archiviazione USB per Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [I tipi di accesso a Windows spiegati](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Esplora registro eventi](https://eventlogxp.com)
- [19] [Evento 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
