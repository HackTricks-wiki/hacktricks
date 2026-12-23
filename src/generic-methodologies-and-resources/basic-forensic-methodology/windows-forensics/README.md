# <span class="translation-source-anchor" id="windows-artifacts"></span>Windows-Artefakte

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Nach Beweisart auswählen

Für EVTX-Dateien und die Interpretation von Ereignis-IDs verwenden Sie [Windows-Ereignisprotokollanalyse](windows-event-logs.md#log-locations-and-viewers). Wählen Sie für andere Windows-Artefakte unten eine Artefaktfamilie aus.

| Beweis oder Aufgabe | Hier starten |
| --- | --- |
| Benachrichtigungen, Timeline, Recall oder Notepad-Zustand | [Artefakte von Anwendungsaktivitäten](#generic-windows-artifacts) |
| Gelöschte Dateien, Schattenkopien oder Office-Wiederherstellung | [Dateisicherungen](#file-backups) |
| Zuletzt verwendete Dokumente und Jump Lists | [Shell-Elemente](#shell-items) |
| Verlauf von Wechseldatenträgern | [USB-Artefakte und SetupAPI](#use-of-windows-usbs) |
| E-Mail-Speicher und Anhänge | [E-Mail-Artefakte](#emails) |
| Miniaturbilddatenbanken | [Bildminiaturen](#image-thumbnails) |
| Analyse von Registrierungs-Hives | [Hive-Speicherorte, Tools und Zeitstempel](#windows-registry-information) |
| Ausführung und Anwendungsinventar | [Ausgeführte Programme](#programs-executed) |

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Allgemeine Windows-Artefakte

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Windows-10-Benachrichtigungen

Die benutzerspezifische Benachrichtigungsdatenbank befindet sich unter `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (zum Beispiel `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Frühe Versionen von Windows 10 verwendeten `appdb.dat`; mit dem Anniversary Update (1607) wurde `wpndatabase.db` eingeführt. Die SQLite-Datenbank enthält eine Tabelle `Notification` mit Benachrichtigungsdaten und Zeitangaben. Welche Daten verfügbar sind und wie lange sie gespeichert bleiben, hängt jedoch von der Version und den Bereinigungsrichtlinien ab.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Zeitachse

Die Windows-Zeitachse ist eine Funktion für den Aktivitätsverlauf, die Datensätze zu unterstützten Anwendungen, Dokumenten und anderen Benutzeraktivitäten enthalten kann. Ihr Umfang hängt von der Anwendung und der Windows-Version ab.<sup>[[4]](#references)</sup>

Die Datenbank befindet sich unter `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Sie lässt sich mit SQLite öffnen oder mit [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd) analysieren. Die Ausgabe kann anschließend mit [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md) geprüft werden.<sup>[[4]](#references)[[5]](#references)</sup>

### Windows-Recall-Snapshots (Copilot+-PCs)

Recall ist auf unterstützten Windows-11-Copilot+-PCs optional. In aktuellen Builds werden Snapshots und ihr Index mit Schlüsseln verschlüsselt, die an Windows Hello und eine VBS-Enklave gebunden sind. Behandle eine Offline-Kopie des Speichers nicht als SQLite-Datenbank im Klartext; die Vorschau von 2024 und das veröffentlichte Design unterscheiden sich hinsichtlich ihrer Zugriffseigenschaften.<sup>[[60]](#references)</sup>

Bei einer **aktiven, eingeschalteten Recall-Sitzung** stellt der Renderingprozess `AIXHost.exe` desselben Benutzers eine andere Zugriffsmöglichkeit dar. Der Proof of Concept TotalRecall Reloaded injiziert eine DLL in diesen Prozess und ruft dessen Recall-COM-Schnittstellen auf. Für die Extraktion des gesamten Verlaufs muss sich der Benutzer weiterhin mit Windows Hello authentifizieren; es handelt sich weder um eine Offline-Entschlüsselung noch um eine Umgehung von Hello. Der Forscher dokumentierte das Tool unter Windows 11 ARM64. Überprüfe daher die Kompatibilität mit dem Ziel-Build, bevor du dich darauf verlässt.<sup>[[61]](#references)[[60]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

`--preauth` verwendet `GetRecentCaptureThumbnail`, um ohne Hello eine große Darstellung der letzten Aufnahme anzufordern. Nach der Autorisierung kann `--wait` Screenshots, OCR-Text und Metadaten zu jeder Aufnahme extrahieren, darunter Angaben zu Anwendung und Fensterkontext. Die Ausgabe wird in einem Verzeichnis mit Zeitstempel namens `extraction_*` gespeichert. Dies sind Build-abhängige Ergebnisse des Proof of Concept und keine Garantie dafür, dass Recall aktiviert ist oder jeder Bildschirm erfasst wurde.<sup>[[61]](#references)</sup>

### <span class="translation-source-anchor" id="windows-11-notepad-session-state-unsaved-text"></span>Sitzungszustand des Windows-11-Editors (ungespeicherter Text)

In Windows-11-Builds, in denen die Wiederherstellung von Registerkarten und Sitzungen aktiviert ist, speichert der vorinstallierte Editor den benutzerspezifischen Zustand unter `%LOCALAPPDATA%\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\`. `TabState\{GUID}.bin` kann Text aus einer ungespeicherten Registerkarte oder ungespeicherte Änderungen an einer dateigebundenen Registerkarte enthalten, selbst wenn dieser Text in der gespeicherten Datei fehlt. `WindowState` gibt die Reihenfolge der geöffneten Registerkarten und die aktive Registerkarte an. Dadurch sind die Statusdateien nach dem Zugriff eine nützliche Quelle für Notizen aus dem Scratchpad, Skripte und versehentlich eingefügte Geheimnisse; es ist nicht dasselbe wie die frühere [Extraktion von Notepad-Speicherdumps](../memory-dump-analysis/volatility-cheatsheet.md#get-notepad-text).<sup>[[62]](#references)</sup>

Kopiere die **gesamten** Verzeichnisse `TabState` und `WindowState`, bevor du Notepad öffnest, schließt oder bearbeitest: Durch diese Aktionen können nicht gespeicherte Bearbeitungsabschnitte geschrieben oder entfernt werden.<sup>[[62]](#references)</sup> Analysiere die Kopien anschließend offline mit [WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library), das CSV-Dateien für Tab- und Fensterstatus sowie, in seiner nicht-minimalen Version Visualisierungen der Bearbeitungsabschnitte erstellt.<sup>[[63]](#references)</sup> Untersuche sowohl den wiederhergestellten Tab-Inhalt als auch die Bearbeitungsabschnitte: Gelöschter Text kann in Letzteren erhalten bleiben, während der aktuelle Tab harmlos wirkt.<sup>[[62]](#references)</sup>

```powershell
WindowsNotepadParser.exe -t D:\evidence\TabState -w D:\evidence\WindowState -o D:\results
```

Prüfen Sie die **App-Version und Einstellungen** von Editor, bevor Sie das Fehlen interpretieren: Die Speicherung des Sitzungszustands kann deaktiviert sein.<sup>[[62]](#references)</sup> In Markdown-formatierten Tabs wird der aktuelle Inhalt ohne die früheren ungespeicherten Abschnitte pro Tastendruck gespeichert, sodass die Bearbeitung nicht wiedergegeben werden kann.<sup>[[65]](#references)</sup> Untersuchungen zu Notepad 11.2508.38.0 ergaben außerdem, dass Tabs mit gespeicherten Dateien die früheren Felder `file_content`, Hash und Zeitpunkt der letzten Speicherung nicht mehr offenlegen; gehen Sie nicht davon aus, dass jede Version die vollständige gespeicherte Datei enthält.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (Alternative Datenströme)

Dateien, die außerhalb der lokalen Vertrauensgrenze heruntergeladen wurden, können den **alternativen Datenstrom `Zone.Identifier`** enthalten, der Zoneninformationen speichert und Ursprungsmetadaten wie eine URL enthalten kann. Ob er vorhanden ist und welche Felder er enthält, hängt vom Erzeuger und den Systemrichtlinien ab.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Dateisicherungen**

### <span class="translation-source-anchor" id="recycle-bin"></span>Papierkorb

Unter Vista und höher befindet sich der **Papierkorb** im Stammverzeichnis des Laufwerks im Ordner **`$Recycle.bin`** (zum Beispiel `C:\$Recycle.bin`).\
Wenn eine Datei in diesem Ordner gelöscht wird, werden zwei bestimmte Dateien erstellt:

- `$I{id}`: Dateiinformationen, einschließlich Löschzeitpunkt und ursprünglichem Pfad
- `$R{id}`: Dateiinhalt

![Dateisicherungen – Papierkorb: $R{id}: Dateiinhalt](<../../../images/image (1029).png>)

Mit diesen Dateien können Sie [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) verwenden, um den ursprünglichen Pfad und den Löschzeitpunkt auszulesen (verwenden Sie die zur Windows-Version des Zielsystems passende Version).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Dateisicherungen – Papierkorb: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Volumeschattenkopien

Der Volumeschattenkopie-Dienst (VSS) kann zeitpunktbezogene Schattenkopien von Volumes erstellen, während Dateien verwendet werden; eine Schattenkopie ist kein Ersatz für ein forensisches Abbild.<sup>[[8]](#references)</sup>

Die Metadaten der Kopie befinden sich normalerweise unter `\System Volume Information` im Stammverzeichnis des Volumes; die Bezeichner unterscheiden sich je nach System:

![Papierkorb – Volumeschattenkopien: Diese Sicherungen befinden sich normalerweise im Ordner „System Volume Information“ im Stammverzeichnis des Dateisystems; ihre Namen bestehen aus UIDs, die in der ... angezeigt werden](<../../../images/image (94).png>)

Nach dem Einbinden eines Abbilds mit einem geeigneten forensischen Einbindungswerkzeug kann [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) verfügbare VSS-Snapshots auflisten und Dateien daraus durchsuchen oder kopieren.<sup>[[9]](#references)</sup>

![Papierkorb – Volumeschattenkopien: Nach dem Einbinden des forensischen Abbilds mit ArsenalImageMounter kann das Tool ShadowCopyView verwendet werden, um eine Schattenkopie zu untersuchen und sogar Dateien daraus zu extrahieren ...](<../../../images/image (576).png>)

Die Konfiguration des VSS-Registrierungsschreibers umfasst `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, womit Dateien und Schlüssel festgelegt werden können, die von der Sicherung ausgeschlossen sind:<sup>[[10]](#references)[[11]](#references)</sup>

![Papierkorb – Volumeschattenkopien: Der Registrierungseintrag HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore enthält die Dateien und Schlüssel, die nicht gesichert werden sollen](<../../../images/image (254).png>)

Der Schlüssel `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` enthält ebenfalls die Konfiguration des VSS-Dienstes.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Automatisch gespeicherte Office-Dateien

Die Speicherorte für AutoWiederherstellen variieren je nach Office-Anwendung, Version und Konfiguration. Für Word dokumentiert Microsoft `%APPDATA%\Microsoft\Word` als Standardspeicherort; prüfen Sie in den Anwendungseinstellungen den aktuell verwendeten Pfad.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Shell-Elemente

Ein Shell-Element enthält Informationen darüber, wie auf eine andere Datei zugegriffen wird.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Zuletzt verwendete Dokumente (LNK)

Windows erstellt häufig Verknüpfungen zu zuletzt verwendeten Elementen, wenn ein Benutzer ein Element öffnet oder anderweitig darauf zugreift:

- Win7–Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

Beim Zugriff auf einen Ordner können auch Verknüpfungen zu diesem Ordner und zugehörigen übergeordneten Ordnern erstellt werden.

Diese Verknüpfungsdateien können den Zieltyp, die MAC-Zeitstempel des Ziels, Volumeinformationen und den Zielpfad enthalten. Diese Metadaten können dabei helfen, ein entferntes Ziel zu identifizieren; das Artefakt ist jedoch für sich genommen kein Beweis dafür, dass ein bestimmter Benutzer das Ziel geöffnet hat.<sup>[[13]](#references)[[14]](#references)</sup>

Die eigenen Dateisystemzeitstempel der LNK-Datei und die darin eingebetteten Zeitstempel des Ziels sind voneinander verschieden. Interpretieren Sie die Erstellung einer Verknüpfung nicht ohne weitere bestätigende Artefakte als erste Nutzung und ihre Änderung nicht als letzte Nutzung; das Format speichert die Zeitstempel des Ziels getrennt von den Zeitstempeln der Verknüpfungsdatei.<sup>[[13]](#references)[[14]](#references)</sup>

Die vorhandene Verknüpfung [**LinkParser**](http://4discovery.com/our-tools/) bleibt als historische Option erhalten, ihre Dokumentation war während der Prüfung jedoch nicht verfügbar. Für einen dokumentierten Befehlszeilenparser verwenden Sie [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Diese Tools geben üblicherweise zwei Gruppen von Zeitstempeln aus:

- **Zeitstempel des Ziels:**
  1. DateiÄnderungsdatum
  2. Dateizugriffsdatum
  3. Dateierstellungsdatum
- **Zeitstempel der Verknüpfungsdatei:**
  1. LinkÄnderungsdatum
  2. Datum des Linkzugriffs
  3. LinkCreationDate.

Der erste Satz bezieht sich auf das Ziel, der zweite auf die LNK-Datei selbst. Interpretieren Sie beide anhand der Parser-Dokumentation und des Dateisystemkontexts.<sup>[[14]](#references)[[15]](#references)</sup>

Dieselben Informationen erhalten Sie, wenn Sie das Windows-CLI-Tool ausführen: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

In diesem Fall werden die Informationen in einer CSV-Datei gespeichert.

### <span class="translation-source-anchor" id="jumplists"></span>Sprunglisten

Sprunglisten (Jump Lists) sind anwendungsspezifische Listen mit zuletzt verwendeten oder aufgabenbezogenen Elementen und können automatisch oder benutzerdefiniert sein.<sup>[[13]](#references)</sup>

Automatische Sprunglisten werden unter `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` gespeichert und verwenden Namen wie `{id}.automaticDestinations-ms`, wobei die ID die Anwendung kennzeichnet.

Benutzerdefinierte Sprunglisten werden unter `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\` gespeichert; die Anwendung legt fest, welche Aufgaben- oder Elementeinträge sie erstellt.

Die Erstellungs- und Änderungszeiten des Dateisystems beziehen sich auf die Sprunglistendatei, nicht automatisch auf den ersten und letzten Zugriff auf jedes darin aufgeführte Ziel. Gleichen Sie die analysierten Einträge mit den Zeitstempeln der Datei und anderen Artefakten ab.<sup>[[13]](#references)</sup>

Sie können die Sprunglisten mit [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md) untersuchen.<sup>[[5]](#references)</sup>

![Zuletzt verwendete Dokumente (LNK) – Sprunglisten: Sie können die Sprunglisten mit JumplistExplorer untersuchen](<../../../images/image (168).png>)

(_Beachten Sie, dass sich die von JumplistExplorer angegebenen Zeitstempel auf die Sprunglistendatei selbst beziehen_)

### Shellbags

[**Folgen Sie diesem Link, um zu erfahren, was Shellbags sind.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Verwendung von USB-Geräten unter Windows

Die Verwendung von USB-Geräten lässt sich manchmal anhand von Artefakten bestätigen, die beim Zugriff auf Dateien auf Wechseldatenträgern erstellt werden, darunter:

- Windows-Ordner „Zuletzt verwendet“
- Microsoft Office-Ordner „Zuletzt verwendet“
- Sprunglisten

Tools wie [**USBDetective**](https://usbdetective.com) setzen diese Artefakte mit Datensätzen zu USB-Geräten in Beziehung. Welche Artefakte verfügbar sind, hängt jedoch von der Windows-Version und der Anwendung ab.<sup>[[18]](#references)</sup>

Bei Tests zu MTP-Workflows unter Windows XP und Windows 7 zeigten einige LNK-Dateien auf einen `WPDNSE`-Ordner statt auf den ursprünglichen Pfad.<sup>[[16]](#references)</sup>

![Shellbags – Verwendung von USB-Geräten unter Windows: Beachten Sie, dass einige LNK-Dateien auf den WPDNSE-Ordner statt auf den ursprünglichen Pfad verweisen](<../../../images/image (218).png>)

In dieser Studie wurden Kopien unter `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}` beobachtet. Bei den Tests blieben die temporären Inhalte nach einem Neustart nicht erhalten, und die GUID ließ sich mit Shellbag-Daten in Beziehung setzen. Betrachten Sie dies als ein vom Betriebssystem, Gerät und der Anwendung abhängiges Verhalten und nicht als allgemeingültige Regel.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Registrierungsinformationen

[Auf dieser Seite erfährst du,](interesting-windows-registry-keys.md#usb-information) welche Registrierungsschlüssel interessante Informationen zu angeschlossenen USB-Geräten enthalten.

### setupapi

Unter Vista und höher findest du in `C:\Windows\inf\setupapi.dev.log` Informationen zu Geräteinstallationen. Abschnittsüberschriften enthalten Zeitstempel für `Section start`; sie dokumentieren die Setupverarbeitung und sollten mit anderen Hinweisen auf eine Verbindung abgeglichen werden, statt als exakter Zeitpunkt des physischen Anschließens behandelt zu werden.<sup>[[17]](#references)</sup>

![Registrierungsinformationen – setupapi: Prüfe die Datei C: Windows inf setupapi.dev.log auf Zeitstempel dazu, wann die USB-Verbindung hergestellt wurde (suche nach Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

[**USBDetective**](https://usbdetective.com) kann verwendet werden, um Informationen zu USB-Geräten abzurufen, die mit einem Abbild verbunden waren.<sup>[[18]](#references)</sup>

![setupapi – USB Detective: USBDetective kann verwendet werden, um Informationen zu USB-Geräten abzurufen, die mit einem Abbild verbunden waren](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Plug-and-Play-Bereinigung

Die geplante Aufgabe namens `Plug and Play Cleanup` entfernt veraltete Treiberversionen. Eine von Adam Harrison dokumentierte Aufgabendefinition für Windows 10 betrifft außerdem Treiber, die 30 Tage lang inaktiv waren. Daher können Hinweise auf Treiber für Wechseldatenträger bereinigt werden. Prüfe die lokale Aufgabendefinition und den Windows-Build, bevor du dieses Verhalten verallgemeinerst.<sup>[[1]](#references)</sup>

Die Aufgabe befindet sich unter folgendem Pfad: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![XML-Definition der geplanten Windows-Aufgabe „Plug and Play Cleanup“](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Wichtige Komponenten und Einstellungen der Aufgabe:**

- **pnpclean.dll**: Diese DLL ist für den eigentlichen Bereinigungsvorgang verantwortlich.
- **UseUnifiedSchedulingEngine**: Auf `TRUE` gesetzt; dies weist auf die Verwendung des allgemeinen Aufgabenplanungsmoduls hin.
- **Wartungseinstellungen**:
  - **Period ('P1M')**: Weist die Aufgabenplanung an, die Bereinigungsaufgabe während der regulären automatischen Wartung monatlich zu starten.
  - **Deadline ('P2M')**: Weist die Aufgabenplanung an, die Aufgabe während der automatischen Notfallwartung auszuführen, falls sie zwei aufeinanderfolgende Monate lang fehlschlägt.

Diese Konfiguration plant die regelmäßige Wartung und erneute Versuche nach aufeinanderfolgenden Fehlern; die genaue XML-Definition und das Verhalten hängen von der Version ab.<sup>[[1]](#references)</sup>

**Weitere Informationen findest du unter:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>E-Mail-Adressen

E-Mails enthalten **2 interessante Bestandteile: die Kopfzeilen und den Inhalt** der E-Mail. In den **Kopfzeilen** findest du Informationen wie:

- **Wer** die E-Mails gesendet hat (E-Mail-Adresse, IP-Adresse und Mailserver, über die die E-Mail weitergeleitet wurde)
- **Wann** wurde die E-Mail gesendet

Außerdem können die Header `References` und `In-Reply-To` Nachrichten-IDs enthalten, die dazu dienen, Antworten einer Unterhaltung zuzuordnen.<sup>[[59]](#references)</sup>

![Plug-and-Play-Bereinigung – E-Mails: Wann wurde die E-Mail gesendet](<../../../images/image (593).png>)

### Windows-Mail-App

Diese Anwendung speichert E-Mail-Inhalte in zusätzlichen Text- oder HTML-Dateien unter Pfaden wie `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`; die genaue nummerierte Ordner- und Dateistruktur kann je nach Artefakt variieren.<sup>[[58]](#references)</sup>

Die **Metadaten** der E-Mails und die **Kontakte** befinden sich in der **ESE-Datenbank** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[58]](#references)</sup>

`store.vol` verwendet das Format Extensible Storage Engine (ESE). Arbeiten Sie mit einer Kopie und verwenden Sie einen ESE-Parser wie [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html); wenn ein Tool die Endung `.edb` erfordert, benennen Sie nur die Kopie um, und überprüfen Sie das Tabellenschema, bevor Sie sich auf eine `Message`-Tabelle verlassen.<sup>[[19]](#references)[[58]](#references)</sup>

### Microsoft Outlook

Bei der Untersuchung von Outlook-MAPI-Eigenschaften gehören zu den kanonischen Eigenschaften:

- `PidTagClientSubmitTime`: der UTC-Zeitpunkt, zu dem der Client die Nachricht übermittelt hat.
- `PidTagConversationIndex`: die relative Position der Nachricht in einem Unterhaltungsverlauf.
- `PidTagEntryId`: eine Kennung für das Nachrichtenobjekt.
- `PidTagMessageFlags`: Statusflags wie übermittelt, gelesen, ungelesen oder mit Anhängen.
- `PidTagLastVerbExecuted`: der letzte für die Nachricht protokollierte Vorgang, etwa Öffnen, Antworten oder Weiterleiten.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Die Speicherorte von Outlook-Datendateien variieren je nach Version und Kontotyp. Microsoft dokumentiert die folgenden üblichen Speicherorte für PST-/OST-Dateien:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Der Registrierungspfad `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` kann das Outlook-Profil und die zugehörige Konfiguration der Datendatei angeben.

PST-Dateien können Nachrichten, Kontakte, Kalenderdaten und andere Outlook-Elemente enthalten. Sie können eine Kopie mit [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html) untersuchen.<sup>[[25]](#references)[[50]](#references)</sup>

![Windows-Mail-App – Microsoft Outlook: Mit dem Tool Kernel PST Viewer können Sie die PST-Datei öffnen](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Microsoft Outlook-OST-Dateien

Eine **OST-Datei** ist ein lokaler Cache für Exchange- oder Microsoft-365-Konten; der Exchange-Cache-Modus gilt nicht für POP- oder IMAP-Konten. Der Offlinezeitraum lässt sich konfigurieren und beträgt standardmäßig häufig 12 Monate; die Größenbeschränkungen für PST-/OST-Dateien sind davon getrennte, ebenfalls konfigurierbare Einstellungen. Zum Anzeigen einer OST-Datei kann der [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html) verwendet werden.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[51]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Anhänge abrufen

Verlorene Anhänge lassen sich möglicherweise wiederherstellen aus:

- Für ältere Outlook-/IE-Konfigurationen: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Für neuere Outlook-/IE11-Konfigurationen: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[48]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Thunderbird-MBOX-Dateien

**Thunderbird** speichert Profildaten unter `%APPDATA%\Thunderbird\Profiles`; E-Mail-Ordner verwenden häufig MBOX-Dateien ohne Dateiendung in kontospezifischen Verzeichnissen wie `Mail` oder `ImapMail`.<sup>[[29]](#references)[[30]](#references)</sup>

## <span class="translation-source-anchor" id="image-thumbnails"></span>Miniaturansichten von Bildern

- **Windows XP**: Vorschauen von Miniaturansichten wurden üblicherweise in `thumbs.db`-Dateien pro Ordner gespeichert.
- **Netzwerkordner**: Für einen UNC-Ordner kann weiterhin eine `thumbs.db`-Datei erstellt werden, wenn das entsprechende Verhalten für Miniaturansichten aktiviert ist. Gehen Sie nicht davon aus, dass sie von jeder Windows-Version oder -Richtlinie erstellt wird.
- **Windows Vista und neuer**: Der Systemcache für Miniaturansichten befindet sich zentral unter `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer` und enthält Dateien wie **thumbcache_xxx.db**. [**Thumbsviewer**](https://thumbsviewer.github.io) kann ältere `Thumbs.db`-Dateien auslesen, während [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) moderne Datenbanken für Miniaturansichten auslesen kann.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

## <span class="translation-source-anchor" id="windows-registry-information"></span>Informationen zur Windows-Registrierung

Die Windows-Registrierung, in der System- und Benutzerkonfigurationsdaten gespeichert werden, befindet sich in Hive-Dateien unter:

- `%WINDIR%\System32\Config` für die Computer-Hives, die verschiedenen Unterschlüsseln von `HKEY_LOCAL_MACHINE` zugrunde liegen.
- `%USERPROFILE%\NTUSER.DAT` für den Hive `HKEY_CURRENT_USER` eines Benutzers.
- Einige ältere Windows-Installationen enthalten Kopien unter `%WINDIR%\System32\Config\RegBack\`; Windows 10, Version 1803 und höher, füllt dieses Verzeichnis nicht automatisch, sofern keine regelmäßige Sicherung aktiviert ist.<sup>[[34]](#references)[[35]](#references)</sup>
- Daten zur Shell und Klassenregistrierung pro Benutzer werden unter modernen Windows-Versionen häufig auch in `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat` gespeichert.<sup>[[34]](#references)[[49]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Werkzeuge

Einige Tools eignen sich zur Analyse von Registrierungs-Hives. Prüfen Sie vor der Verwendung, welche Hive-Formate und Versionen das jeweilige Tool unterstützt:

- **Registrierungs-Editor**: Er ist in Windows enthalten. Über die grafische Benutzeroberfläche können Sie die Windows-Registrierung der aktuellen Sitzung durchsuchen.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Damit können Sie eine Registrierungsdatei laden und über eine grafische Benutzeroberfläche durchsuchen. Außerdem enthält das Tool Lesezeichen, die auf Schlüssel mit interessanten Informationen hinweisen.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Auch dieses Tool verfügt über eine grafische Benutzeroberfläche zum Durchsuchen der geladenen Registrierung und enthält Plugins, die interessante Informationen darin hervorheben.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Eine weitere Anwendung mit grafischer Benutzeroberfläche, die Informationen aus einem geladenen Registrierungs-Hive extrahieren kann.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Gelöschtes Element wiederherstellen

Gelöschte Hive-Zellen können bestehen bleiben, bis ihr Speicherplatz wiederverwendet wird. Die Wiederherstellung hängt jedoch vom Zustand des Hives und vom Parser ab. Behandeln Sie wiederhergestellte gelöschte Schlüssel als Beweismaterial, das validiert werden muss, nicht als garantierte Datensätze.

### <span class="translation-source-anchor" id="last-write-time"></span>Letzte Schreibzeit

Registrierungsschlüssel enthalten einen Zeitstempel der letzten Änderung; Windows stellt ihn für den Schlüssel oder einen seiner Werte bereit. Ein Wert hat daher nicht unbedingt einen eigenen unabhängigen Änderungszeitstempel.<sup>[[52]](#references)</sup>

### SAM

Der **SAM** -Hive enthält lokale Benutzer- und Gruppenaccountdaten, einschließlich Passwort-Hashes, die durch das Boot-Key-Material des Systems geschützt sind.<sup>[[38]](#references)[[39]](#references)</sup>

Unter `SAM\Domains\Account\Users` können Sie Konto-IDs sowie einige Anmelde- und Richtlinienfelder abrufen. Für das Extrahieren von Hashes im Offlinebetrieb ist außerdem der `SYSTEM`-Hive erforderlich, um das relevante Boot-Key-Material wiederherzustellen.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Interessante Einträge in der Windows-Registrierung


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Ausgeführte Programme

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Grundlegende Windows-Prozesse

Ein vorhandener [Beitrag zu gängigen Windows-Prozessen](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) dient als weiterführende Lektüre. Belegen Sie Aussagen zum Prozessverhalten mit aktueller Windows-Dokumentation und lokalen Beweisen.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Zuletzt verwendete Windows-Apps

In Windows-10-Versionen, in denen es verfügbar ist, enthält `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` anwendungsspezifische Unterschlüssel mit Feldern wie dem Zeitpunkt der letzten Verwendung und der Anzahl der Starts; das Artefakt wurde in späteren Versionen entfernt. Prüfen Sie daher den Zielbuild.<sup>[[47]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Hintergrundaktivitätsmoderator)

Auf Systemen, die den Hintergrundaktivitätsmoderator bereitstellen, überprüfen Sie `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` oder den neueren Pfad `...\bam\State\UserSettings\{SID}`. Die Werte sind nach Benutzer-SID indiziert und können erfasste ausführbare Dateipfade sowie ausführungsspezifische Daten im FILETIME-Format enthalten. Das Artefakt ist versionsabhängig und sollte anhand anderer Belege bestätigt werden.<sup>[[46]](#references)</sup>

### Windows-Prefetch

Prefetching speichert Ressourcen und Startmetadaten zwischen, damit Programme schneller gestartet werden können.

Prefetch-Dateien werden als `.pf`-Dateien unter `C:\Windows\Prefetch` gespeichert. Format, Aufbewahrung und Dateianzahlbegrenzungen variieren je nach Windows-Version. Microsoft dokumentiert für Windows 8 und höher die Aufbewahrung der letzten acht Ausführungszeitpunkte und von bis zu 1024 Dateien. Ältere Zusammenfassungen mit festen Grenzwerten sollten daher nicht verallgemeinert werden.<sup>[[13]](#references)</sup>

Der Dateiname folgt üblicherweise dem Muster `{program_name}-{hash}.pf`; der Hash wird aus dem Ausführungskontext abgeleitet, etwa aus Pfad und Argumenten. Windows 10 und höher können die Datei komprimieren. Das Vorhandensein ist ein nützlicher Beleg für eine Ausführung, beweist für sich allein jedoch nicht, dass ein Benutzer das Programm ausgeführt hat, und sollte mit anderen Artefakten abgeglichen werden.<sup>[[13]](#references)</sup>

Zur Untersuchung dieser Dateien können Sie [**PECmd.exe**](https://github.com/EricZimmerman/PECmd) verwenden. Die Dokumentation nennt die Verzeichnisanalyse, die CSV-/HTML-Ausgabe und die Unterstützung für die Dekomprimierung entsprechender Windows-10-Prefetch-Dateien.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Hintergrundaktivitätsmoderator) – Windows-Prefetch: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### <span class="translation-source-anchor" id="superprefetch"></span>Super-Prefetch

**Superfetch/SysMain** ergänzt Prefetch, indem es historische Nutzungsmuster zur Verbesserung der Ladezeiten verwendet. Auf Systemen, die diese Daten generieren, finden sich die Datenbankdateien häufig unter `C:\Windows\Prefetch\Ag*.db`; Format und Vorhandensein sind versionsabhängig.<sup>[[41]](#references)</sup>

Diese Datenbanken können Anwendungsnamen, Nutzungshäufigkeiten, aufgerufene Dateien oder Volumes, Pfade und Zeiträume enthalten, sollten jedoch nicht als exaktes Ausführungsprotokoll betrachtet werden.<sup>[[41]](#references)</sup>

Der bestehende Link zu [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) bleibt als möglicher Parser erhalten. Prüfen Sie vor der Verwendung anhand der Dokumentation des Tools, ob es derzeit verfügbar ist und welche Ausgaben unterstützt werden.

### SRUM

Der **System Resource Usage Monitor** (SRUM) erfasst die Ressourcennutzung durch Anwendungen und Benutzer. Er wurde mit Windows 8 eingeführt und speichert Daten in der ESE-Datenbank `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Folgende Informationen werden bereitgestellt:

- AppID und Pfad
- Dem Datensatz zugeordneter Benutzer/SID
- Gesendete Bytes
- Empfangene Bytes
- Netzwerkschnittstelle
- Verbindungsdauer
- Prozessdauer

Erfassungsintervall und Aufbewahrungsdauer hängen von der Implementierung ab. Gehen Sie nicht davon aus, dass jeder Datensatz einem exakten Ausführungszeitraum von 60 Minuten entspricht.<sup>[[13]](#references)</sup>

Mit [**srum_dump**](https://github.com/MarkBaggett/srum-dump) können Sie Daten extrahieren und prüfen. Verwenden Sie dazu die in der aktuellen Toolversion dokumentierten Optionen.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

Der **AppCompatCache**, auch als **ShimCache** bekannt, ist Teil der Windows-Infrastruktur für Anwendungskompatibilität und erfasst Dateimetadaten für Kompatibilitätsentscheidungen. Der Speicherort der Hive, das Datensatzformat, die Speicherkapazität und die Felder unterscheiden sich je nach Windows-Version. Bei aktuellen Windows-Versionen kann ShimCache allein nicht beweisen, dass ein Benutzer eine Datei ausgeführt hat. Analysieren Sie die relevante `SYSTEM`-Hive mit dem Tool [**AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) und gleichen Sie dessen Ausgabe mit Ausführungsartefakten ab.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM – AppCompatCache (ShimCache): Zum Parsen der gespeicherten Informationen wird die Verwendung des Tools AppCompatCacheParser empfohlen](<../../../images/image (75).png>)

### Amcache

Die Datei **Amcache.hve** ist eine Registry-Hive, in der von Windows erfasste Anwendungen und Dateien inventarisiert werden. Sie befindet sich üblicherweise unter `C:\Windows\AppCompat\Programs\Amcache.hve`.

Sie kann zugeordnete und nicht zugeordnete Dateieinträge, Pfade und SHA1-Werte enthalten. Ihr Vorhandensein ist jedoch ein Inventarnachweis und beweist für sich genommen nicht, dass ein Prozess ausgeführt wurde.<sup>[[13]](#references)[[44]](#references)</sup>

Verwenden Sie zum Extrahieren und Analysieren von **Amcache.hve** das Tool [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Dieser Befehl analysiert den Hive und schreibt die Ausgabe als CSV-Dateien.<sup>[[44]](#references)</sup>

Zum Beispiel:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Unter den generierten CSV-Dateien kann `Amcache_Unassociated file entries` bei der Untersuchung von Dateien hilfreich sein, die keinem bekannten Programm zugeordnet sind.<sup>[[44]](#references)</sup>

### RecentFileCache

Auf Windows-7-Systemen kann `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` Informationen zu kürzlich erkannten Binärdateien enthalten; Verfügbarkeit und Bedeutung hängen von der Version ab.

Mit [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) können Sie die Datei analysieren.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Geplante Aufgaben

Spuren geplanter Aufgaben finden sich bei modernen Aufgaben möglicherweise unter `C:\Windows\System32\Tasks` und bei älteren Aufgaben unter `C:\Windows\Tasks` in Dateien mit der Endung `.job`; untersuchen Sie das für das Betriebssystem geeignete Aufgabendefinitionsformat.<sup>[[56]](#references)[[57]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Dienste

Die Datenbank des Dienststeuerungs-Managers befindet sich unter `SYSTEM\CurrentControlSet\Services` (bei einer offline eingebundenen SYSTEM-Hive untersuchen Sie den entsprechenden ControlSet-Schlüssel); sie enthält Dienst- und Treiberkonfigurationen wie ausführbare Pfade und Starttypen.<sup>[[55]](#references)</sup>

### **Windows Store**

Installierte Windows-Store-Anwendungen können unter `\ProgramData\Microsoft\Windows\AppRepository\` erfasst sein, einschließlich der Datenbank **`StateRepository-Machine.srd`**. Schema und Pfade variieren je nach Windows-Version.<sup>[[54]](#references)</sup>

Die Datenbank kann Anwendungskennungen, Paketnummern und Anzeigenamen enthalten. Lücken bei den Kennungen beweisen für sich genommen nicht, dass eine Anwendung deinstalliert wurde; ziehen Sie zum Abgleich den Paket- und Registrierungsstatus heran.

Paketregistrierungen können auch unter `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\` erscheinen. Microsoft dokumentiert einen versionsspezifischen Unterschlüssel `Deprovisioned` für entfernte bereitgestellte Apps; gehen Sie nicht davon aus, dass auf jedem Build ein Unterschlüssel `Deleted` vorhanden ist.<sup>[[53]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Windows-Plug-and-Play-Bereinigung](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com – Untersuchung gängiger Windows-Prozesse](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Eine digitalforensische Sicht auf Windows-10-Benachrichtigungen](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Forensiktools von Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier und alternative Datenströme](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Volumeschattenkopie-Dienst](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Registrierungssicherungs- und Wiederherstellungsvorgänge unter VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Registrierungsschlüssel für Sicherung und Wiederherstellung](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Word-Leistungsproblem am AutoRecover-Speicherort](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Handbuch zur Reaktion auf Sicherheitsvorfälle](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: Binärdateiformat für Shellverknüpfungen](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [USB-MTP-Forensik: Identifizierung von Artefakten zur Datenexfiltration](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Einträge im SetupAPI-Geräteinstallationsprotokoll](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID und verwandte Typen](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Outlook-Datendateien suchen und übertragen](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Exchange-Cachemodus aktivieren](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Es wird nur eine Teilmenge der Elemente synchronisiert](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Größenbeschränkungen für Outlook-Datendateien konfigurieren](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Profile – Wo Thunderbird Benutzerdaten speichert](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Thunderbird-Kontoeinstellungen und mbox-Verzeichnisse](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [IThumbnailCache-Schnittstelle](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Thumbs Viewer](https://thumbsviewer.github.io)
- [33] [Thumbcache Viewer](https://thumbcacheviewer.github.io)
- [34] [Registrierungsstrukturen](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Systemregistrierung nicht in RegBack gesichert](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Wiederherstellung der Windows-Registrierung](https://www.mitec.cz/wrr.html)
- [38] [Registrierung remote bearbeiten](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Technischer Überblick über Passwörter](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Superfetch-Artefakte](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Hintergrundaktivitätsmoderator](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [47] [Registrierung – RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [48] [Quick Print druckt keine PDF-Anhänge mehr in Outlook Desktop](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [49] [Windows-Registrierungsdateien](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [50] [Kernel-PST-Betrachter](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [51] [Kernel-OST-Betrachter](https://www.nucleustechnologies.com/ost-viewer.html)
- [52] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [53] [Verhindern, dass entfernte Apps während eines Updates zurückkehren](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [54] [NIST CFTT: Testergebnisse für FTK und Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [55] [Datenbank der installierten Dienste](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [56] [Aufgaben](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [57] [Geplante Aufgaben schlagen mit dem Fehler „Taskplanerdienst ist nicht verfügbar“ fehl](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [58] [Navigation in der Windows-Mail-Datenbank](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [59] [RFC 5322: Internet-Nachrichtenformat](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [60] [Recall für Windows-Clients verwalten](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [61] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
- [62] [Ist dieses Windows-Editorfenster wirklich leer?](https://dfir.pubpub.org/pub/wmhy8t6v/release/4)
- [63] [Notepad State Library und WindowsNotepadParser](https://github.com/ogmini/Notepad-State-Library)
- [64] [Windows-Artefakte erkunden: Notepad-Dateien](https://u0041.co/posts/articals/exploring-windows-artifacts-notepad-files/)
- [65] [Markdown-Unterstützung in Windows-Editor](https://ogmini.github.io/2025/06/28/Windows-Notepad-Markdown-Support.html)
{{#include ../../../banners/hacktricks-training.md}}
