# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Windows-Ereignisprotokollanalyse

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Protokollspeicherorte und Anzeigeprogramme

Je nach Anbieter können Windows-Ereignisse Folgendes enthalten:

- Was geschehen ist
- Einen `TimeCreated`-Zeitstempel, der im Zusammenhang mit dem Ereignisschema und der Zeitkonfiguration des Hosts interpretiert werden muss
- Beteiligte Benutzer
- Beteiligte Hosts (Hostname, IP-Adresse)
- Zugegriffene Ressourcen (Dateien, Ordner, Drucker oder Dienste).<sup>[[6]](#references)</sup>

Vor Windows Vista verwendeten Ereignisprotokolle im Allgemeinen das ältere Binärformat unter `C:\Windows\System32\config`; ab Vista wird das Windows-Ereignisprotokollformat verwendet, normalerweise unter `C:\Windows\System32\winevt\Logs`. Die Dateien mit der Endung `.evtx` enthalten Ereignisdaten in XML-Darstellung.<sup>[[3]](#references)[[4]](#references)</sup>

Die SYSTEM-Registrierung speichert die Kanalkonfiguration unter **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, einschließlich des konfigurierten Dateipfads und der Aufbewahrungseinstellungen.<sup>[[4]](#references)</sup>

Sie lassen sich mit der Windows-Ereignisanzeige (**`eventvwr.msc`**) oder Tools wie [**Event Log Explorer**](https://eventlogxp.com) und [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md) anzeigen.<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Grundlagen der Windows-Sicherheitsereignisprotokollierung

Unter Vista und höher wird der Sicherheitskanal üblicherweise unter `C:\Windows\System32\winevt\Logs\Security.evtx` gespeichert. Maximalgröße und Aufbewahrungsrichtlinie lassen sich konfigurieren; bei der zirkulären Protokollierung können ältere Einträge überschrieben werden, sobald die Datei ihre Größenbegrenzung erreicht. Der Kanal kann Authentifizierungs-, Abmelde-, Berechtigungs-, Überwachungsrichtlinien- und Objektzugriffsereignisse protokollieren, wenn die entsprechende Überwachung aktiviert ist.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Wichtige Ereignis-IDs für die Benutzerauthentifizierung:

- **Ereignis-ID 4624**: Eine erfolgreiche Kontoanmeldung.<sup>[[7]](#references)</sup>
- **Ereignis-ID 4625**: Eine fehlgeschlagene Kontoanmeldung.<sup>[[8]](#references)</sup>
- **Ereignis-ID 4634**: Eine Anmeldesitzung wurde beendet.<sup>[[9]](#references)</sup>
- **Ereignis-ID 4647**: Ein Benutzer hat eine Abmeldung eingeleitet.<sup>[[10]](#references)</sup>
- **Ereignis-ID 4672**: Einer neuen Anmeldung wurden besondere Berechtigungen zugewiesen; dies ist bei System- und Administratorkonten üblich und daher für sich genommen kein Beweis für böswillige Aktivitäten.<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Häufig protokollierte Anmeldetypen bei 4624, 4625, 4634 und 4647:

- **Interaktiv (2)**: Eine interaktive lokale Anmeldung.
- **Netzwerk (3)**: Zugriff auf eine freigegebene Ressource.
- **Batch (4)**: Eine Anmeldung für einen Stapelverarbeitungsprozess.
- **Dienst (5)**: Eine Dienstanmeldung.
- **Entsperren (7)**: Das Entsperren eines Arbeitsplatzrechners.
- **NetworkCleartext (8)**: Eine Netzwerkanmeldung, bei der Anmeldeinformationen im Klartext an das Authentifizierungspaket übermittelt werden.
- **NewCredentials (9)**: Eine Anmeldung mit angegebenen alternativen Anmeldeinformationen für ausgehende Verbindungen.
- **RemoteInteractive (10)**: Eine Anmeldung über Remotedesktop oder Terminaldienste.
- **CachedInteractive (11)**: Eine interaktive Anmeldung mit zwischengespeicherten Domänenanmeldeinformationen.
- **CachedRemoteInteractive (12)**: Eine zwischengespeicherte Remotedesktopanmeldung.
- **CachedUnlock (13)**: Eine Entsperrung mit zwischengespeicherten Anmeldedaten.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Status- und Unterstatuscodes für EventID 4625:

- **0xC0000064**: Kein Benutzer mit diesem Namen vorhanden.
- **0xC000006A**: Richtiger Benutzername, aber falsches Kennwort.
- **0xC0000234**: Konto gesperrt.
- **0xC0000072**: Konto deaktiviert.
- **0xC000006F**: Anmeldung außerhalb der zulässigen Zeiten.
- **0xC0000070**: Verstoß gegen die Arbeitsstationsbeschränkung.
- **0xC0000193**: Konto abgelaufen.
- **0xC0000071**: Kennwort abgelaufen.
- **0xC0000133**: Die Zeitdifferenz zwischen Client und Server ist zu groß.
- **0xC0000224**: Das Konto muss sein Kennwort ändern.
- **0xC0000225**: `STATUS_NOT_FOUND`; der Code allein weist nicht auf einen Systemfehler oder einen Angriff hin.
- **0xC000015B**: Der angeforderte Anmeldetyp ist für das Konto nicht zugelassen.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Ereignis-ID 4616:

- **Zeitänderung**: Die Systemzeit wurde geändert. Viele Ereignisse spiegeln routinemäßige Korrekturen durch den Zeitdienst wider. Prüfen Sie daher den handelnden Akteur und die Zeitquelle, bevor Sie von einer Manipulation ausgehen.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Ereignis-IDs 12, 13, 1074, 6005, 6006, 6008 und 6009:

- **Stromversorgung und Dienstkontext**: Ereignis 12 protokolliert den Start des Betriebssystems, Ereignis 13 dessen Herunterfahren, Ereignis 1074 ein geplantes Herunterfahren oder einen geplanten Neustart, Ereignis 6008 weist auf ein unerwartetes Herunterfahren hin und Ereignis 6009 protokolliert beim Start die Windows-Version. Die Ereignisse 6005 und 6006 zeigen an, dass der Ereignisprotokolldienst gestartet beziehungsweise beendet wurde; sie sind für sich genommen kein Beweis für den Start oder das Herunterfahren des Betriebssystems.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Ereignis-ID 1102:

- **Löschen des Protokolls**: Ereignis 1102 hält fest, dass das Sicherheitsüberwachungsprotokoll gelöscht wurde. Untersuchen Sie den handelnden Akteur und die umliegenden Ereignisse, anstatt allein aus diesem Ereignis auf eine Absicht zu schließen.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Ereignis-IDs zur USB-Geräteverfolgung:

- **20001 / 20003**: `UserPnp`-Geräteinstallationsereignisse, die dabei helfen können, die erste Verwendung oder Installationsaktivitäten festzustellen.
- **10000 / 10100**: `DriverFrameworks-UserMode`-Ereignisse, die mit Geräteaktivitäten einhergehen können.
- **Ereignis-ID 112**: `DeviceSetupManager/Admin`-Aktivitäten, die Zeitstempel im Zusammenhang mit dem Anschließen eines Geräts liefern können.
- Anbieter, Kanal und Bedeutung der Ereignisse variieren je nach Windows-Version. Prüfen Sie den Anbieternamen und die Ereignisdaten, bevor Sie dem Ereignis eine Bedeutung zuweisen.<sup>[[16]](#references)</sup>

Praktische Beispiele zu Anmeldetypen und den zugehörigen Anmeldeinformationen finden Sie im [ausführlichen Leitfaden von Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Ereignisdetails wie Anmeldetyp, Status, Unterstatus, Quelladresse und Prozessfelder liefern Kontext zu Ereignis-ID 4625; ein Statuscode oder ein wiederholtes Fehlermuster ist ein Ermittlungsansatz, kein abschließender Befund.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Windows-Ereignisse wiederherstellen

Da Ereignisprotokolle häufig zirkulär geführt werden, lassen sich vom Protokollierungsdienst überschriebene Einträge möglicherweise nicht wiederherstellen. Erstellen Sie ein forensisches Abbild oder eine Arbeitskopie, bevor Sie mit einem laufenden System interagieren. Verwenden Sie einen validierten Parser oder Carver wie **Bulk_extractor** erst, nachdem Sie bestätigt haben, dass die Toolversion die Zieldaten `.evtx` unterstützt, und trennen Sie ein laufendes System nicht allein deshalb vom Stromnetz, um zu versuchen, Ereignisse wiederherzustellen.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Häufige Angriffe anhand von Windows-Ereignissen erkennen

Eine praktische Referenz zu Ereignis-IDs finden Sie unter dem vorhandenen Link [Red Team Recipe](https://redteamrecipe.com/event-codes/); prüfen Sie die Beispiele anhand der obigen Anbieterdokumentation.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Brute-Force-Angriffe

Setzen Sie wiederholte Fehler bei Ereignis-ID 4625 mit einem späteren Erfolg bei 4624, dem Anmeldetyp, Status, Ursprung und Kontokontext in Beziehung. Die Abfolge ist ein Untersuchungsindikator, kein Beweis für einen Angriff.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Zeitänderung

Ereignis-ID 4616 erfasst Änderungen der Systemzeit, die die Zeitleistenanalyse erschweren können. Vergleichen Sie sie mit Zeitdienst- und Hostdaten.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB-Geräteverfolgung

USB-Ereignis-IDs sind anbieterspezifisch; korrelieren Sie `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 und `DeviceSetupManager/Admin` 112 mit [SetupAPI](README.md#setupapi) und [Registrierungsartefakten](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Systemenergieereignisse

Verwenden Sie 12/13/1074/6008/6009 als Kontext für Betriebssystemstart, Herunterfahren, Neustart und unerwarteten Stromausfall; 6005/6006 kennzeichnen den Start bzw. das Beenden des Ereignisprotokolldienstes.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Protokolllöschung

Die Sicherheitsereignis-ID 1102 protokolliert, dass das Sicherheitsüberwachungsprotokoll gelöscht wurde. Sie sollte mit dem verantwortlichen Konto und Prozess korreliert werden.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Zugehörige Windows-Artefakte

Verwenden Sie für Belege aus dem Dateisystem, Anwendungen und der Registrierung den [Windows-Artefaktkatalog](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Forensiktools von Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI-Protokolleinträge zur Geräteinstallation](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Format von Ereignisprotokolldateien](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Registrierungsschlüssel Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Ereigniseigenschaft TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Ereignis 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Ereignis 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Ereignis 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Ereignis 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Ereignis 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS-Werte](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Ereignis 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Unerwartete Neustarts mithilfe von Systemereignisprotokollen untersuchen](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Herunterfahren während eines laufenden Prozesses untersuchen](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Forensik zu USB-Speichergeräten unter Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Windows-Anmeldetypen im Überblick](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Ereignisprotokoll-Explorer](https://eventlogxp.com)
- [19] [Ereignis 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
