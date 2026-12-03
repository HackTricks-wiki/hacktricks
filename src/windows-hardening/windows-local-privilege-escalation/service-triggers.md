# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Windows-Diensttrigger: Aufzählung und Missbrauch

{{#include ../../banners/hacktricks-training.md}}

Windows-Diensttrigger ermöglichen es dem Service Control Manager (SCM), einen Dienst zu starten oder anzuhalten, wenn eine Bedingung eintritt (z. B. wenn eine IP-Adresse verfügbar wird, eine Named-Pipe-Verbindung versucht wird oder ein ETW-Ereignis veröffentlicht wird). Selbst wenn Ihnen die SERVICE_START-Berechtigung für einen Zieldienst fehlt, können Sie ihn möglicherweise trotzdem starten, indem Sie seinen Trigger auslösen.<sup>[[1]](#references)</sup>

Diese Seite konzentriert sich auf die für Angreifer nützliche Aufzählung und einfache Möglichkeiten, häufige Trigger zu aktivieren.

> Tipp: Das Starten eines privilegierten integrierten Dienstes (z. B. RemoteRegistry, WebClient/WebDAV, EFS) kann neue RPC-/Named-Pipe-Listener verfügbar machen und weitere Angriffsketten ermöglichen.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Diensttrigger auflisten

- sc.exe (lokal)
  - Trigger eines Dienstes auflisten: `sc.exe qtriggerinfo <ServiceName>`
- Registrierung (lokal)
  - Trigger befinden sich unter: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Rekursiv ausgeben: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32-API (lokal)
  - Rufen Sie QueryServiceConfig2 mit SERVICE_CONFIG_TRIGGER_INFO (8) auf, um SERVICE_TRIGGER_INFO abzurufen.
    - Dokumentation: QueryServiceConfig2[W/A] und SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC über MS‑SCMR (remote)
  - Der SCM kann remote abgefragt werden, um Triggerinformationen über MS‑SCMR abzurufen. TrustedSecs Titanis bietet diese Funktion: `Scm.exe qtriggers`.
  - Impacket definiert die Strukturen im msrpc-MS-SCMR; damit lässt sich eine Remote-Abfrage implementieren.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (Massenaufzählung)
  - Alle Dienste, die einen `TriggerInfo`-Schlüssel haben, schnell auflisten:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (programmgesteuert)
  - James Forshaws Modul `NtObjectManager` stellt `Get-Win32ServiceTrigger` bereit, um Trigger-Metadaten auszuwerten, ohne die Ausgabe von `sc.exe` auslesen zu müssen.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Besonders wertvolle Triggertypen und ihre Aktivierung

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Netzwerkendpunkt-Trigger

Diese starten einen Dienst, wenn ein Client versucht, mit einem IPC-Endpunkt zu kommunizieren. Das ist für Benutzer mit geringen Berechtigungen nützlich, da der SCM den Dienst automatisch startet, bevor sich Ihr Client tatsächlich verbinden kann.<sup>[[1]](#references)</sup>

- Trigger für benannte Pipe
  - Verhalten: Ein Verbindungsversuch eines Clients zu \\.\pipe\<PipeName> veranlasst den SCM, den Dienst zu starten, damit dieser mit dem Lauschen beginnen kann.
  - Aktivierung (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Hinweis zu den Interna: Trigger für benannte Pipes werden von `npsvctrig.sys` unterstützt, einem Minifilter für das Dateisystem, der Öffnungsversuche für registrierte Trigger-Pipenamen überwacht. Deshalb kann bereits der Öffnungsversuch den Dienst starten, noch bevor der Dienst selbst die Pipe erstellt hat oder darauf lauscht.<sup>[[5]](#references)</sup>
  - Siehe auch: Identitätsübernahme durch benannte Pipe-Clients für Missbrauch nach dem Start.

- RPC-Endpunkt-Trigger (Endpoint Mapper)
  - Verhalten: Eine Abfrage des Endpoint Mappers (EPM, TCP/135) nach einer Schnittstellen-UUID, die einem Dienst zugeordnet ist, veranlasst den SCM, den Dienst zu starten, damit dieser seinen Endpunkt registrieren kann.
  - Aktivierung (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Benutzerdefinierte (ETW-)Trigger

Ein Dienst kann einen Trigger registrieren, der an einen ETW-Anbieter bzw. ein ETW-Ereignis gebunden ist. Sind keine zusätzlichen Filter (Schlüsselwort, Ebene, Binär- oder Zeichenfolgenfilter) konfiguriert, startet jedes Ereignis dieses Anbieters den Dienst.<sup>[[1]](#references)</sup>

- Beispiel (WebClient/WebDAV): Anbieter {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Trigger auflisten: `sc.exe qtriggerinfo webclient`
  - Überprüfen, ob der Anbieter registriert ist: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Zum Auslösen passender Ereignisse ist normalerweise Code erforderlich, der Ereignisse bei diesem Anbieter protokolliert. Sind keine Filter vorhanden, genügt jedes Ereignis.
  - Minimales C-Beispiel zum Auslösen des Anbieters (wenn keine zusätzlichen ETW-Filter konfiguriert sind):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Gruppenrichtlinien-Trigger

Untertypen: Computer/Benutzer. Auf in eine Domäne eingebundenen Hosts wird der Trigger beim Start ausgeführt, wenn die entsprechende Richtlinie vorhanden ist. `gpupdate` allein löst ihn ohne Änderungen nicht aus, aber:<sup>[[1]](#references)</sup>

- Aktivierung: `gpupdate /force`
  - Wenn der betreffende Richtlinientyp vorhanden ist, wird der Trigger dadurch zuverlässig ausgelöst und der Dienst gestartet.

### <span class="translation-source-anchor" id="ip-address-available"></span>IP-Adresse verfügbar

Wird ausgelöst, wenn die erste IP-Adresse zugewiesen wird (oder die letzte verloren geht). Wird häufig beim Systemstart ausgelöst.<sup>[[1]](#references)</sup>

- Aktivierung: Verbindung umschalten, um den Trigger erneut auszulösen, zum Beispiel:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Geräteschnittstelle verfügbar

Startet einen Dienst, sobald eine passende Geräteschnittstelle verfügbar wird. Ist kein Datenelement angegeben, löst jedes Gerät mit der GUID des Trigger-Untertyps den Trigger aus. Wird beim Systemstart und beim Anschließen eines Geräts ausgewertet.<sup>[[1]](#references)</sup>

- Aktivierung: Schließen Sie ein Gerät an oder fügen Sie es ein (physisch oder virtuell), das der in der Trigger-Unterart angegebenen Klassen-/Hardware-ID entspricht.

### <span class="translation-source-anchor" id="domain-join-state"></span>Domänenbeitrittsstatus

Trotz der verwirrenden MSDN-Formulierung wird hier der Domänenstatus beim Systemstart geprüft:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → Dienst starten, wenn das System einer Domäne angehört
- DOMAIN_LEAVE_GUID → Dienst nur starten, wenn das System KEINER Domäne angehört

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Änderung des Systemstatus – WNF (undokumentiert)

Einige Dienste verwenden undokumentierte WNF-basierte Trigger (SERVICE_TRIGGER_TYPE 0x7). Zur Aktivierung muss der entsprechende WNF-Status veröffentlicht werden; die Einzelheiten hängen vom Statusnamen ab. Hintergrundinformationen: Interna der Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Aggregierte Diensttrigger (undokumentiert)

Unter Windows 11 bei einigen Diensten beobachtet (z. B. CDPSvc). Die aggregierte Konfiguration ist gespeichert unter:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Der Triggerwert eines Dienstes ist eine GUID; der Unterschlüssel mit dieser GUID definiert das aggregierte Ereignis. Jeder der zugehörigen Ereignisse startet den Dienst.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Firewall-Port-Ereignis (Besonderheiten und DoS-Risiko)

Es wurde beobachtet, dass ein auf einen bestimmten Port bzw. ein bestimmtes Protokoll begrenzter Trigger bei jeder Änderung einer Firewallregel (Deaktivieren/Löschen/Hinzufügen) ausgelöst wird, nicht nur beim angegebenen Port. Schlimmer noch: Wird ein Port ohne Protokoll konfiguriert, kann dies den Start von BFE über mehrere Neustarts hinweg beschädigen. Das kann zahlreiche Dienstausfälle nach sich ziehen und die Firewallverwaltung beeinträchtigen. Mit äußerster Vorsicht verwenden.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Praktischer Ablauf

1) Trigger für interessante Dienste auflisten (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Wenn ein Netzwerkendpunkt-Trigger vorhanden ist:
- Benannte Pipe → versuchen, einen Clientzugriff auf \\.\pipe\<PipeName> zu öffnen
- RPC-Endpunkt → eine Endpoint-Mapper-Abfrage für die Schnittstellen-UUID ausführen

3) Wenn ein ETW-Trigger vorhanden ist:
- Anbieter und Filter mit `sc.exe qtriggerinfo` prüfen; gibt es keine Filter, startet jedes Ereignis dieses Anbieters den Dienst

4) Bei Gruppenrichtlinien-/IP-/Geräte-/Domänentriggern:
- Umgebungsabhängige Möglichkeiten nutzen: `gpupdate /force`, Netzwerkkarten aktivieren/deaktivieren, Geräte im laufenden Betrieb anschließen usw.

## <span class="translation-source-anchor" id="related"></span>Verwandte Themen

- Nachdem Sie einen privilegierten Dienst über einen Named-Pipe-Trigger gestartet haben, können Sie ihn möglicherweise impersonieren:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Kurzübersicht der Befehle

- Trigger auflisten (lokal): `sc.exe qtriggerinfo <Service>`
- Registrierungsansicht: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32-API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- Remote-RPC (Titanis): `Scm.exe qtriggers`
- ETW-Anbieter prüfen (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Fallstricke / Hinweise für Operatoren

- Prüfen Sie zuerst mit `sc.exe qc <Service>` den Starttyp des Dienstes. Ist er `DISABLED`, reicht das Auslösen des Triggers nicht aus; Sie müssen zuerst einen Weg finden, die Konfiguration zu ändern.
- Durch Trigger gestartete Dienste werden möglicherweise wieder beendet, sobald sie untätig sind. Wenn Ihre Folgeaktion von einem kurzlebigen Listener (RPC/Named Pipe/WebDAV) abhängt, lösen Sie den Trigger aus und nutzen Sie ihn sofort.
- `sc.exe qtriggerinfo` unterstützt nicht alle undokumentierten Triggertypen vollständig. Bei aggregierten Triggern in neueren Windows-Versionen sollten Sie die zugrunde liegende GUID und die zugehörigen Ereignisse in `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents` überprüfen.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Hinweise zu Erkennung und Härtung

- Erfassen Sie TriggerInfo aller Dienste als Basiswert und prüfen Sie sie regelmäßig. Überprüfen Sie außerdem HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents auf aggregierte Trigger.
- Überwachen Sie verdächtige EPM-Abfragen nach UUIDs privilegierter Dienste sowie Verbindungsversuche zu Named Pipes, die Dienststarts vorausgehen.
- Beschränken Sie, wer Diensttrigger ändern darf; unerwartete BFE-Fehler nach Triggeränderungen sind als verdächtig zu behandeln.

## <span class="translation-source-anchor" id="references"></span>Quellen
- [1] [Es gibt mehr als eine Möglichkeit, einen Windows-Dienst auszulösen (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [QueryServiceConfig2-Funktion (Win32-API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Remoteprotokoll des Dienststeuerungs-Managers – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (Aufzählung von SCM-Triggern)](https://github.com/trustedsec/Titanis)
- [5] [Reverse Engineering von npsvctrig.sys – Named-Pipe-Diensttrigger (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [WebClient-Dienst programmgesteuert starten (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
