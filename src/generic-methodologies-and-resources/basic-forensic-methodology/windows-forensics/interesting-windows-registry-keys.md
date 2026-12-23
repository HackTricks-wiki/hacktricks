# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Interessante Windows-Registrierungsschlüssel

{{#include ../../../banners/hacktricks-training.md}}

Windows-Registrierungs-Hives sind eine der schnellsten Möglichkeiten, von _Was ist passiert?_ zu _welcher Benutzer, wann und von wo?_ zu gelangen. Bevorzuge bei der Live-Analyse `CurrentControlSet`; ermittle bei der Offline-Hive-Analyse zuerst, welche `ControlSet00x`-Version aktiv war, statt `ControlSet001` fest zu codieren.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows-Version und Besitzerinformationen

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: Windows-Edition und Build, Installationszeitpunkt, registrierter Besitzer, Produktname und weitere Build-Metadaten.
- `SYSTEM\Select`: ordnet `Current`, `Default` und `LastKnownGood` den tatsächlichen `ControlSet00x`-Werten zu, die vom System verwendet werden.

### <span class="translation-source-anchor" id="computer-name"></span>Computername

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: aktueller Hostname.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Zeitzoneneinstellung

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: konfigurierte Zeitzone und Werte im Zusammenhang mit der Sommerzeit.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Nachverfolgung von Zugriffszeiten

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` gibt an, ob die Zeitstempel des letzten NTFS-Zugriffs aktualisiert werden.
- Zum Aktivieren diesen Befehl verwenden: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Details zum Herunterfahren

- `SYSTEM\CurrentControlSet\Control\Windows`: Zeitpunkt des letzten Herunterfahrens.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: Auf älteren Systemen können auch Zähler für das Herunterfahren vorhanden sein.

### <span class="translation-source-anchor" id="network-configuration"></span>Netzwerkkonfiguration

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IP-Adressen der Schnittstellen, DHCP-Leases, Gateway- und DNS-Daten.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: Name/SSID des Netzwerkprofils sowie Zeitpunkte der ersten und letzten Verbindung.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` und `...\Unmanaged\{GUID}`: Daten zur Profilzuordnung, etwa die MAC-Adresse des Gateways und das DNS-Suffix.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: vom Host veröffentlichte lokale freigegebene Ordner.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Verlauf des Fernzugriffs und der Netzwerkfreigaben

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: MRU-Liste für ausgehende RDP-Verbindungen (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: Verlauf ausgehender RDP-Verbindungen pro Host. Unterschlüssel enthalten häufig `UsernameHint`; der Zeitpunkt `LastWrite` des Schlüssels ist ein nützlicher Ansatzpunkt.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: zugeordnete Netzlaufwerke, UNC-Freigaben und Bereitstellungspunkte für Wechseldatenträger, die einem bestimmten Benutzer zugeordnet sind.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Automatisch startende Programme und geplante Persistenz

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` und `...\Tasks\{GUID}`: Metadaten geplanter Aufgaben. Wenn hier eine Aufgabe vorhanden ist, aber der Wert `SD` unter `Tree\<TaskName>` fehlt, deutet das auf eine versteckte Manipulation geplanter Aufgaben im Tarrask-Stil hin; gleichen Sie dies mit `C:\Windows\System32\Tasks\<TaskName>` ab.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Suchanfragen, eingegebene Pfade und zuletzt verwendete Elemente

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: Suchbegriffe im Datei-Explorer.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: manuell eingegebene Explorer-Pfade.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: die letzten 26 Befehle über `Win + R`. `MRUList` speichert ihre Reihenfolge.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: kürzlich geöffnete Dokumente und Ordner.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: zuletzt verwendete Office-Dateien.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Nachverfolgung von Benutzeraktivitäten

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: Verlauf GUI-gesteuerter Ausführungen. Die Wertnamen sind ROT13-kodiert, und die Binärdaten enthalten Ausführungszähler und den Zeitpunkt der letzten Ausführung.<sup>[[1]](#references)</sup>
- Betrachten Sie `UserAssist` als aussagekräftigen unterstützenden Beleg, nicht als alleinige Grundlage für ein Urteil: Es erfasst hauptsächlich Apps oder `.lnk`-Dateien, die über den Explorer gestartet wurden, und kann Befehlszeilen- oder Dienstausführungen übersehen. Unter Windows 10 und höher bedeuten manche Einträge nicht unbedingt, dass der Prozess vollständig ausgeführt wurde.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` und `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: Ausführungsspuren in modernen Windows-Versionen (10/11) mit SID-Zuordnung und Zeitpunkt der letzten Ausführung. Sie sind besonders nützlich für lokal ausgeführte Binärdateien, aber ältere Einträge können schnell veralten; Ausführungen von Netzwerkfreigaben oder Wechselmedien sind weniger zuverlässig.
- Weitere Ausführungsartefakte wie Prefetch, Amcache, ShimCache und SRUM werden in der zentralen [Übersicht zur Windows-Forensik](./#programs-executed) behandelt.

### Shellbags

- Shellbags werden sowohl unter `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` als auch unter `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` gespeichert.<sup>[[1]](#references)</sup>
- Einträge in `NTUSER.DAT` sind besonders nützlich bei UNC-/Netzwerkzugriffen, während Windows Vista und höher Shellbags für lokale Ordner und Ordner auf Wechselmedien üblicherweise in `UsrClass.dat` speichert.
- Sie können das Vorhandensein und Durchsuchen von Ordnern sowie Ordneransichtseinstellungen belegen, selbst wenn der Ordner gelöscht wurde. Der Zugriff auf Archivdateien über den Explorer kann ebenfalls Shellbag-Spuren hinterlassen.<sup>[[1]](#references)</sup>
- Nicht jede Shellbag belegt einen erfolgreichen Ordnerzugriff. Gleichen Sie die Hinweise daher mit LNK-Dateien, Jump Lists, Zeitstempeln oder Volume-Zuordnungen ab.
- Verwenden Sie **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** oder **SBECmd** , um sie auszuwerten.

### <span class="translation-source-anchor" id="usb-information"></span>USB-Informationen

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: primäres Inventar der USB-Massenspeichergeräte (Hersteller, Produkt, Revision, Seriennummer/Geräteinstanz).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: umfassenderes Inventar der USB-Geräte, einschließlich Geräten ohne Speicherfunktion.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: In aktuellen Windows-10/11-Versionen finden sich hier wichtige gerätespezifische Zeitstempel des Lebenszyklus, etwa für Installation, Erstinstallation, letztes Anschließen und letztes Entfernen.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: Ordnet Volumes und Gerätebezeichnern Laufwerksbuchstaben bzw. Volume-GUIDs zu. Möglicherweise bleibt nur die letzte Zuordnung für einen bestimmten Laufwerksbuchstaben erhalten.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: nützlicher Ansatzpunkt für Volume-Seriennummern und Metadaten zu früheren Datenträgern.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: benutzerspezifischer Verlauf der Interaktion mit Laufwerksbuchstaben und Freigaben.<sup>[[2]](#references)</sup>
- Moderne Smartphones und Tablets, die über MTP/PTP verbunden sind, werden möglicherweise **nicht** unter `USBSTOR` angezeigt. Prüfen Sie auch `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` und `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Um ein Gerät einem Benutzer zuzuordnen, verfolgen Sie Geräte- oder Volume-Bezeichner bis zu benutzerspezifischen Artefakten zurück, etwa Shellbags, LNK-Dateien, Jump Lists, `RecentDocs` und `MountPoints2`.<sup>[[2]](#references)</sup>

Zur Korrelation mit protokollspezifischen Ereigniseinträgen siehe [Ereignisse zur USB-Geräteverfolgung](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Windows-Registrierungsforensik: Spickzettel 2026 – Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [USB-Geräteforensik unter Windows 10 und 11 – ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
