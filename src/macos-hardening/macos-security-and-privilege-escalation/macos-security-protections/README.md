# <span class="translation-source-anchor" id="macos-security-protections"></span>macOS-Sicherheitsschutzmaßnahmen

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Mit Gatekeeper ist üblicherweise die Kombination aus **Quarantäne + Gatekeeper + XProtect** gemeint, drei macOS-Sicherheitsmodule, die versuchen, **Benutzer daran zu hindern, potenziell schädliche heruntergeladene Software auszuführen**.

Weitere Informationen:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Prozesseinschränkungen

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP – System Integrity Protection


{{#ref}}
macos-sip.md
{{#endref}}

### Sandbox

Die macOS-Sandbox **beschränkt Anwendungen** , die innerhalb der Sandbox ausgeführt werden, auf die **zulässigen Aktionen, die im Sandbox-Profil festgelegt sind** , mit dem die App ausgeführt wird. Dadurch wird sichergestellt, dass **die Anwendung nur auf erwartete Ressourcen zugreift**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC – **Transparenz, Einwilligung und Kontrolle**

**TCC (Transparenz, Einwilligung und Kontrolle)** ist ein Sicherheitsframework. Es dient dazu, **die Berechtigungen von Anwendungen zu verwalten** , insbesondere indem ihr Zugriff auf sensible Funktionen geregelt wird. Dazu gehören beispielsweise **Ortungsdienste, Kontakte, Fotos, Mikrofon, Kamera, Bedienungshilfen und vollständiger Festplattenzugriff**. TCC stellt sicher, dass Apps erst nach ausdrücklicher Zustimmung der Benutzer auf diese Funktionen zugreifen können, und stärkt so den Datenschutz und die Kontrolle über persönliche Daten.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Start-/Umgebungsbeschränkungen und Trust Cache

Startbeschränkungen in macOS sind eine Sicherheitsfunktion, mit der sich **der Prozessstart regeln** lässt, indem festgelegt wird, **wer** einen Prozess starten darf, **wie** und **von wo aus**. Sie wurden mit macOS Ventura eingeführt und ordnen Systembinärdateien innerhalb eines **Trust Cache** Beschränkungskategorien zu. Für jede ausführbare Binärdatei sind **Regeln** für ihren **Start** festgelegt, darunter Beschränkungen für **sie selbst**, den **übergeordneten Prozess** und den **verantwortlichen Prozess** . Diese Funktionen wurden mit macOS Sonoma als **Umgebungsbeschränkungen** auf Apps von Drittanbietern ausgeweitet. Sie tragen dazu bei, potenzielle Systemausnutzungen einzudämmen, indem sie die Bedingungen für den Prozessstart regeln.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT – Malware Removal Tool

Das Malware Removal Tool (MRT) ist ein weiterer Bestandteil der macOS-Sicherheitsinfrastruktur. Wie der Name schon sagt, besteht die Hauptfunktion von MRT darin, **bekannte Malware von infizierten Systemen zu entfernen**.

Sobald Malware auf einem Mac erkannt wird (entweder durch XProtect oder auf andere Weise), kann MRT verwendet werden, um **die Malware automatisch zu entfernen**. MRT läuft unbemerkt im Hintergrund und wird in der Regel ausgeführt, wenn das System aktualisiert oder eine neue Malware-Definition heruntergeladen wird (die Regeln, anhand derer MRT Malware erkennt, scheinen sich innerhalb der Binärdatei zu befinden).

Obwohl sowohl XProtect als auch MRT zu den Sicherheitsmaßnahmen von macOS gehören, erfüllen sie unterschiedliche Funktionen:

- **XProtect** ist ein präventives Tool. Es **überprüft Dateien während des Downloads** (über bestimmte Apps). Erkennt es bekannte Arten von Malware, **verhindert es, dass die Datei geöffnet wird**, und beugt so einer Infektion des Systems von vornherein vor.
- **MRT** hingegen ist ein **reaktives Tool**. Es wird ausgeführt, nachdem Malware auf einem System erkannt wurde, und soll die schädliche Software entfernen, um das System zu bereinigen.

Die MRT-App befindet sich unter **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Verwaltung von Hintergrundaufgaben

**macOS** **benachrichtigt** jetzt jedes Mal, wenn ein Tool eine bekannte **Technik zur dauerhaften Ausführung von Code** verwendet (z. B. Anmeldeobjekte, Daemons usw.), damit Nutzer besser wissen, **welche Software dauerhaft aktiv ist**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Dies wird von einem **Daemon** unter `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` und einem **Agenten** unter `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup> ausgeführt.

**`backgroundtaskmanagementd`** erkennt, dass etwas in einem Ordner für dauerhafte Speicherung installiert wurde, indem es **FSEvents abruft** und dafür einige **Handler** erstellt.<sup>[[1]](#references)</sup>

Außerdem gibt es eine Plist-Datei mit **bekannten Anwendungen** , die häufig dauerhaft aktiv sind und von Apple gepflegt wird. Sie befindet sich unter: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Aufzählung

Mit dem Apple-CLI-Tool lassen sich **alle** konfigurierten Hintergrundobjekte auflisten:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Diese Informationen lassen sich außerdem mit [**DumpBTM**](https://github.com/objective-see/DumpBTM) auflisten.<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Diese Informationen werden unter **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** gespeichert, und für das Terminal ist FDA erforderlich.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Manipulation von BTM

Wird eine neue dauerhafte Speicherung gefunden, wird ein Ereignis des Typs **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** ausgelöst. Jede Möglichkeit, dieses **Ereignis** daran zu **hindern** , gesendet zu werden, oder den **Agenten daran zu hindern, den Nutzer zu benachrichtigen** , hilft einem Angreifer dabei, BTM zu _**umgehen**_ .<sup>[[1]](#references)</sup>

- **Datenbank zurücksetzen**: Mit dem folgenden Befehl wird die Datenbank zurückgesetzt (sie sollte dadurch von Grund auf neu erstellt werden). Danach werden jedoch **bis zum Neustart des Systems keine neuen Warnungen zu dauerhaften Speicherungen angezeigt**.<sup>[[1]](#references)</sup>
  - Dazu sind **Root-Rechte** erforderlich.

```bash
# Reset the database
sfltool resettbtm
```

- **Agent stoppen**: Der Agent kann durch ein Stoppsignal angehalten werden, sodass er den Nutzer **bei neuen Erkennungen nicht benachrichtigt** .<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Fehler**: Wenn der **Prozess, der die dauerhafte Speicherung erstellt hat, unmittelbar danach beendet wird**, versucht der Daemon, **Informationen** darüber abzurufen, **scheitert** und kann das Ereignis, das auf ein neues dauerhaft aktives Objekt hinweist, **nicht senden** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [OBTS v6.0: „Demystifying (& Bypassing) macOS's Background Task Management“ – Patrick Wardle & Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Neues (Entwickler-)Tool: „DumpBTM“ – Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Anmeldeobjekte und Hintergrundaufgaben auf dem Mac verwalten – Apple Platform Deployment](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
