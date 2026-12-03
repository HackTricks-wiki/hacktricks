# <span class="translation-source-anchor" id="macos-office-sandbox-bypasses"></span>Umgehungen der macOS-Office-Sandbox

{{#include ../../../../../banners/hacktricks-training.md}}

Im Folgenden werden **historische Sandbox-Ausbrüche aus Microsoft Office für Mac** beschrieben. Sie dokumentieren wiederverwendbare Fehler an Vertrauensgrenzen. Bei gepatchten Office-/macOS-Kombinationen sollte jedoch nicht ohne Reproduktion der exakten Version und Richtlinie von einer Verwundbarkeit ausgegangen werden.

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-launchagents"></span>Umgehung der Word-Sandbox über LaunchAgents

Die betroffene Anwendung verwendete eine benutzerdefinierte Sandbox-Regel über `com.apple.security.temporary-exception.sbpl`. Sie erlaubte reguläre Dateien, deren Basisname mit `~$` begann: `(require-any (require-all (vnode-type REGULAR-FILE) (regex #"(^|/)~$[^/]+$")))`.<sup>[[1]](#references)</sup>

Daher war das Entkommen so einfach wie das **Schreiben eines `plist`** -LaunchAgents unter `~/Library/LaunchAgents/~$escape.plist`.

Den [**Originalbericht finden Sie hier**](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zip"></span>Umgehung der Word-Sandbox über Login-Objekte und ZIP-Dateien

Denken Sie daran: Seit dem ersten Ausbruch kann Word beliebige Dateien schreiben, deren Name mit `~$` beginnt. Nach dem Patch für die vorherige Schwachstelle war es jedoch nicht mehr möglich, in `/Library/Application Scripts` oder `/Library/LaunchAgents` zu schreiben.

Die betroffene Sandbox erlaubte das Erstellen eines **Login-Objekts**, das beim Anmelden des Benutzers gestartet wird. Der demonstrierte Weg erforderte eine zulässig signierte bzw. notarisierte Anwendung und erlaubte keine beliebigen Argumente. Daher reichte es nicht aus, `bash` mit einem Reverse-Shell-Argument hinzuzufügen.<sup>[[2]](#references)</sup>

Nach der vorherigen Sandbox-Umgehung deaktivierte Microsoft die Möglichkeit, Dateien in `~/Library/LaunchAgents` zu schreiben. Es wurde jedoch entdeckt, dass das **Hinzufügen einer ZIP-Datei als Login-Objekt** dazu führt, dass das `Archive Utility` sie einfach an ihrem aktuellen Speicherort **entpackt** . Da der Ordner `LaunchAgents` unter `~/Library` standardmäßig nicht angelegt wird, war es also möglich, eine plist-Datei unter **`LaunchAgents/~$escape.plist` zu zippen** und die ZIP-Datei unter **`~/Library`** **abzulegen** , sodass sie beim Entpacken am Zielort für die Persistenz landete.

Den [**Originalbericht finden Sie hier**](https://objective-see.org/blog/blog_0x4B.html).<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-via-login-items-and-zshenv"></span>Umgehung der Word-Sandbox über Login-Objekte und .zshenv

(Denken Sie daran: Seit dem ersten Ausbruch kann Word beliebige Dateien schreiben, deren Name mit `~$` beginnt.)

Die vorherige Methode hatte jedoch eine Einschränkung: Wenn der Ordner **`~/Library/LaunchAgents`** bereits existierte, weil ihn eine andere Software angelegt hatte, schlug sie fehl. Deshalb wurde hierfür eine andere Kette mit Login-Objekten entdeckt.

Ein Angreifer konnte **`.bash_profile`** und **`.zshenv`** mit der Payload erstellen und sie archivieren, und die ZIP-Datei im Home-Verzeichnis des **Opfers** als **`~/~$escape.zip`** ablegen.

Fügen Sie dann die ZIP-Datei und **Terminal** als Login-Objekte hinzu. Bei der nächsten Anmeldung extrahiert das Archivierungsprogramm die Punktdateien in das Home-Verzeichnis des Benutzers, und die Shell von Terminal wertet die zutreffende Startdatei aus (`.bash_profile` für den demonstrierten Bash-Weg oder `.zshenv` für Zsh).<sup>[[3]](#references)</sup>

Den [**Originalbericht finden Sie hier**](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-env-variables"></span>Umgehung der Word-Sandbox mit Open und Umgebungsvariablen

Sandbox-Prozesse konnten weiterhin über **`open`** den Start von Anwendungen anfordern. Die gestartete Anwendung wurde in ihrem eigenen Sicherheitskontext ausgeführt und übernahm nicht exakt das Sandbox-Profil von Word.<sup>[[4]](#references)</sup>

Das betroffene Dienstprogramm `open` verfügte über die Option **`--env`** , mit der sich Umgebungsvariablen übergeben ließen. Der Exploit erstellte `.zshenv` innerhalb der Sandbox, setzte `HOME` auf dieses Verzeichnis und startete Terminal, sodass Zsh die Datei auswertete. Die gemeldete Angriffskette setzte außerdem die falsch geschriebene private Variable `__OSINSTALL_ENVIROMENT`; bewahre diese exakte Schreibweise bei der Wiedergabe des historischen PoC.<sup>[[4]](#references)</sup>

Sieh dir [**hier den Originalbericht**](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/) an.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="word-sandbox-bypass-with-open-and-stdin"></span>Word-Sandbox-Umgehung mit Open und stdin

Das Dienstprogramm **`open`** unterstützte auch den Parameter **`--stdin`** (und nach der vorherigen Umgehung war die Verwendung von `--env` nicht mehr möglich).

Obwohl Apples Python-Anwendung eine unter Quarantäne gestellte Skriptdatei ablehnte, konnte der anfällige Arbeitsablauf dasselbe Skript über die Standardeingabe einspeisen und so die dateibasierte Quarantäneprüfung umgehen:<sup>[[5]](#references)</sup>

1. Lege eine Datei **`~$exploit.py`** mit beliebigen Python-Befehlen ab.
2. Führe `open --stdin='~$exploit.py' -a Python` aus. Die gestartete Python-Anwendung erhält den abgelegten Code über die Standardeingabe und läuft in den anfälligen Versionen außerhalb der Word-Sandbox, da LaunchServices sie unter `launchd` startet.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Ausbruch aus der Sandbox – Microsoft Office unter macOS](https://www.mdsec.co.uk/2018/08/escaping-the-sandbox-microsoft-office-on-macos/)
- [2] [Office-Drama unter macOS](https://objective-see.org/blog/blog_0x4B.html)
- [3] [Umgehung der macOS-Sandbox von Office 365](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [4] [Technische Analyse von CVE-2021-30864](https://perception-point.io/blog/technical-analysis-of-cve-2021-30864/)
- [5] [Aufdeckung einer Sicherheitslücke zur Umgehung der macOS-App-Sandbox: Ein genauer Blick auf CVE-2022-26706 – Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2022/07/13/uncovering-a-macos-app-sandbox-escape-vulnerability-a-deep-dive-into-cve-2022-26706/)

{{#include ../../../../../banners/hacktricks-training.md}}
