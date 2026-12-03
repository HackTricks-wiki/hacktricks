# macOS-Sandbox

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Die macOS-Sandbox (ursprünglich Seatbelt genannt) **beschränkt Anwendungen** , die innerhalb der Sandbox ausgeführt werden, auf die **zulässigen Aktionen, die im Sandbox-Profil festgelegt sind** , mit dem die App ausgeführt wird. Dadurch wird sichergestellt, dass **die Anwendung nur auf erwartete Ressourcen zugreift**.

Jede App mit der **Berechtigung** **`com.apple.security.app-sandbox`** wird innerhalb der Sandbox ausgeführt. **Apple-Binärdateien** werden üblicherweise innerhalb einer Sandbox ausgeführt, und alle Anwendungen aus dem **App Store verfügen über diese Berechtigung**. Daher werden mehrere Anwendungen innerhalb der Sandbox ausgeführt.<sup>[[4]](#references)</sup>

Um zu kontrollieren, was ein Prozess tun darf oder nicht, verfügt die **Sandbox über Hooks** für nahezu jeden Vorgang, den ein Prozess versuchen könnte (einschließlich der meisten Systemaufrufe), und verwendet dafür **MACF**. **Je nach** den **Berechtigungen** der App kann die Sandbox dem Prozess jedoch mehr Spielraum gewähren.

Einige wichtige Komponenten der Sandbox sind:

- Die **Kernel-Erweiterung** `/System/Library/Extensions/Sandbox.kext`
- Das **private Framework** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- Ein im Userland ausgeführter **Daemon** `/usr/libexec/sandboxd`
- Die **Container** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Container

Jede Anwendung in einer Sandbox verfügt über einen eigenen Container unter `~/Library/Containers/{CFBundleIdentifier}`:

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

Im Ordner der jeweiligen Bundle-ID finden Sie die **Plist-Datei** und das **Datenverzeichnis** der App mit einer Struktur, die dem Benutzerordner nachempfunden ist:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Beachten Sie, dass die Symlinks zwar dazu dienen, die Sandbox zu „verlassen“ und auf andere Ordner zuzugreifen, die App dafür aber weiterhin **über die erforderlichen Berechtigungen** verfügen muss, um darauf zuzugreifen. Diese Berechtigungen sind in der **`.plist`** unter `RedirectablePaths` festgelegt.

**`SandboxProfileData`** sind die kompilierten Sandbox-Profile als CFData, in B64 kodiert.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Alles, was von einer Anwendung in einer Sandbox erstellt oder geändert wird, erhält das **Quarantäneattribut**. Dadurch kann ein Ausbruch aus der Sandbox verhindert werden: Wenn die Anwendung versucht, mit **`open`** etwas auszuführen, wird Gatekeeper ausgelöst.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Sandbox-Profile

Sandbox-Profile sind Konfigurationsdateien, die festlegen, was in der jeweiligen **Sandbox** **erlaubt bzw. verboten** ist. Sie verwenden die **Sandbox Profile Language (SBPL)**, die auf der Programmiersprache [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>) basiert.

Hier finden Sie ein Beispiel:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Lesen Sie diese [**Recherche**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/), um **weitere Aktionen zu finden, die zugelassen oder verweigert werden können.**<sup>[[5]](#references)</sup>
>
> Beachten Sie, dass in der kompilierten Version eines Profils die Namen der Vorgänge durch ihre Einträge in einem Array ersetzt werden, das der dylib und dem kext bekannt ist. Dadurch ist die kompilierte Version kürzer und schwerer zu lesen.

Wichtige **Systemdienste** laufen ebenfalls in ihrer eigenen, benutzerdefinierten **Sandbox** , beispielsweise der Dienst `mdnsresponder`. Diese benutzerdefinierten **Sandbox-Profile** finden Sie unter:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Andere Sandbox-Profile können unter [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles) überprüft werden.
- Unter iOS befinden sich die Plattformprofile innerhalb der Sandbox `.kext`, innerhalb von `_platform_profile_data` in der Binärdatei.

Apps aus dem **App Store** verwenden das **Profil** **`/System/Library/Sandbox/Profiles/application.sb`**. In diesem Profil können Sie überprüfen, wie Berechtigungen wie **`com.apple.security.network.server`** einem Prozess die Netzwerknutzung ermöglichen.

Einige **Apple-Daemon-Dienste** verwenden dann andere Profile, die sich unter `/System/Library/Sandbox/Profiles/*.sb` oder `/usr/share/sandbox/*.sb` befinden. Diese Sandboxes werden in der Hauptfunktion angewendet, die die API `sandbox_init_XXX` aufruft.<sup>[[3]](#references)</sup>

**SIP** ist ein Sandbox-Profil namens platform_profile in `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Beispiele für Sandbox-Profile

Um eine Anwendung mit einem **bestimmten Sandbox-Profil** zu starten, können Sie Folgendes verwenden:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Beachten Sie, dass von **Apple entwickelter** **Software** , die unter **Windows** ausgeführt wird, **keine zusätzlichen Sicherheitsvorkehrungen** getroffen werden, etwa eine Anwendungs-Sandbox.

Beispiele für Umgehungen:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (sie können Dateien außerhalb der Sandbox schreiben, deren Name mit `~$` beginnt).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Sandbox-Analyse

#### <span class="translation-source-anchor" id="via-profile"></span>Über ein Profil

Es ist möglich, alle Prüfungen der Sandbox bei jeder überprüften Aktion nachzuverfolgen. Erstellen Sie dazu einfach das folgende Profil:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Führen Sie anschließend einfach etwas mit diesem Profil aus:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

Unter `/tmp/trace.out` können Sie jede einzelne Sandbox-Prüfung sehen, die bei jedem Aufruf durchgeführt wurde (also viele Duplikate).

Die Sandbox lässt sich auch mit dem Parameter **`-t`** nachverfolgen: `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Über die API

Die von `libsystem_sandbox.dylib` exportierte Funktion `sandbox_set_trace_path` ermöglicht die Angabe eines Dateinamens, in den Sandbox-Prüfungen geschrieben werden.\
Ähnliches ist auch möglich, indem Sie `sandbox_vtrace_enable()` aufrufen und anschließend die Fehlerprotokolle aus dem Puffer mit `sandbox_vtrace_report()` abrufen.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Sandbox-Überprüfung

`libsandbox.dylib` exportiert eine Funktion namens sandbox_inspect_pid, die eine Liste des Sandbox-Status eines Prozesses (einschließlich Erweiterungen) liefert. Diese Funktion können jedoch nur Plattform-Binärdateien verwenden.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Sandbox-Profile für macOS und iOS

macOS speichert System-Sandbox-Profile an zwei Orten: **/usr/share/sandbox/** und **/System/Library/Sandbox/Profiles**.

Wenn eine Drittanbieteranwendung außerdem die Berechtigung _**com.apple.security.app-sandbox**_ besitzt, wendet das System auf diesen Prozess das Profil **/System/Library/Sandbox/Profiles/application.sb** an.

Unter iOS wird das Standardprofil **container** genannt, und uns liegt keine SBPL-Textdarstellung vor. Im Arbeitsspeicher wird diese Sandbox für jede Berechtigung als binärer Allow/Deny-Baum dargestellt.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>Benutzerdefiniertes SBPL in App-Store-Apps

Unternehmen könnten ihre Apps möglicherweise **mit benutzerdefinierten Sandbox-Profilen** ausführen lassen (anstelle des Standardprofils). Dazu müssen sie die Berechtigung **`com.apple.security.temporary-exception.sbpl`** verwenden, die von Apple autorisiert werden muss.

Die Definition dieser Berechtigung lässt sich hier überprüfen: **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Damit wird **die Zeichenfolge nach dieser Berechtigung ausgewertet** und als Sandbox-Profil verwendet.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Kompilieren und Dekompilieren eines Sandbox-Profils

Das Tool **`sandbox-exec`** verwendet die Funktionen `sandbox_compile_*` aus `libsandbox.dylib`. Die wichtigsten exportierten Funktionen sind: `sandbox_compile_file` (erwartet einen Dateipfad, Parameter `-f`), `sandbox_compile_string` (erwartet eine Zeichenfolge, Parameter `-p`), `sandbox_compile_name` (erwartet den Namen eines Containers, Parameter `-n`), `sandbox_compile_entitlements` (erwartet eine Entitlements-Plist).

Diese rückentwickelte und [**quelloffene Version des Tools sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) ermöglicht es, mit **`sandbox-exec`** das kompilierte Sandbox-Profil in eine Datei schreiben zu lassen.

Um einen Prozess in einem Container einzuschränken, könnte er außerdem `sandbox_spawnattrs_set[container/profilename]` aufrufen und einen Container oder ein vorhandenes Profil übergeben.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Sandbox debuggen und umgehen

Unter macOS müssen Prozesse – anders als unter iOS, wo der Kernel sie von Anfang an in einer Sandbox ausführt – **der Sandbox aktiv beitreten**. Das bedeutet, dass ein Prozess unter macOS erst dann durch die Sandbox eingeschränkt wird, wenn er sich aktiv dafür entscheidet, ihr beizutreten; App-Store-Apps werden jedoch immer in einer Sandbox ausgeführt.

Prozesse werden im Userspace beim Start automatisch in einer Sandbox ausgeführt, wenn sie die Berechtigung `com.apple.security.app-sandbox` besitzen. Eine ausführliche Erklärung dieses Vorgangs finden Sie hier:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Sandbox-Erweiterungen**

Erweiterungen ermöglichen es, einem Objekt zusätzliche Berechtigungen zu erteilen. Sie werden durch den Aufruf einer der folgenden Funktionen vergeben:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Die Erweiterungen werden im zweiten MACF-Label-Slot gespeichert, auf den über die Prozess-Credentials zugegriffen werden kann. Mit folgendem **`sbtool`** lassen sich diese Informationen abrufen.

Beachten Sie, dass Erweiterungen üblicherweise von dazu berechtigten Prozessen vergeben werden. Beispielsweise erteilt `tccd` das Erweiterungstoken `com.apple.tcc.kTCCServicePhotos`, wenn ein Prozess in einer XPC-Nachricht versucht hat, auf Fotos zuzugreifen, und der Zugriff erlaubt wurde. Anschließend muss der Prozess das Erweiterungstoken verwenden, damit es ihm hinzugefügt wird.\
Beachten Sie, dass Erweiterungstoken lange Hexadezimalzeichenfolgen sind, die die erteilten Berechtigungen codieren. Allerdings ist darin keine zulässige PID fest codiert. Das bedeutet, dass jedes Verfahren mit Zugriff auf das Token dieses **von mehreren Prozessen verwenden lassen** kann.

Beachten Sie außerdem, dass Erweiterungen eng mit Berechtigungen verknüpft sind. Bestimmte Berechtigungen können daher bestimmte Erweiterungen automatisch gewähren.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**PID-Berechtigungen überprüfen**

[**Demnach**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s) können die Funktionen **`sandbox_check`** (ein `__mac_syscall`) überprüfen, **ob eine Operation** von der Sandbox für eine bestimmte PID zugelassen wird, ein Audit-Token oder eine eindeutige ID.<sup>[[8]](#references)</sup>

Das [**Tool sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (hier [kompiliert zu finden](https://newosxbook.com/articles/hitsb.html)) kann prüfen, ob ein PID bestimmte Aktionen ausführen kann:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[ent]sperren

Es ist auch möglich, die Sandbox mit den Funktionen `sandbox_suspend` und `sandbox_unsuspend` aus `libsystem_sandbox.dylib` anzuhalten und fortzusetzen.

Beachte, dass zum Aufrufen der Anhaltefunktion bestimmte Berechtigungen überprüft werden, um den Aufrufer dazu zu autorisieren, beispielsweise:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Dieser Systemaufruf (#381) erwartet als erstes Argument eine Zeichenfolge, die das auszuführende Modul angibt, und als zweites Argument einen Code, der die auszuführende Funktion angibt. Das dritte Argument hängt dann von der ausgeführten Funktion ab.<sup>[[2]](#references)</sup>

Der Aufruf der Funktion `___sandbox_ms` umschließt `mac_syscall` und gibt im ersten Argument `"Sandbox"` an, genau wie `___sandbox_msp` ein Wrapper für `mac_set_proc` (#387) ist. Einige der unterstützten Codes von `___sandbox_ms` sind in dieser Tabelle aufgeführt:

- **set_profile (#0)**: Wendet ein kompiliertes oder benanntes Profil auf einen Prozess an.
- **platform_policy (#1)**: Erzwingt plattformspezifische Richtlinienprüfungen (unterscheidet sich zwischen macOS und iOS).
- **check_sandbox (#2)**: Führt eine manuelle Prüfung eines bestimmten Sandbox-Vorgangs durch.
- **note (#3)**: Fügt einer Sandbox eine Anmerkung hinzu.
- **container (#4)**: Fügt einer Sandbox eine Anmerkung hinzu, üblicherweise zum Debuggen oder zur Identifizierung.
- **extension_issue (#5)**: Erstellt eine neue Erweiterung für einen Prozess.
- **extension_consume (#6)**: Verbraucht eine angegebene Erweiterung.
- **extension_release (#7)**: Gibt den Speicher frei, der einer verbrauchten Erweiterung zugeordnet ist.
- **extension_update_file (#8)**: Ändert Parameter einer vorhandenen Dateierweiterung innerhalb der Sandbox.
- **extension_twiddle (#9)**: Passt eine vorhandene Dateierweiterung an oder ändert sie (z. B. TextEdit, rtf, rtfd).
- **suspend (#10)**: Hält vorübergehend alle Sandbox-Prüfungen an (erfordert entsprechende Berechtigungen).
- **unsuspend (#11)**: Setzt alle zuvor angehaltenen Sandbox-Prüfungen fort.
- **passthrough_access (#12)**: Ermöglicht den direkten Durchgriff auf eine Ressource und umgeht dabei Sandbox-Prüfungen.
- **set_container_path (#13)**: (nur iOS) Legt einen Containerpfad für eine App-Gruppe oder eine Signatur-ID fest.
- **container_map (#14)**: (nur iOS) Ruft einen Containerpfad von `containermanagerd` ab.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Legt Metadaten im Benutzermodus in der Sandbox fest.
- **inspect (#16)**: Stellt Debugging-Informationen zu einem Sandbox-Prozess bereit.
- **dump (#18)**: (macOS 11) Gibt das aktuelle Profil einer Sandbox zur Analyse aus.
- **vtrace (#19)**: Sandbox-Vorgänge zur Überwachung oder Fehlerbehebung nachverfolgen.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Benannte Profile deaktivieren (z. B. `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Mehrere `sandbox_check`-Vorgänge in einem einzigen Aufruf ausführen.
- **reference_retain_by_audit_token (#28)**: Eine Referenz für ein Audit-Token zur Verwendung bei Sandbox-Prüfungen erstellen.
- **reference_release (#29)**: Eine zuvor gespeicherte Referenz auf ein Audit-Token freigeben.
- **rootless_allows_task_for_pid (#30)**: Überprüfen, ob `task_for_pid` zulässig ist (ähnlich den `csr`-Prüfungen).
- **rootless_whitelist_push (#31)**: (macOS) Eine Manifestdatei für den Systemintegritätsschutz (SIP) anwenden.
- **rootless_whitelist_check (preflight) (#32)**: Die SIP-Manifestdatei vor der Ausführung überprüfen.
- **rootless_protected_volume (#33)**: (macOS) SIP-Schutz auf ein Laufwerk oder eine Partition anwenden.
- **rootless_mkdir_protected (#34)**: SIP-/DataVault-Schutz auf einen Verzeichniserstellungsvorgang anwenden.

## Sandbox.kext

Beachten Sie, dass die Kernel-Erweiterung in iOS **alle Profile fest codiert** im Segment `__TEXT.__const` enthält, damit sie nicht geändert werden können. Im Folgenden sind einige interessante Funktionen der Kernel-Erweiterung aufgeführt:

- **`hook_policy_init`**: Diese Funktion klinkt sich in `mpo_policy_init` ein und wird nach `mac_policy_register` aufgerufen. Sie führt den Großteil der Initialisierung der Sandbox durch. Außerdem initialisiert sie SIP.
- **`hook_policy_initbsd`**: Diese Funktion richtet die sysctl-Schnittstelle ein, indem sie `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` und `security.mac.sandbox.debug_mode` registriert (wenn mit `PE_i_can_has_debugger` gestartet wurde).
- **`hook_policy_syscall`**: Diese Funktion wird von `mac_syscall` aufgerufen, wobei „Sandbox“ das erste Argument und ein Code, der den Vorgang angibt, das zweite Argument ist. Mithilfe einer switch-Anweisung wird anhand des angeforderten Codes der auszuführende Code ermittelt.

### MACF-Hooks

**`Sandbox.kext`** verwendet über MACF mehr als hundert Hooks. Die meisten Hooks prüfen lediglich einige triviale Fälle, in denen die Aktion ausgeführt werden kann, wenn sie nicht ; andernfalls rufen sie **`cred_sb_evalutate`** mit den **Credentials** aus MACF, einer Nummer für den auszuführenden **Vorgang** und einem **Puffer** für die Ausgabe auf.<sup>[[1]](#references)</sup>

Ein gutes Beispiel dafür ist die Funktion **`_mpo_file_check_mmap`** , die **`mmap`** abfängt und zunächst prüft, ob der neue Speicher beschreibbar sein wird (und andernfalls die Ausführung zulässt), anschließend prüft sie, ob der Speicher für den dyld Shared Cache verwendet wird, und lässt die Ausführung gegebenenfalls zu. Schließlich ruft sie **`sb_evaluate_internal`** (oder einen seiner Wrapper) auf, um weitere Berechtigungsprüfungen durchzuführen.

Darüber hinaus gibt es unter den Hunderten von Hooks, die Sandbox verwendet, drei besonders interessante:

- `mpo_proc_check_for`: Wendet das Profil bei Bedarf an, sofern es nicht bereits angewendet wurde.
- `mpo_vnode_check_exec`: Wird aufgerufen, wenn ein Prozess die zugehörige Binärdatei lädt. Anschließend werden das Profil geprüft und Ausführungen mit SUID/SGID untersagt.
- `mpo_cred_label_update_execve`: Wird aufgerufen, wenn das Label zugewiesen wird. Dies ist die längste Funktion, da sie aufgerufen wird, nachdem die Binärdatei vollständig geladen wurde, aber bevor sie ausgeführt wird. Sie führt unter anderem Aktionen wie das Erstellen des Sandbox-Objekts, das Anhängen der Sandbox-Struktur an die kauth-Credentials und das Entziehen des Zugriffs auf Mach-Ports aus …

Beachten Sie, dass **`_cred_sb_evalutate`** ein Wrapper für **`sb_evaluate_internal`** ist und diese Funktion die übergebenen Anmeldedaten entgegennimmt und anschließend die Auswertung mithilfe der Funktion **`eval`** durchführt, die üblicherweise das **Plattformprofil** auswertet, das standardmäßig auf alle Prozesse angewendet wird, und anschließend das **spezifische Prozessprofil**. Beachten Sie, dass das Plattformprofil eine der Hauptkomponenten von **SIP** in macOS ist.

## Sandboxd

Sandbox verfügt außerdem über einen Benutzer-Daemon, der den XPC-Mach-Dienst `com.apple.sandboxd` bereitstellt und den speziellen Port 14 (`HOST_SEATBELT_PORT`) bindet, über den die Kernel-Erweiterung mit ihm kommuniziert. Er stellt einige Funktionen über MIG bereit.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [XNU — `security/mac_policy.h` (MACF-Hooks, die von der Sandbox-Kernel-Erweiterung registriert werden)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, der Einstiegspunkt hinter `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [Manpage zu `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — App-Sandbox](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Apple-Sandbox-Leitfaden v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Ausbruch aus der Mac-Sandbox](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Ausbruch aus der MacOS-Sandbox von Office365](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG – Die Apple-Sandbox: Tiefer hinein in den Morast – Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
