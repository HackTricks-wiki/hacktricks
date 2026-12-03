# <span class="translation-source-anchor" id="macos---amfi---applemobilefileintegrity"></span>macOS – AMFI – AppleMobileFileIntegrity

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="applemobilefileintegritykext-and-amfid"></span>AppleMobileFileIntegrity.kext und amfid

Der Schwerpunkt liegt auf der Durchsetzung der Integrität des auf dem System ausgeführten Codes und der Bereitstellung der Logik hinter der Überprüfung von Codesignaturen durch XNU. Außerdem kann es Berechtigungen prüfen und andere sensible Aufgaben übernehmen, etwa Debugging zulassen oder Task-Ports abrufen.

Bei einigen Vorgängen bevorzugt das Kext außerdem, den im Userspace laufenden Daemon `/usr/libexec/amfid` zu kontaktieren. Dieses Vertrauensverhältnis wurde bei mehreren Jailbreaks missbraucht.

In neueren macOS-Versionen ist AMFI nicht mehr bequem als eigenständiges Kext auf dem Datenträger verfügbar. Für das Reverse Engineering arbeitet man daher in der Regel mit dem **Kernelcache** oder einem **KDK** , anstatt `/System/Library/Extensions` zu durchsuchen.

AMFI verwendet **MACF** -Richtlinien und registriert seine Hooks unmittelbar nach dem Start. Wird das Laden verhindert oder AMFI entladen, kann dies außerdem eine Kernel-Panik auslösen. Es gibt jedoch einige Boot-Argumente, mit denen sich AMFI schwächen lässt:

- `amfi_unrestricted_task_for_pid`: Ermöglicht task_for_pid ohne die erforderlichen Berechtigungen
- `amfi_allow_any_signature`: Beliebige Codesignaturen zulassen
- `cs_enforcement_disable`: Systemweites Argument zum Deaktivieren der Durchsetzung von Codesignaturen
- `amfi_prevent_old_entitled_platform_binaries`: Plattform-Binärdateien mit Berechtigungen ungültig machen
- `amfi_get_out_of_my_way`: Deaktiviert AMFI vollständig

Dies sind einige der MACF-Richtlinien, die registriert werden:<sup>[[1]](#references)</sup>

- **`cred_check_label_update_execve:`** Die Aktualisierung des Labels wird durchgeführt und 1 zurückgegeben
- **`cred_label_associate`**: Aktualisiert den MAC-Label-Slot von AMFI mit dem Label
- **`cred_label_destroy`**: Entfernt den MAC-Label-Slot von AMFI
- **`cred_label_init`**: Setzt den Wert 0 in den MAC-Label-Slot von AMFI
- **`cred_label_update_execve`:** Prüft die Berechtigungen des Prozesses, um festzustellen, ob dieser die Labels ändern darf.
- **`file_check_mmap`:** Prüft, ob mmap Speicher bezieht und als ausführbar markiert. In diesem Fall wird geprüft, ob eine Bibliotheksvalidierung erforderlich ist; falls ja, wird die entsprechende Funktion aufgerufen.
- **`file_check_library_validation`**: Ruft die Bibliotheksvalidierungsfunktion auf, die unter anderem prüft, ob eine Plattform-Binärdatei eine weitere Plattform-Binärdatei lädt oder ob der Prozess und die neu geladene Datei dieselbe TeamID haben. Bestimmte Berechtigungen erlauben auch das Laden beliebiger Bibliotheken.
- **`policy_initbsd`**: Richtet vertrauenswürdige NVRAM-Schlüssel ein
- **`policy_syscall`**: Prüft DYLD-Richtlinien, etwa ob die Binärdatei uneingeschränkte Segmente hat und ob Umgebungsvariablen zugelassen werden sollen … Dies wird auch aufgerufen, wenn ein Prozess über `amfi_check_dyld_policy_self()` gestartet wird.
- **`proc_check_inherit_ipc_ports`**: Prüft, ob andere Prozesse ihre SEND-Rechte am Task-Port eines Prozesses behalten sollen, wenn dieser eine neue Binärdatei ausführt. Plattform-Binärdateien sind zugelassen, ebenso Binärdateien mit der Berechtigung `get-task-allow`, der Berechtigung `task_for_pid-allow` und derselben TeamID.
- **`proc_check_expose_task`**: Setzt Berechtigungen durch
- **`amfi_exc_action_check_exception_send`**: Eine Ausnahmemeldung wird an den Debugger gesendet
- **`amfi_exc_action_label_associate & amfi_exc_action_label_copy/populate & amfi_exc_action_label_destroy & amfi_exc_action_label_init & amfi_exc_action_label_update`**: Lebenszyklus von Labels bei der Ausnahmebehandlung (Debugging)
- **`proc_check_get_task`**: Prüft Berechtigungen wie `get-task-allow`, die anderen Prozessen den Zugriff auf den Task-Port ermöglichen, und `task_for_pid-allow`, die dem Prozess den Zugriff auf die Task-Ports anderer Prozesse erlauben. Wenn keine der beiden Berechtigungen vorliegt, wird `amfid permitunrestricteddebugging` aufgerufen, um zu prüfen, ob dies zulässig ist.
- **`proc_check_mprotect`**: Wird verweigert, wenn `mprotect` mit dem Flag `VM_PROT_TRUSTED` aufgerufen wird, das angibt, dass der Bereich so behandelt werden muss, als hätte er eine gültige Codesignatur.
- **`vnode_check_exec`**: Wird aufgerufen, wenn ausführbare Dateien in den Arbeitsspeicher geladen werden, und setzt `cs_hard | cs_kill`, wodurch der Prozess beendet wird, wenn eine der Seiten ungültig wird<sup>[[2]](#references)</sup>
- **`vnode_check_getextattr`**: macOS: Prüft `com.apple.root.installed` und `isVnodeQuarantined()`
- **`vnode_check_setextattr`**: Wie get + Berechtigung com.apple.private.allow-bless und internal-installer-equivalent
- **`vnode_check_signature`**: Code, der XNU aufruft, um die Codesignatur anhand von Berechtigungen, dem Trust Cache und `amfid` zu prüfen<sup>[[3]](#references)</sup>
- **`proc_check_run_cs_invalid`**: Fängt Aufrufe von `ptrace()` ab (`PT_ATTACH` und `PT_TRACE_ME`). Es wird geprüft, ob eine der Berechtigungen `get-task-allow`, `run-invalid-allow` und `run-unsigned-code` vorliegt; falls keine vorliegt, wird geprüft, ob Debugging zulässig ist.
- **`proc_check_map_anon`**: Wird mmap mit dem Flag **`MAP_JIT`** aufgerufen, prüft AMFI die Berechtigung `dynamic-codesigning`.

`AMFI.kext` stellt außerdem eine API für andere Kernel-Erweiterungen bereit; seine Abhängigkeiten lassen sich mit folgendem Befehl ermitteln:

```bash
kextstat | grep " 19 " | cut -c2-5,50- | cut -d '(' -f1
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
   8   com.apple.kec.corecrypto
  19   com.apple.driver.AppleMobileFileIntegrity
  22   com.apple.security.sandbox
  24   com.apple.AppleSystemPolicy
  67   com.apple.iokit.IOUSBHostFamily
  70   com.apple.driver.AppleUSBTDM
  71   com.apple.driver.AppleSEPKeyStore
  74   com.apple.iokit.EndpointSecurity
  81   com.apple.iokit.IOUserEthernet
 101   com.apple.iokit.IO80211Family
 102   com.apple.driver.AppleBCMWLANCore
 118   com.apple.driver.AppleEmbeddedUSBHost
 134   com.apple.iokit.IOGPUFamily
 135   com.apple.AGXG13X
 137   com.apple.iokit.IOMobileGraphicsFamily
 138   com.apple.iokit.IOMobileGraphicsFamily-DCP
 162   com.apple.iokit.IONVMeFamily
```

## amfid

Dieser Daemon läuft im Benutzermodus und wird von `AMFI.kext` verwendet, um Codesignaturen im Benutzermodus zu prüfen.\
Damit `AMFI.kext` mit dem Daemon kommunizieren kann, verwendet es Mach-Nachrichten über den Port `HOST_AMFID_PORT`, den speziellen Port `18`.

Beachten Sie, dass es unter macOS nicht mehr möglich ist, dass Root-Prozesse spezielle Ports übernehmen, da diese durch `SIP` geschützt sind und nur launchd darauf zugreifen kann. Unter iOS wird geprüft, ob der Prozess, der die Antwort zurücksendet, den für `amfid` fest codierten CDHash besitzt.

Durch Debugging und Setzen eines Haltepunkts in `mach_msg` lässt sich erkennen, wann `amfid` zur Prüfung einer Binärdatei aufgefordert wird und welche Antwort es zurückgibt.

Nach dem Empfang einer Nachricht über den speziellen Port wird **MIG** verwendet, um jede Funktion an die jeweils aufgerufene Funktion weiterzuleiten. Die wichtigsten Funktionen wurden im Buch zurückentwickelt und erläutert.

### <span class="translation-source-anchor" id="dyld-policy-and-library-validation"></span>DYLD-Richtlinie und Bibliotheksvalidierung

Neuere Versionen von `dyld` rufen sehr früh in `configureProcessRestrictions()` `amfi_check_dyld_policy_self()` auf, um AMFI zu fragen, ob der Prozess `DYLD_*`-Pfadvariablen, Interpositionen, Ausweichpfade und eingebettete Variablen verwenden oder eine fehlgeschlagene Bibliothekseinfügung tolerieren darf. Bei der Analyse einer Injection-Angriffsfläche reicht es daher nicht aus, nur die Mach-O-Ladebefehle zu untersuchen: Sie müssen auch die Berechtigungen und Laufzeit-Flags prüfen, die AMFI in eine `dyld`-Richtlinie umsetzt.

Ein praktischer Analyseablauf sieht so aus:

```bash
BIN=/path/to/app/Contents/MacOS/binary

# Interesting AMFI-related entitlements
codesign -d --entitlements :- "$BIN" 2>&1 | \
  egrep "disable-library-validation|clear-library-validation|allow-dyld-environment-variables|allow-jit|allow-unsigned-executable-memory|disable-executable-page-protection|get-task-allow"

# Runtime flags / TeamID / hardened-runtime metadata
codesign -dvvv "$BIN" 2>&1 | egrep "TeamIdentifier=|Runtime Version|flags="
```

Bei vielen modernen macOS-Binärdateien von Apple ist `com.apple.security.cs.disable-library-validation` nicht mehr direkt hinterlegt; stattdessen werden sie mit `com.apple.private.security.clear-library-validation` ausgeliefert. In diesem Fall ist die Bibliotheksvalidierung zum Zeitpunkt von `execve` nicht deaktiviert: Der Prozess muss `csops(..., CS_OPS_CLEAR_LV, ...)` für sich selbst aufrufen, und XNU lässt diesen Vorgang für den aufrufenden Prozess nur zu, wenn die Berechtigung vorhanden ist. Aus offensiver Sicht ist das wichtig, weil ein Ziel möglicherweise erst **nachdem** es den Codepfad erreicht hat, der die Bibliotheksvalidierung explizit deaktiviert, eingeschleust werden kann (zum Beispiel kurz bevor optionale Plugins geladen werden).<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="provisioning-profiles"></span>Bereitstellungsprofile

Ein Bereitstellungsprofil kann zum Signieren von Code verwendet werden. Es gibt **Entwickler** -Profile, mit denen Code signiert und getestet werden kann, und **Unternehmens** -Profile, die auf allen Geräten verwendet werden können.

Nachdem eine App beim Apple Store eingereicht und genehmigt wurde, wird sie von Apple signiert und das Bereitstellungsprofil wird nicht mehr benötigt.

Ein Profil hat normalerweise die Dateiendung `.mobileprovision` oder `.provisionprofile` und kann mit folgendem Befehl ausgegeben werden:

```bash
openssl asn1parse -inform der -in /path/to/profile

# Or

security cms -D -i /path/to/profile
```

Obwohl diese Bereitstellungsprofile manchmal als Zertifikate bezeichnet werden, enthalten sie mehr als nur ein Zertifikat:

- **AppIDName:** Der Anwendungsbezeichner
- **AppleInternalProfile**: Kennzeichnet das Profil als internes Apple-Profil
- **ApplicationIdentifierPrefix**: Wird AppIDName vorangestellt (entspricht TeamIdentifier)
- **CreationDate**: Datum im Format `YYYY-MM-DDTHH:mm:ssZ`
- **DeveloperCertificates**: Ein Array aus (normalerweise einem) Zertifikat(en), als Base64-Daten kodiert
- **Entitlements**: Die für dieses Profil zulässigen Berechtigungen
- **ExpirationDate**: Ablaufdatum im Format `YYYY-MM-DDTHH:mm:ssZ`
- **Name**: Der Anwendungsname, identisch mit AppIDName
- **ProvisionedDevices**: Ein Array mit den UDIDs, für die dieses Profil gültig ist (bei Entwicklerzertifikaten)
- **ProvisionsAllDevices**: Ein boolescher Wert (bei Unternehmenszertifikaten true)
- **TeamIdentifier**: Ein Array aus (normalerweise einer) alphanumerischen Zeichenfolge(n), die zur Identifizierung des Entwicklers für die Interaktion zwischen Apps verwendet wird
- **TeamName**: Ein für Menschen lesbarer Name zur Identifizierung des Entwicklers
- **TimeToLive**: Gültigkeitsdauer des Zertifikats (in Tagen)
- **UUID**: Eine universell eindeutige Kennung für dieses Profil
- **Version**: Derzeit auf 1 gesetzt

Beachten Sie, dass der Eintrag „Entitlements“ eine eingeschränkte Auswahl an Berechtigungen enthält und das Bereitstellungsprofil nur diese spezifischen Berechtigungen gewähren kann, um zu verhindern, dass private Apple-Berechtigungen vergeben werden.

Beachten Sie, dass sich Profile normalerweise unter `/var/MobileDeviceProvisioningProfiles` befinden und mit **`security cms -D -i /path/to/profile`** überprüft werden können.

## **libmis.dylib**

Dies ist die externe Bibliothek, die `amfid` aufruft, um zu erfragen, ob etwas erlaubt werden soll. Sie wurde in der Vergangenheit beim Jailbreaking missbraucht, indem eine manipulierte Version ausgeführt wurde, die alles erlaubte.

Unter macOS befindet sich dies in `MobileDevice.framework`.

## AMFI-Trust-Caches

Trust-Caches sind nicht nur ein iOS-Konzept. In modernen macOS-Versionen, insbesondere auf **Apple-Chips**, sind der statische Trust-Cache und ladbare Trust-Caches Teil der Secure-Boot-Kette. Wenn der **CodeDirectory-Hash** einer Mach-O-Datei dort vorhanden ist, kann AMFI ihr **Plattformprivilegien** gewähren, ohne beim Start weitere Authentizitätsprüfungen durchzuführen. Das bedeutet auch, dass Apple Plattform-Binärdateien an eine bestimmte Betriebssystemversion binden und verhindern kann, dass ältere, von Apple signierte Binärdateien auf neueren Systemen erneut verwendet werden.<sup>[[6]](#references)</sup>

In aktuellen macOS-Versionen sind Trust-Cache-Metadaten auch an **Startbeschränkungen** gebunden. Daher kann AMFI kopierte System-Apps und Binärdateien, die vom falschen übergeordneten Prozess oder Speicherort gestartet werden, zurückweisen, selbst wenn sie weiterhin von Apple signiert sind. Der ausführliche Ablauf zum Extrahieren und Reverse-Engineering wird hier behandelt:

{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

In der iOS- und Jailbreak-Forschung findet man weiterhin das traditionelle Modell ladbarer **Trust-Caches** , mit denen ad hoc signierte Binärdateien auf die Whitelist gesetzt werden.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [XNU — `security/mac_policy.h` (MACF-Richtlinienoperationen, die AMFI registriert, einschließlich `mpo_policy_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `osfmk/kern/cs_blobs.h` (`CS_*`-Codesignatur-Flags, die AMFI setzt)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [3] [XNU — `bsd/kern/ubc_subr.c` (Parsen und Validieren von Codesignatur-Blobs)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/ubc_subr.c)
- [4] [XNU — `bsd/sys/codesign.h` (`CS_OPS_*`-Operationen und `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [5] [XNU — `bsd/kern/kern_proc.c` (Handler für `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [6] [Apple Platform Security Guide — Trust-Caches](https://support.apple.com/guide/security/trust-caches-sec7d38fbf97/web)

{{#include ../../../banners/hacktricks-training.md}}
