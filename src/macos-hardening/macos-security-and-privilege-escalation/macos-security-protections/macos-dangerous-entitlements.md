# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Gefährliche macOS-Entitlements und TCC-Berechtigungen

{{#include ../../../banners/hacktricks-training.md}}

Entitlements deklarieren Funktionen und Sicherheitsausnahmen, die das Betriebssystem signiertem Code gewährt. Die folgenden Einträge konzentrieren sich auf jene, die bei offensiven Sicherheitsprüfungen besonders nützlich sind.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` ist kein ausschließlich Apple vorbehaltener Namespace.** Unter macOS können öffentliche App-Sandbox- und Hardened-Runtime-Entitlements, einschließlich `com.apple.security.get-task-allow`, ohne Bereitstellungsprofil beansprucht werden. Eingeschränkte Entitlements müssen durch die Zulassungsliste für Entitlements im Profil autorisiert sein. Eine Enterprise-Signierung autorisiert für sich genommen keine beliebigen eingeschränkten Entitlements. Unterscheiden Sie die in einer Signatur beanspruchten Entitlements von denen, die durch die Bereitstellung autorisiert sind.<sup>[[15]](#references)</sup>

Informationen zur Profilprüfung finden Sie unter [AMFI-Bereitstellungsprofile](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Hoch

### `com.apple.rootless.install.heritable`

Das Entitlement **`com.apple.rootless.install.heritable`** ermöglicht einem Prozess, **SIP zu umgehen**. Weitere Informationen findest du [hier](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Das Entitlement **`com.apple.rootless.install`** ermöglicht einem Prozess, **SIP zu umgehen**. Weitere Informationen findest du [hier](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (früher `task_for_pid-allow` genannt)**

Dieses Entitlement ermöglicht einem Prozess, den **Task-Port eines beliebigen** Prozesses außer dem Kernel abzurufen. [**Hier**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html) findest du weitere Informationen.

### `com.apple.security.get-task-allow`

Dies ist die **Debugging-Freigabe auf der Zielseite**. Sie ermöglicht es einem autorisierten Debugger, den Task-Port des Prozesses abzurufen, selbst wenn Hardened Runtime das Anhängen andernfalls blockieren würde. Ein erfolgreiches Anhängen ermöglicht den Speicherzugriff und die Code-Injektion im Sicherheitskontext des Ziels. Die Autorisierung des Aufrufers und Sandbox-Beschränkungen sind weiterhin relevant; das Entitlement gewährt nicht bedingungslos jedem Prozess Zugriff.<sup>[[16]](#references)</sup>

Siehe [Erkennung debuggbarer Prozesse und Task-Port-Injektion](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) sowie [Mach-IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Dies ist das **Entitlement auf Debugger-Seite**, keine Berechtigung zum Debuggen jedes Prozesses. Es ermöglicht `task_for_pid()` für geeignete Ziele wie nicht signierten Code und Drittanbieter-Apps mit `get-task-allow`. Apple dokumentiert eine Autorisierungsabfrage der Developer Tools für Debugger ohne Root-Rechte sowie eine zehnstündige Autorisierungssitzung.<sup>[[3]](#references)</sup>

Untersuchungen belegen außerdem das Anhängen an Ziele ohne Hardened Runtime und in der getesteten Konfiguration das promptfreie Anhängen an Ziele mit `get-task-allow`. **Fehlendes `get-task-allow` bedeutet nicht, dass SIP-Schutz besteht**: Unterscheiden Sie bei der Fehlerdiagnose zwischen Hardened Runtime, SIP und Debugger-Autorisierung.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Dieses Entitlement ermöglicht einer Anwendung, **Frameworks, Plug-ins oder Bibliotheken zu laden, ohne dass diese von Apple oder mit derselben Team-ID wie die Hauptdatei der ausführbaren Anwendung signiert sein müssen** . Ein Angreifer könnte daher das Laden einer beliebigen Bibliothek missbrauchen, um Code einzuschleusen. Weitere Informationen findest du [**hier**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Dieses Entitlement ist **`com.apple.security.cs.disable-library-validation`** sehr ähnlich, doch **anstatt** die Bibliotheksvalidierung **direkt zu deaktivieren** , ermöglicht es dem Prozess, sie zur Laufzeit durch den Aufruf eines **`csops`-Systemaufrufs zu deaktivieren** .

Der Name des Entitlements ist in XNU neben der `csops`-Operation, die es verwendet, fest codiert:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Der Kernel-Handler für `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) zeigt genau, wie eng begrenzt die Funktion ist:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Die Operation:

- Ist **nur unter macOS verfügbar** (`ENOTSUP` auf allen anderen Plattformen).
- Funktioniert nur für den **eigenen Prozess** (`forself == 1`) – damit lässt sich die Bibliotheksvalidierung eines anderen Prozesses nicht entfernen.
- Erfordert, dass der Prozess das Entitlement tatsächlich **besitzt**, und verweigert die Operation, wenn der Prozess mit `CS_INSTALLER` markiert ist oder unter einem Subsystem-Root-Pfad ausgeführt wird.
- Entfernt **`CS_REQUIRE_LV | CS_FORCED_LV`** aus den Codesignierungs-Flags des Prozesses.

Der XNU-Kommentar erläutert den vorgesehenen Anwendungsfall und auch, warum er für Angreifer interessant ist:

> Diese Option dient dazu, die Bibliotheksvalidierung für einen laufenden Prozess zu deaktivieren. Dies wird in Plug-in-Architekturen verwendet, wenn ein Programm nicht vertrauenswürdige Bibliotheken laden muss. [...] Sobald ein Prozess die nicht vertrauenswürdige Bibliothek geladen hat, ist es nicht mehr wirksam, sich künftig auf die Bibliotheksvalidierung zu verlassen.

Mit anderen Worten: **Jede Binärdatei mit dieser Berechtigung ist ein Ziel für dylib-Injection**: Bringt man Code darin zur Ausführung (oder überzeugt man sie, das eigene Plug-in zu laden), nachdem sie `CS_REQUIRE_LV` abgelegt hat, erbt man die Vertrauenswürdigkeit und damit die Möglichkeiten des Host-Prozesses.

### `com.apple.security.cs.allow-dyld-environment-variables`

Diese Ausnahme für die Hardened Runtime erlaubt es `dyld`, `DYLD_*`-Umgebungsvariablen zu lesen. Sie **deaktiviert nicht die Bibliotheksvalidierung**: Um eine Bibliothek ohne die erwartete Signaturidentität einzuschleusen, muss auch die Bibliotheksvalidierung deaktiviert werden. Bewerte sie zusammen mit `com.apple.security.cs.disable-library-validation` und nicht als eigenständigen Mechanismus zum Einschleusen beliebiger Bibliotheken.<sup>[[5]](#references)</sup>

Siehe den [Workflow zum Einschleusen mit kombinierten Berechtigungen](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) und die [Beschränkungen für DYLD-Injection](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` oder `com.apple.rootless.storage`.`TCC`

[**Laut diesem Blog**](https://objective-see.org/blog/blog_0x4C.html) **und** [**diesem Blog**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), ermöglichen diese Berechtigungen einem Prozess, die **TCC** -Datenbank zu **ändern** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Autorisierungsrechte **`system.install.apple-software`** und **`system.install.apple-software.standard-user`**

Diese Rechte der Authorization Services regeln die Installation von Apple-Software. Ein Prozess, der sie erhalten darf, kann den üblichen Autorisierungsablauf umgehen, was für eine **Rechteausweitung** nützlich sein kann.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Berechtigung, die benötigt wird, um den **Kernel zum Laden einer Kernel-Erweiterung aufzufordern**.

### **`com.apple.private.icloud-account-access`**

Die Berechtigung **`com.apple.private.icloud-account-access`** ermöglicht die Kommunikation mit dem XPC-Dienst **`com.apple.iCloudHelper`** , der **iCloud-Token bereitstellt**.

**iMovie** und **Garageband** verfügten über diese Berechtigung.

Weitere **Informationen** zum Exploit, mit dem sich mithilfe dieser Berechtigung **iCloud-Token abrufen lassen** , finden Sie in diesem Vortrag: [**#OBTS v5.0: „Was auf deinem Mac passiert, bleibt in Apples iCloud?“! – Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Ich weiß nicht, was sich damit machen lässt

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**In diesem Bericht**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) wird erwähnt, dass diese Berechtigung dazu verwendet werden könnte, SSV-geschützte Inhalte nach einem Neustart zu aktualisieren. Wenn Sie wissen, wie das geht, senden Sie bitte einen PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Im selben Bericht**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) wird erwähnt, dass das Erstellen eines versiegelten Snapshots dazu verwendet werden könnte, SSV-geschützte Inhalte nach einem Neustart zu aktualisieren. Wenn Sie wissen, wie das geht, senden Sie bitte einen PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Diese Berechtigung listet die **Keychain-Gruppen** auf, auf die die Anwendung zugreifen kann:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Gewährt Berechtigungen für den **vollständigen Festplattenzugriff** , eine der höchsten TCC-Berechtigungsstufen.

### **`kTCCServiceAppleEvents`**

Ermöglicht der App, Ereignisse an andere Anwendungen zu senden, die häufig zur **Automatisierung von Aufgaben** verwendet werden. Indem sie andere Apps steuert, kann sie die diesen Apps gewährten Berechtigungen missbrauchen.

Zum Beispiel, indem sie diese dazu bringt, den Benutzer nach seinem Passwort zu fragen:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Oder indem sie sie **beliebige Aktionen** ausführen lässt.

### **`kTCCServiceEndpointSecurityClient`**

Ermöglicht unter anderem, **in die TCC-Datenbank des Benutzers zu schreiben**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Ermöglicht es, das Attribut **`NFSHomeDirectory`** eines Benutzers zu **ändern** . Dadurch ändert sich der Pfad zu seinem Benutzerordner und TCC lässt sich somit **umgehen**.

### **`kTCCServiceSystemPolicyAppBundles`**

Ermöglicht das Ändern von Dateien innerhalb von App-Paketen (in app.app), was **standardmäßig nicht zulässig ist**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Unter _Systemeinstellungen_ > _Datenschutz & Sicherheit_ > _App-Verwaltung_ lässt sich überprüfen, wer über diesen Zugriff verfügt.

### `kTCCServiceAccessibility`

Der Prozess kann **die Bedienungshilfen von macOS missbrauchen**. Das bedeutet beispielsweise, dass er Tastenanschläge auslösen kann. Er könnte also Zugriff anfordern, um eine App wie den Finder zu steuern, und den Dialog mit dieser Berechtigung bestätigen.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Berechtigungen im Zusammenhang mit Trustcache/CDhash

Einige Berechtigungen können verwendet werden, um Trustcache-/CDhash-Schutzmechanismen zu umgehen, die die Ausführung älterer Versionen von Apple-Binärdateien verhindern.

## <span class="translation-source-anchor" id="medium"></span>Mittel

### `com.apple.security.cs.allow-jit`

Mit dieser Berechtigung kann ein Prozess **Speicher erstellen, der beschreibbar und ausführbar ist** , indem er das Flag `MAP_JIT` an die Systemfunktion `mmap()` übergibt. Weitere Informationen finden Sie [**hier**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Mit dieser Berechtigung kann man **C-Code überschreiben oder patchen**, die seit Langem veraltete Funktion **`NSCreateObjectFileImageFromMemory`** verwenden (die grundsätzlich unsicher ist) oder das Framework **DVDPlayback** nutzen. Weitere Informationen finden Sie [**hier**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Wenn Sie Ihrer App diese Berechtigung erteilen, ist sie den gängigen Schwachstellen speicherunsicherer Programmiersprachen ausgesetzt. Prüfen Sie sorgfältig, ob Ihre App diese Ausnahme benötigt.

### `com.apple.security.cs.disable-executable-page-protection`

Diese Berechtigung deaktiviert den Codesignaturschutz für ausführbaren Speicher und ermöglicht Änderungen an den ausführbaren Dateien der App auf dem Datenträger **ohne die normalerweise erzwungene Beendigung**. Sie umfasst auch `allow-unsigned-executable-memory`, **deaktiviert jedoch nicht die Bibliotheksvalidierung**. Behandeln Sie die Änderung ausführbaren Codes und das Laden einer fremden dylib als separate Prüfungen.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Die Berechtigung zum Deaktivieren des Schutzes für ausführbaren Speicher ist eine extreme Berechtigung, die Ihrer App einen grundlegenden Sicherheitsschutz entzieht. Dadurch kann ein Angreifer den ausführbaren Code Ihrer App unbemerkt ändern. Verwenden Sie nach Möglichkeit eng gefasste Berechtigungen.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

Mit dieser Berechtigung kann ein nullfs-Dateisystem eingebunden werden (standardmäßig nicht zulässig). Tool: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Laut diesem Blogbeitrag findet sich diese TCC-Berechtigung normalerweise in folgender Form:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Ermöglicht dem Prozess, **alle TCC-Berechtigungen anzufordern**.

### **`kTCCServicePostEvent`**

Ermöglicht das systemweite **Einschleusen synthetischer Tastatur- und Mausereignisse** über `CGEventPost()`. Ein Prozess mit dieser Berechtigung kann in jeder Anwendung Tastenanschläge, Mausklicks und Scrollereignisse simulieren und so den Desktop effektiv **fernsteuern** .

Besonders gefährlich ist dies in Verbindung mit `kTCCServiceAccessibility` oder `kTCCServiceListenEvent`, da dadurch sowohl Eingaben gelesen als auch eingeschleust werden können.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Ermöglicht das systemweite **Abfangen aller Tastatur- und Mausereignisse** (Eingabeüberwachung/Keylogging). Ein Prozess kann einen `CGEventTap` registrieren, um jeden in einer beliebigen Anwendung eingegebenen Tastenanschlag abzufangen, einschließlich Passwörtern, Kreditkartennummern und privaten Nachrichten.

Ausführliche Informationen zu Angriffstechniken finden Sie unter:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Ermöglicht das **Auslesen des Bildschirmpuffers** – also das Erstellen von Screenshots und Aufzeichnen von Bildschirmvideos beliebiger Anwendungen, einschließlich sicherer Textfelder. In Verbindung mit OCR lassen sich so Passwörter und vertrauliche Daten automatisch vom Bildschirm auslesen.

> [!WARNING]
> Seit macOS Sonoma wird bei Bildschirmaufnahmen dauerhaft ein Indikator in der Menüleiste angezeigt. Bei älteren Versionen kann die Bildschirmaufzeichnung vollständig unbemerkt erfolgen.

### **`kTCCServiceCamera`**

Ermöglicht das **Aufnehmen von Fotos und Videos** mit der integrierten Kamera oder angeschlossenen USB-Kameras. Durch Codeeinschleusung in eine Binärdatei mit Kameraberechtigung wird unbemerkte visuelle Überwachung möglich.

### **`kTCCServiceMicrophone`**

Ermöglicht das **Aufzeichnen von Audio** über alle Eingabegeräte. Hintergrunddienste mit Mikrofonzugriff ermöglichen eine dauerhafte akustische Überwachung der Umgebung, ohne dass ein Anwendungsfenster sichtbar ist.

### **`kTCCServiceLocation`**

Ermöglicht das Abfragen des **physischen Standorts** des Geräts per WLAN-Triangulation oder Bluetooth-Beacons. Eine kontinuierliche Überwachung gibt Aufschluss über Wohn- und Arbeitsadressen, Reisegewohnheiten und Tagesabläufe.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Zugriff auf **Kontakte** (Namen, E-Mail-Adressen, Telefonnummern – nützlich für Spear-Phishing), **Kalender** (Besprechungspläne, Teilnehmerlisten) und **Fotos** (persönliche Fotos, Screenshots mit möglicherweise enthaltenen Zugangsdaten, Standortmetadaten).

Ausführliche Techniken zum Ausnutzen von TCC-Berechtigungen für den vollständigen Diebstahl von Zugangsdaten finden Sie hier:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Sandbox- und Codesignierungsberechtigungen

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**Temporäre Sandbox-Ausnahmen** schwächen die App-Sandbox, indem sie die Kommunikation mit systemweiten Mach-/XPC-Diensten erlauben, die von der Sandbox normalerweise blockiert wird. Dies ist der **primäre Mechanismus zum Umgehen der Sandbox** – eine kompromittierte, sandboxgeschützte App kann mithilfe von mach-lookup-Ausnahmen privilegierte Daemons erreichen und deren XPC-Schnittstellen ausnutzen.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Eine detaillierte Ausnutzungskette – sandboxgeschützte App → mach-lookup-Ausnahme → verwundbarer Daemon → Umgehung der Sandbox – finden Sie hier:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Diese von Apple genehmigte Berechtigung erlaubt einer Erweiterung, **als Treiber im Benutzerraum ausgeführt zu werden**; sie gewährt keinen pauschalen Zugriff auf den Kernel oder Hardware.<sup>[[17]](#references)</sup>

Prüfen Sie die separaten Berechtigungen für USB- und PCI-Transport sowie deren Gerätezuordnungswörterbücher, bevor Sie auf den Zugriff auf bestimmte Hardware schließen.<sup>[[18]](#references)[[19]](#references)</sup>

Prüfen Sie bei der Analyse der Angriffsfläche den **Treiber** getrennt von seiner **Client-App**. `com.apple.developer.driverkit.userclient-access` führt die Treiber auf, mit denen sich ein Client verbinden darf. Ein Treiber mit `com.apple.developer.driverkit.allow-any-userclient-access` erlaubt jeder App, sich als User-Client zu verbinden. Allein die Erreichbarkeit bedeutet noch keine Ausnutzung: Prüfen Sie die bereitgestellten Selektoren und die Validierung von Skalaranzahlen, Strukturgrößen und Rückrufen in der User-Client-Implementierung des Treibers. `IOConnectCallMethod` kann einen DriverKit-Treiber im Benutzerraum erreichen, daher belegt sein Vorhandensein nicht, dass ein Aufruf Kernelcode adressiert.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Ausführliche Informationen zur Ausnutzung von IOKit/DriverKit finden Sie hier:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [XNU – `bsd/sys/codesign.h` (Operationen `CS_OPS_*` und `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU – `bsd/kern/kern_proc.c` (Handler für `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer – Berechtigung für Debugging-Tools (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer – Berechtigung zum Deaktivieren der Bibliotheksvalidierung](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer – Berechtigung zum Zulassen von DYLD-Umgebungsvariablen](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See – CVE-2020-9934: TCC umgehen](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła – Musik abspielen und TCC umgehen, auch bekannt als CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: „Was auf deinem Mac passiert, bleibt in Apples iCloud?!“ – Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Der Albtraum von Apples OTA-Update: Signaturprüfung umgehen und den Kernel übernehmen](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer – Berechtigung zum Ausführen von JIT-kompiliertem Code (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer – Berechtigung zum Zulassen nicht signierten ausführbaren Speichers](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer – Berechtigung zum Deaktivieren des Schutzes für ausführbaren Speicher](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer – Berechtigungen](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Apple Developer-Archiv – Programmierhandbuch zu Authorization Services](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer – TN3125: Einblick in die Codesignierung: Bereitstellungsprofile](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE – Ob get-task-allow zulassen oder nicht: Sicherheitsanalyse von macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer – DriverKit-Berechtigung](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer – DriverKit-Berechtigung für USB-Transport](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer – DriverKit-Berechtigung für PCI-Transport](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer – Kommunikation zwischen einer DriverKit-Erweiterung und einer Client-App](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
