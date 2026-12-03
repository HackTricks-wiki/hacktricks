# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOS-Kernel-Erweiterungen und Kernel-Caches

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Kernel-Erweiterungen (Kexts) sind **Pakete** mit der Erweiterung **`.kext`** , die **direkt in den macOS-Kernelbereich geladen werden** und dem Hauptbetriebssystem zusätzliche Funktionen bereitstellen.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Eingestellter Status und DriverKit/System Extensions  
Mit **macOS Catalina (10.15)** stufte Apple die meisten älteren KPIs als *veraltet* ein und führte die Frameworks **System Extensions und DriverKit** ein, die im **Benutzerbereich** ausgeführt werden. Ab **macOS Big Sur (11)** wird das Betriebssystem das Laden von Drittanbieter-Kexts, die auf veraltete KPIs angewiesen sind, *verweigern* , sofern der Computer nicht im Modus **Reduzierte Sicherheit** gestartet wird. Auf Apple-Silicon-Geräten muss der Benutzer zum Aktivieren von Kexts außerdem:

1. In die **Wiederherstellung** → *Startsicherheitsdienstprogramm* neu starten.
2. **Reduzierte Sicherheit** auswählen und **„Benutzerverwaltung von Kernel-Erweiterungen identifizierter Entwickler erlauben“** aktivieren.
3. Neu starten und die Kext unter **Systemeinstellungen → Datenschutz & Sicherheit** genehmigen.

Im Benutzerbereich entwickelte Treiber mit DriverKit/System Extensions **verringern die Angriffsfläche** erheblich, da Abstürze oder Speicherbeschädigungen auf einen isolierten Prozess beschränkt bleiben und nicht den Kernelbereich betreffen.<sup>[[1]](#references)</sup>  

> 📝 Ab macOS Sequoia (15) hat Apple mehrere ältere Netzwerk- und USB-KPIs vollständig entfernt – die einzige zukunftssichere Lösung für Anbieter besteht darin, auf System Extensions umzustellen.

### <span class="translation-source-anchor" id="requirements"></span>Voraussetzungen

Offensichtlich ist dies so leistungsfähig, dass das **Laden einer Kernel-Erweiterung kompliziert** ist. Dies sind die **Voraussetzungen** , die eine Kernel-Erweiterung erfüllen muss, um geladen zu werden:

- Beim **Starten im Wiederherstellungsmodus** muss das Laden von Kernel-**Erweiterungen erlaubt** sein:

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Die Kernel-Erweiterung muss **mit einem Kernel-Code-Signaturzertifikat signiert** sein, das nur von **Apple vergeben** werden kann. Apple prüft dabei ausführlich das Unternehmen und die Gründe für den Bedarf.
- Die Kernel-Erweiterung muss außerdem **notarisiert** sein, damit Apple sie auf Schadsoftware überprüfen kann.
- Anschließend kann nur der Benutzer **root** die **Kernel-Erweiterung laden** , und die Dateien im Paket müssen **root gehören**.
- Während des Upload-Vorgangs muss das Paket an einem **geschützten, nicht dem Root-Benutzer gehörenden Speicherort** bereitgestellt werden: `/Library/StagedExtensions` (erfordert die Berechtigung `com.apple.rootless.storage.KernelExtensionManagement`).
- Beim Versuch, sie zu laden, erhält der Benutzer schließlich eine [**Bestätigungsanfrage**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html), und wenn er zustimmt, muss der Computer zum Laden der Erweiterung **neu gestartet** werden.

### <span class="translation-source-anchor" id="loading-process"></span>Ladevorgang

Unter Catalina lief es folgendermaßen: Interessanterweise findet der Vorgang der **Überprüfung** im **Benutzerbereich** statt. Allerdings können nur Anwendungen mit der Berechtigung **`com.apple.private.security.kext-management`** den **Kernel auffordern, eine Erweiterung zu laden**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. Die **`kextutil`** -CLI **startet** den **Überprüfungsvorgang** zum Laden einer Erweiterung
   - Es kommuniziert über einen **Mach-Dienst** mit **`kextd`** .
2. **`kextd`** prüft mehrere Dinge, etwa die **Signatur**
   - Es kommuniziert mit **`syspolicyd`** , um zu **prüfen** , ob die Erweiterung **geladen** werden kann.
3. **`syspolicyd`** **fordert** den **Benutzer** zur Bestätigung auf, wenn die Erweiterung zuvor noch nicht geladen wurde.
   - **`syspolicyd`** meldet das Ergebnis an **`kextd`**
4. **`kextd`** kann dem Kernel schließlich **mitteilen, die Erweiterung zu laden**

Wenn **`kextd`** nicht verfügbar ist, kann **`kextutil`** dieselben Prüfungen durchführen.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Aufzählung und Verwaltung (geladene Kexts)

`kextstat` war das historische Werkzeug, ist aber in neueren macOS-Versionen **veraltet** . Die moderne Schnittstelle ist **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Die ältere Syntax steht weiterhin als Referenz zur Verfügung:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

Mit `kmutil inspect` kann man außerdem **den Inhalt einer Kernel Collection (KC) ausgeben** oder überprüfen, ob eine Kext alle Symbolabhängigkeiten auflöst:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## Kernelcache

> [!CAUTION]
> Obwohl sich die Kernel-Erweiterungen in `/System/Library/Extensions/` befinden sollten, **findet man keine Binärdatei**, wenn man diesen Ordner öffnet. Das liegt am **Kernelcache** . Um eine `.kext` zu analysieren, muss man einen Weg finden, ihn zu beschaffen.

Der **Kernelcache** ist eine **vorkompilierte und vorverknüpfte Version des XNU-Kernels** sowie wichtiger **Gerätetreiber** und **Kernel-Erweiterungen**. Er wird in einem **komprimierten** Format gespeichert und während des Startvorgangs in den Speicher entpackt. Der Kernelcache sorgt für eine **kürzere Startzeit** , indem eine sofort ausführbare Version des Kernels und wichtige Treiber bereitstehen. Dadurch werden Zeit und Ressourcen eingespart, die andernfalls beim dynamischen Laden und Verknüpfen dieser Komponenten während des Startvorgangs benötigt würden.

Die wichtigsten Vorteile des Kernelcache sind die **höhere Ladegeschwindigkeit** und die Vorverknüpfung aller Module (keine Verzögerung beim Laden). Sobald alle Module vorverknüpft sind, kann KXLD aus dem Speicher entfernt werden, sodass **XNU keine neuen KEXTs laden kann.**

> [!TIP]
> Das Tool [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) entschlüsselt Apples AEA-Container (Apple Encrypted Archive / AEA-Asset) – das verschlüsselte Containerformat, das Apple für OTA-Assets und einige IPSW-Komponenten verwendet – und kann das darin enthaltene .dmg- bzw. Asset-Archiv erzeugen, das sich anschließend mit den bereitgestellten aastuff-Tools extrahieren lässt.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Lokaler Kernelcache
  
Unter iOS befindet er sich unter **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** . Unter macOS findet man ihn mit: **`find / -name "kernelcache" 2>/dev/null`** \
In meinem Fall fand ich ihn unter macOS hier:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Hier findet man auch den [**Kernelcache von Version 14 mit Symbolen**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2 (LZFSE)-komprimiert

Das IMG4-Dateiformat ist ein Containerformat, das Apple auf seinen iOS- und macOS-Geräten zum sicheren **Speichern und Überprüfen von Firmware** -Komponenten (wie dem **Kernelcache**) verwendet. Das IMG4-Format umfasst einen Header und mehrere Tags, die verschiedene Datenelemente kapseln, darunter die eigentliche Nutzlast (z. B. einen Kernel oder Bootloader), eine Signatur und eine Reihe von Manifest-Eigenschaften. Das Format unterstützt kryptografische Prüfungen, sodass das Gerät die Authentizität und Integrität der Firmware-Komponente bestätigen kann, bevor es sie ausführt.

Es setzt sich üblicherweise aus den folgenden Komponenten zusammen:

- **Nutzlast (IM4P)**:
  - Oft komprimiert (LZFSE4, LZSS, …)
  - Optional verschlüsselt
- **Manifest (IM4M)**:
  - Enthält eine Signatur
  - Zusätzliches Schlüssel/Wert-Wörterbuch
- **Wiederherstellungsinformationen (IM4R)**:
  - Auch als APNonce bekannt
  - Verhindert die Wiederholung einiger Updates
  - OPTIONAL: Diese Komponente ist normalerweise nicht vorhanden

Kernelcache dekomprimieren:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Kernel-Symbole mit Disarm auflösen

Mit **`Disarm`** lassen sich Funktionen aus dem Kernelcache mithilfe von Matchern symbolisch auflösen. Diese Matcher sind einfache Musterregeln (Textzeilen), die Disarm mitteilen, wie Funktionen, Argumente und Panic-/Log-Zeichenfolgen innerhalb einer Binärdatei erkannt und automatisch symbolisch aufgelöst werden sollen.

Im Grunde gibst du also die Zeichenfolge an, die eine Funktion verwendet, und Disarm findet sie und **löst sie symbolisch auf**.

Einige `xnu.matchers` findest du unter [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html) im Abschnitt **`Matchers`** . Du kannst auch eigene Matcher erstellen.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Herunterladen

Ein **IPSW (iPhone/iPad-Software)** ist Apples Firmware-Paketformat für die Wiederherstellung und Aktualisierung von Geräten sowie für vollständige Firmware-Pakete. Es enthält unter anderem den **Kernelcache**.

- [**KernelDebugKit auf GitHub**](https://github.com/dortania/KdkSupportPkg/releases)

Unter [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) findest du alle Kernel-Debug-Kits. Du kannst es herunterladen, einbinden, mit dem Tool [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html) öffnen, auf den Ordner **`.kext`** zugreifen und den Inhalt **extrahieren**.

Prüfe es mit folgendem Befehl auf Symbole:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x)**,** [**ipsw.me**](https://ipsw.me/)**,** [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Manchmal veröffentlicht Apple **kernelcache** mit **Symbolen**. Einige Firmware-Versionen mit Symbolen können über die Links auf diesen Seiten heruntergeladen werden. Die Firmware enthält neben anderen Dateien auch den **kernelcache** .

Um den Kernel-Cache zu **extrahieren** , können Sie Folgendes tun:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Eine weitere Möglichkeit, die Dateien zu **extrahieren** , besteht darin, zunächst die Erweiterung von `.ipsw` in `.zip` zu ändern und die Datei anschließend zu **entpacken** .

Nach dem Extrahieren der Firmware erhalten Sie eine Datei wie: **`kernelcache.release.iphone14`**. Sie liegt im Format **IMG4** vor; die relevanten Informationen können Sie mit folgendem Befehl extrahieren:

[**pyimg4**](https://github.com/m1stadev/PyIMG4)**:**

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Kernelcache untersuchen

Prüfen Sie mit folgendem Befehl, ob der Kernelcache Symbole enthält:

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Damit können wir nun **alle Erweiterungen extrahieren** oder die **Erweiterung, für die Sie sich interessieren:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Aktuelle Schwachstellen und Exploitation-Techniken

| Jahr | CVE | Zusammenfassung |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Ein Logikfehler in **`storagekitd`** ermöglichte es einem Angreifer mit *Root-Rechten* , ein schädliches Dateisystem-Bundle zu registrieren, das schließlich ein **unsigniertes Kext** lud. Dadurch wurde der **System Integrity Protection (SIP) umgangen** und dauerhaften Rootkits der Weg geebnet. Gepatcht in macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Der Installationsdienst mit der Berechtigung `com.apple.rootless.install` konnte missbraucht werden, um beliebige Skripte nach der Installation auszuführen, SIP zu deaktivieren und beliebige Kexts zu laden. <sup>[[3]](#references)</sup> |

**Wichtige Erkenntnisse für Red-Team-Mitglieder**

1. **Suchen Sie nach Daemons mit Berechtigungen (`codesign -dvv /path/bin | grep entitlements`), die mit Disk Arbitration, Installer oder Kext Management interagieren.**  
2. **Das Ausnutzen von SIP-Umgehungen ermöglicht fast immer das Laden eines Kexts → Ausführung von Kernel-Code**.

**Schutztipps**

*SIP aktiviert lassen*, `kmutil load`/`kmutil create -n aux`-Aufrufe von Nicht-Apple-Binärdateien überwachen und bei Schreibzugriffen auf `/Library/Extensions` einen Alarm auslösen. Endpoint-Security-Ereignisse `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` bieten nahezu Echtzeit-Einblick.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>macOS-Kernel und Kexts debuggen

Apple empfiehlt, ein **Kernel Debug Kit (KDK)** zu erstellen, das zur laufenden Build-Version passt, und anschließend **LLDB** über eine **KDP-Netzwerksitzung (Kernel Debugging Protocol)** zu verbinden.

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Einmaliges lokales Debugging eines Kernel-Panics

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Live-Remote-Debugging von einem anderen Mac aus

1. Lade die exakte **KDK** -Version für den Zielcomputer herunter und installiere sie.
2. Verbinde den Ziel-Mac und den Host-Mac mit einem **USB-C- oder Thunderbolt-Kabel**.
3. Auf dem **Zielcomputer**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Auf dem **Hostcomputer**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>LLDB mit einer bestimmten geladenen Kext verbinden

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP bietet nur eine **schreibgeschützte** Schnittstelle. Für dynamische Instrumentierung musst du die Binärdatei auf dem Datenträger patchen, **Kernel-Funktions-Hooking** verwenden (z. B. `mach_override`) oder den Treiber für vollständigen Lese-/Schreibzugriff auf einen **Hypervisor** migrieren.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [DriverKit-Sicherheit für macOS – Apple Platform Security Guide](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Analyse von CVE-2024-44243, einer Umgehung des macOS-Systemintegritätsschutzes durch Kernel-Erweiterungen – Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft entdeckt neue macOS-Sicherheitslücke namens Shrootless, die den Systemintegritätsschutz umgehen könnte – Microsoft Security Blog](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
