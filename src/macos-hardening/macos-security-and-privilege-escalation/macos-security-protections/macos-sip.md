# macOS-SIP

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>**Grundlegende Informationen**

**Der Systemintegritätsschutz (SIP)** in macOS ist ein Mechanismus, der verhindern soll, dass selbst Benutzer mit den höchsten Berechtigungen unbefugte Änderungen an wichtigen Systemordnern vornehmen. Diese Funktion spielt eine entscheidende Rolle bei der Wahrung der Systemintegrität, indem sie Aktionen wie das Hinzufügen, Ändern oder Löschen von Dateien in geschützten Bereichen einschränkt. Zu den wichtigsten durch SIP geschützten Ordnern gehören:

- **/System**
- **/bin**
- **/sbin**
- **/usr**

Die Regeln für das Verhalten von SIP sind in der Konfigurationsdatei **`/System/Library/Sandbox/rootless.conf`** festgelegt. In dieser Datei kennzeichnet ein vorangestelltes Sternchen (\*) Pfade, die Ausnahmen von den ansonsten strengen SIP-Einschränkungen darstellen.

Betrachten Sie das folgende Beispiel:

```javascript
/usr
* /usr/libexec/cups
* /usr/local
* /usr/share/man
```

Dieser Ausschnitt bedeutet, dass SIP zwar im Allgemeinen das Verzeichnis **`/usr`** schützt, Änderungen jedoch in bestimmten Unterverzeichnissen (`/usr/libexec/cups`, `/usr/local` und `/usr/share/man`) zulässig sind, wie das den Pfaden vorangestellte Sternchen (\*) zeigt.

Um zu überprüfen, ob ein Verzeichnis oder eine Datei durch SIP geschützt ist, können Sie mit dem Befehl **`ls -lOd`** prüfen, ob das Flag **`restricted`** oder **`sunlnk`** vorhanden ist. Zum Beispiel:

```bash
ls -lOd /usr/libexec/cups
drwxr-xr-x  11 root  wheel  sunlnk 352 May 13 00:29 /usr/libexec/cups
```

In diesem Fall bedeutet das Flag **`sunlnk`** , dass das Verzeichnis `/usr/libexec/cups` selbst **nicht gelöscht werden kann**, Dateien darin jedoch erstellt, geändert oder gelöscht werden können.

Andererseits:

```bash
ls -lOd /usr/libexec
drwxr-xr-x  338 root  wheel  restricted 10816 May 13 00:29 /usr/libexec
```

Hier zeigt das Flag **`restricted`** an, dass das Verzeichnis `/usr/libexec` durch SIP geschützt ist. In einem SIP-geschützten Verzeichnis können Dateien weder erstellt noch geändert oder gelöscht werden.

Wenn eine Datei außerdem das erweiterte **`com.apple.rootless`** -**Attribut** enthält, ist auch diese Datei **durch SIP geschützt**.

> [!TIP]
> Beachten Sie, dass der **Sandbox** -Hook **`hook_vnode_check_setextattr`** jeden Versuch verhindert, das erweiterte Attribut **`com.apple.rootless`.** zu ändern.

**SIP schränkt auch andere Root-Aktionen ein** , zum Beispiel:

- Laden nicht vertrauenswürdiger Kernel-Erweiterungen
- Abrufen von Task-Ports für von Apple signierte Prozesse
- Ändern von NVRAM-Variablen
- Aktivieren des Kernel-Debuggings

Die Optionen werden in einer NVRAM-Variablen als Bitflags gespeichert (`csr-active-config` auf Intel; `lp-sip0` wird auf ARM aus dem gestarteten Device Tree ausgelesen). Die Flags finden Sie im XNU-Quellcode in `csr.sh`:

<figure><img src="../../../images/image (1192).png" alt=""><figcaption></figcaption></figure>

### SIP-Status

Mit dem folgenden Befehl können Sie überprüfen, ob SIP auf Ihrem System aktiviert ist:

```bash
csrutil status
```

Wenn Sie SIP deaktivieren müssen, müssen Sie Ihren Computer im Wiederherstellungsmodus neu starten (drücken Sie dazu während des Startvorgangs Befehlstaste+R) und anschließend den folgenden Befehl ausführen:

```bash
csrutil disable
```

Wenn Sie SIP aktiviert lassen, aber den Debugging-Schutz entfernen möchten, können Sie dies mit folgendem Befehl tun:

```bash
csrutil enable --without debug
```

### <span class="translation-source-anchor" id="other-restrictions"></span>Weitere Einschränkungen

- **Verhindert das Laden unsignierter Kernel-Erweiterungen** (Kexts) und stellt so sicher, dass nur verifizierte Erweiterungen mit dem Systemkernel interagieren.
- **Verhindert das Debugging** von macOS-Systemprozessen und schützt so zentrale Systemkomponenten vor unbefugtem Zugriff und Änderungen.
- **Hindert Tools** wie dtrace daran, Systemprozesse zu untersuchen, und schützt so zusätzlich die Integrität des Systembetriebs.

[**Erfahren Sie in diesem Vortrag mehr über SIP-Informationen**](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="sip-related-entitlements"></span>**SIP-bezogene Berechtigungen**

- `com.apple.rootless.xpc.bootstrap`: launchd steuern
- `com.apple.rootless.install[.heritable]`: Zugriff auf das Dateisystem
- `com.apple.rootless.kext-management`: `kext_request`
- `com.apple.rootless.datavault.controller`: UF_DATAVAULT verwalten
- `com.apple.rootless.xpc.bootstrap`: XPC-Einrichtungsfunktionen
- `com.apple.rootless.xpc.effective-root`: Root-Zugriff über launchd XPC
- `com.apple.rootless.restricted-block-devices`: Zugriff auf rohe Blockgeräte
- `com.apple.rootless.internal.installer-equivalent`: Uneingeschränkter Dateisystemzugriff
- `com.apple.rootless.restricted-nvram-variables[.heritable]`: Vollständiger Zugriff auf NVRAM
- `com.apple.rootless.storage.label`: Dateien ändern, die durch das xattr com.apple.rootless mit der entsprechenden Kennzeichnung geschützt sind
- `com.apple.rootless.volume.VM.label`: VM-Auslagerung auf einem Volume verwalten

## <span class="translation-source-anchor" id="sip-bypasses"></span>SIP-Umgehungen

Durch die Umgehung von SIP kann ein Angreifer:

- **Auf Benutzerdaten zugreifen**: Sensible Benutzerdaten wie E-Mails, Nachrichten und den Safari-Verlauf aus allen Benutzerkonten lesen.
- **TCC umgehen**: Die TCC-Datenbank (Transparency, Consent, and Control) direkt manipulieren, um unbefugten Zugriff auf Webcam, Mikrofon und andere Ressourcen zu gewähren.
- **Persistenz herstellen**: Malware an durch SIP geschützten Speicherorten platzieren, sodass sie sich selbst mit Root-Rechten nur schwer entfernen lässt. Dazu gehört auch die Möglichkeit, das Tool zum Entfernen von Malware (MRT) zu manipulieren.
- **Kernel-Erweiterungen laden**: Obwohl es zusätzliche Schutzmaßnahmen gibt, vereinfacht das Umgehen von SIP das Laden unsignierter Kernel-Erweiterungen.

### <span class="translation-source-anchor" id="installer-packages"></span>Installationspakete

**Mit Apples Zertifikat signierte Installationspakete** können dessen Schutzmaßnahmen umgehen. Das bedeutet, dass selbst Pakete, die von regulären Entwicklern signiert wurden, blockiert werden, wenn sie versuchen, SIP-geschützte Verzeichnisse zu ändern.

### <span class="translation-source-anchor" id="inexistent-sip-file"></span>Nicht vorhandene SIP-Datei

Eine mögliche Sicherheitslücke besteht darin, dass eine Datei erstellt werden kann, wenn sie in **`rootless.conf` angegeben ist, aber derzeit nicht existiert**. Malware könnte dies ausnutzen, um auf dem System **Persistenz zu etablieren** . Ein bösartiges Programm könnte beispielsweise eine .plist-Datei in `/System/Library/LaunchDaemons` erstellen, wenn sie in `rootless.conf` aufgeführt ist, aber nicht vorhanden ist.

### com.apple.rootless.install.heritable

> [!CAUTION]
> Die Berechtigung **`com.apple.rootless.install.heritable`** ermöglicht das Umgehen von SIP

#### [CVE-2019-8561](https://objective-see.org/blog/blog_0x42.html) <a href="#cve" id="cve"></a>

Es wurde entdeckt, dass es möglich war, **das Installationspaket auszutauschen, nachdem das System seine Codesignatur überprüft hatte** . Anschließend installierte das System das bösartige Paket anstelle des Originals. Da diese Vorgänge von **`system_installd`** ausgeführt wurden, ließ sich dadurch SIP umgehen.<sup>[[2]](#references)</sup>

#### [CVE-2020–9854](https://objective-see.org/blog/blog_0x4D.html) <a href="#cve-unauthd-chain" id="cve-unauthd-chain"></a>

Wenn ein Paket von einem eingebundenen Image oder einem externen Laufwerk installiert wurde, würde das **Installationsprogramm** die Binärdatei **ausführen** , und zwar von **diesem Dateisystem** (anstatt von einem SIP-geschützten Speicherort), wodurch **`system_installd`** eine beliebige Binärdatei ausführen würde.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="cve-2021-30892---shrootless"></span>CVE-2021-30892 – Shrootless

[**Die Forschenden aus diesem Blogbeitrag**](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/) entdeckten eine Schwachstelle im System Integrity Protection (SIP)-Mechanismus von macOS, die als „Shrootless“-Schwachstelle bezeichnet wurde. Diese Schwachstelle betrifft den Daemon **`system_installd`** , der über die Berechtigung **`com.apple.rootless.install.heritable`** verfügt. Sie ermöglicht es all seinen Unterprozessen, die Dateisystembeschränkungen von SIP zu umgehen.<sup>[[4]](#references)</sup>

Der Daemon **`system_installd`** installiert Pakete, die von **Apple** signiert wurden.

Die Forschenden stellten fest, dass **`system_installd`** bei der Installation eines von Apple signierten Pakets (einer .pkg-Datei) sämtliche darin enthaltenen **Nachinstallationsskripte** **ausführt** . Diese Skripte werden von der Standard-Shell **`zsh`** ausgeführt, die automatisch Befehle aus der Datei **`/etc/zshenv`** **ausführt** , sofern diese existiert – selbst im nicht interaktiven Modus. Angreifer könnten dieses Verhalten ausnutzen: Indem sie eine bösartige Datei `/etc/zshenv` erstellen und darauf warten, dass **`system_installd` `zsh` aufruft**, könnten sie beliebige Vorgänge auf dem Gerät ausführen.<sup>[[4]](#references)</sup>

Außerdem wurde entdeckt, dass **`/etc/zshenv` als allgemeine Angriffstechnik eingesetzt werden kann** und nicht nur zum Umgehen von SIP. Jedes Benutzerprofil enthält eine Datei `~/.zshenv`, die genauso funktioniert wie `/etc/zshenv`, aber keine Root-Berechtigungen erfordert. Diese Datei kann als Persistenzmechanismus dienen, indem sie bei jedem Start von `zsh` ausgelöst wird, oder zur Rechteausweitung verwendet werden. Wenn ein Administratorkonto mit `sudo -s` oder `sudo <command>` Root-Rechte erlangt, wird die Datei `~/.zshenv` ausgelöst und so effektiv der Root-Zugriff erlangt.<sup>[[4]](#references)</sup>

#### [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)

In [**CVE-2022-22583**](https://perception-point.io/blog/technical-analysis-cve-2022-22583/) wurde entdeckt, dass derselbe Prozess **`system_installd`** weiterhin missbraucht werden konnte, weil er das **Post-Installationsskript in einem zufällig benannten, durch SIP geschützten Ordner innerhalb von `/tmp`** ablegte. Tatsächlich ist **`/tmp` selbst nicht durch SIP geschützt**, daher konnte dort ein **virtuelles Image** **eingehängt** werden. Anschließend legte das **Installationsprogramm** dort das **Post-Installationsskript** ab, **hängte** das virtuelle Image aus, **erstellte** alle **Ordner** neu und **fügte** das **Postinstallationsskript** mit der **Nutzlast** zur Ausführung hinzu.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="fsck_cs-utility"></span>[fsck_cs-Dienstprogramm](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)

Es wurde eine Schwachstelle entdeckt, bei der **`fsck_cs`** dazu verleitet wurde, eine wichtige Datei zu beschädigen, da es **symbolischen Links** folgen konnte. Konkret erstellten Angreifer einen Link von _`/dev/diskX`_ zur Datei `/System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist`. Das Ausführen von **`fsck_cs`** auf _`/dev/diskX`_ führte zur Beschädigung von `Info.plist`. Die Integrität dieser Datei ist für den SIP-Schutz (System Integrity Protection) des Betriebssystems entscheidend, der das Laden von Kernel-Erweiterungen steuert. Nach der Beschädigung ist die Fähigkeit von SIP, Kernel-Ausnahmen zu verwalten, beeinträchtigt.<sup>[[6]](#references)</sup>

Die Befehle zum Ausnutzen dieser Schwachstelle lauten:

```bash
ln -s /System/Library/Extensions/AppleKextExcludeList.kext/Contents/Info.plist /dev/diskX
fsck_cs /dev/diskX 1>&-
touch /Library/Extensions/
reboot
```

Die Ausnutzung dieser Schwachstelle hat schwerwiegende Folgen. Die Datei `Info.plist`, die normalerweise die Berechtigungen für Kernel-Erweiterungen verwaltet, wird dadurch unwirksam. Dadurch können bestimmte Erweiterungen, etwa `AppleHWAccess.kext`, nicht mehr auf eine Sperrliste gesetzt werden. Da der Kontrollmechanismus von SIP dadurch außer Kraft gesetzt ist, kann diese Erweiterung geladen werden und unbefugten Lese- und Schreibzugriff auf den Arbeitsspeicher des Systems erhalten.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="mount-over-sip-protected-folders"></span>[Einhängen über SIP-geschützte Ordner](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)

Es war möglich, ein neues Dateisystem über **SIP-geschützte Ordner einzuhängen, um den Schutz zu umgehen**.<sup>[[1]](#references)</sup>

```bash
mkdir evil
# Add contento to the folder
hdiutil create -srcfolder evil evil.dmg
hdiutil attach -mountpoint /System/Library/Snadbox/ evil.dmg
```

#### <span class="translation-source-anchor" id="upgrader-bypass-2016"></span>[Upgrade-Umgehung (2016)](https://objective-see.org/blog/blog_0x14.html)

Das System wird mithilfe des Dienstprogramms `bless` so eingerichtet, dass es zur Aktualisierung des Betriebssystems von einem eingebetteten Installations-Disk-Image innerhalb der Datei `Install macOS Sierra.app` startet. Der verwendete Befehl lautet:<sup>[[7]](#references)</sup>

```bash
/usr/sbin/bless -setBoot -folder /Volumes/Macintosh HD/macOS Install Data -bootefi /Volumes/Macintosh HD/macOS Install Data/boot.efi -options config="\macOS Install Data\com.apple.Boot" -label macOS Installer
```

Die Sicherheit dieses Vorgangs kann gefährdet werden, wenn ein Angreifer das Upgrade-Image (`InstallESD.dmg`) vor dem Start verändert. Die Vorgehensweise besteht darin, einen dynamischen Loader (dyld) durch eine schädliche Version (`libBaseIA.dylib`) zu ersetzen. Durch diesen Austausch wird der Code des Angreifers ausgeführt, sobald das Installationsprogramm gestartet wird.<sup>[[7]](#references)</sup>

Der Code des Angreifers übernimmt während des Aktualisierungsvorgangs die Kontrolle und nutzt das Vertrauen des Systems in das Installationsprogramm aus. Der Angriff erfolgt, indem das Image `InstallESD.dmg` mithilfe von Method Swizzling verändert wird, wobei insbesondere die Methode `extractBootBits` ins Visier genommen wird. Dadurch kann schädlicher Code eingeschleust werden, bevor das Disk-Image verwendet wird.<sup>[[7]](#references)</sup>

Außerdem enthält `InstallESD.dmg` eine Datei namens `BaseSystem.dmg`, die als Stammdateisystem des Upgrade-Codes dient. Wird eine dynamische Bibliothek darin eingeschleust, kann der schädliche Code in einem Prozess ausgeführt werden, der Dateien auf Betriebssystemebene verändern kann. Dadurch steigt das Risiko einer Systemkompromittierung erheblich.<sup>[[7]](#references)</sup>

#### [systemmigrationd (2023)](https://www.youtube.com/watch?v=zxZesAN-TEk)

In diesem Vortrag von [**DEF CON 31**](https://www.youtube.com/watch?v=zxZesAN-TEk) wird gezeigt, wie **`systemmigrationd`** (das SIP umgehen kann) ein **bash** - und ein **perl** -Skript ausführt, die sich über die Umgebungsvariablen **`BASH_ENV`** und **`PERL5OPT`** missbrauchen lassen.<sup>[[8]](#references)</sup>

#### CVE-2023-42860 <a href="#cve-a-detailed-look" id="cve-a-detailed-look"></a>

Wie [**in diesem Blogbeitrag beschrieben**](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts), wurde ein `postinstall`-Skript aus den Paketen von `InstallAssistant.pkg` ausgeführt:<sup>[[9]](#references)</sup>

```bash
/usr/bin/chflags -h norestricted "${SHARED_SUPPORT_PATH}/SharedSupport.dmg"
```

Außerdem konnte unter `${SHARED_SUPPORT_PATH}/SharedSupport.dmg` ein symbolischer Link erstellt werden, mit dem sich **beliebige Dateien freigeben und der SIP-Schutz umgehen ließen**.<sup>[[9]](#references)</sup>

### **com.apple.rootless.install**

> [!CAUTION]
> Die Berechtigung **`com.apple.rootless.install`** ermöglicht es, SIP zu umgehen

Die Berechtigung `com.apple.rootless.install` kann bekanntermaßen den Systemintegritätsschutz (SIP) unter macOS umgehen. Sie wurde insbesondere im Zusammenhang mit [**CVE-2022-26712**](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/) erwähnt.<sup>[[10]](#references)</sup>

In diesem konkreten Fall verfügt der systemeigene XPC-Dienst unter `/System/Library/PrivateFrameworks/ShoveService.framework/Versions/A/XPCServices/SystemShoveService.xpc` über diese Berechtigung. Dadurch kann der zugehörige Prozess die SIP-Einschränkungen umgehen. Außerdem stellt dieser Dienst eine Methode bereit, mit der Dateien ohne jegliche Sicherheitsprüfungen verschoben werden können.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="sealed-system-snapshots"></span>Versiegelte System-Snapshots

Versiegelte System-Snapshots sind eine von Apple mit **macOS Big Sur (macOS 11)** eingeführte Funktion. Als Teil des Mechanismus **Systemintegritätsschutz (SIP)** bieten sie eine zusätzliche Ebene für Sicherheit und Systemstabilität. Im Wesentlichen handelt es sich um schreibgeschützte Versionen des Systemvolumes.

Hier ein genauerer Überblick:

1. **Unveränderliches System**: Versiegelte System-Snapshots machen das macOS-Systemvolume „unveränderlich“, sodass es nicht modifiziert werden kann. Dadurch werden unbefugte oder versehentliche Änderungen am System verhindert, die die Sicherheit oder Systemstabilität beeinträchtigen könnten.
2. **Systemsoftwareupdates**: Bei der Installation von macOS-Updates oder -Upgrades erstellt macOS einen neuen System-Snapshot. Das macOS-Startvolume verwendet dann **APFS (Apple File System)** , um zu diesem neuen Snapshot zu wechseln. Der gesamte Aktualisierungsvorgang wird dadurch sicherer und zuverlässiger, da das System bei Problemen während des Updates jederzeit zum vorherigen Snapshot zurückkehren kann.
3. **Datentrennung**: In Verbindung mit dem in macOS Catalina eingeführten Konzept der Trennung von Daten- und Systemvolume stellt die Funktion „Sealed System Snapshot“ sicher, dass alle deine Daten und Einstellungen auf einem separaten „**Daten**“-Volume gespeichert werden. Durch diese Trennung sind deine Daten unabhängig vom System. Das vereinfacht Systemaktualisierungen und erhöht die Systemsicherheit.

Beachte, dass diese Snapshots von macOS automatisch verwaltet werden und dank der gemeinsamen Speichernutzung von APFS keinen zusätzlichen Speicherplatz auf deinem Laufwerk belegen. Wichtig ist außerdem, dass sich diese Snapshots von **Time-Machine-Snapshots** unterscheiden, bei denen es sich um für Benutzer zugängliche Sicherungen des gesamten Systems handelt.

### <span class="translation-source-anchor" id="check-snapshots"></span>Snapshots überprüfen

Der Befehl **`diskutil apfs list`** listet die **Details der APFS-Volumes** und ihre Anordnung auf:

<pre><code>+-- Container disk3 966B902E-EDBA-4775-B743-CF97A0556A13
|   ====================================================
|   APFS Container Reference:     disk3
|   Size (Capacity Ceiling):      494384795648 B (494.4 GB)
|   Capacity In Use By Volumes:   219214536704 B (219.2 GB) (44.3% used)
|   Capacity Not Allocated:       275170258944 B (275.2 GB) (55.7% free)
|   |
|   +-< Physical Store disk0s2 86D4B7EC-6FA5-4042-93A7-D3766A222EBE
|   |   -----------------------------------------------------------
|   |   APFS Physical Store Disk:   disk0s2
|   |   Size:                       494384795648 B (494.4 GB)
|   |
|   +-> Volume disk3s1 7A27E734-880F-4D91-A703-FB55861D49B7
|   |   ---------------------------------------------------
<strong>|   |   APFS Volume Disk (Role):   disk3s1 (System)
</strong>|   |   Name:                      Macintosh HD (Case-insensitive)
<strong>|   |   Mount Point:               /System/Volumes/Update/mnt1
</strong>|   |   Capacity Consumed:         12819210240 B (12.8 GB)
|   |   Sealed:                    Broken
|   |   FileVault:                 Yes (Unlocked)
|   |   Encrypted:                 No
|   |   |
|   |   Snapshot:                  FAA23E0C-791C-43FF-B0E7-0E1C0810AC61
|   |   Snapshot Disk:             disk3s1s1
<strong>|   |   Snapshot Mount Point:      /
</strong><strong>|   |   Snapshot Sealed:           Yes
</strong>[...]
+-> Volume disk3s5 281959B7-07A1-4940-BDDF-6419360F3327
    |   ---------------------------------------------------
    |   APFS Volume Disk (Role):   disk3s5 (Data)
    |   Name:                      Macintosh HD - Data (Case-insensitive)
<strong>    |   Mount Point:               /System/Volumes/Data
</strong><strong>    |   Capacity Consumed:         412071784448 B (412.1 GB)
</strong>    |   Sealed:                    No
    |   FileVault:                 Yes (Unlocked)
</code></pre>

In der vorherigen Ausgabe ist zu sehen, dass **für Benutzer zugängliche Speicherorte** unter `/System/Volumes/Data` eingehängt sind.

Außerdem ist der **Snapshot des macOS-Systemvolumes** unter `/` eingehängt und **versiegelt** (vom Betriebssystem kryptografisch signiert). Wird der SIP-Schutz also umgangen und der Snapshot verändert, **startet das Betriebssystem nicht mehr**.

Außerdem lässt sich **überprüfen, ob die Versiegelung aktiviert ist** , indem du folgenden Befehl ausführst:

```bash
csrutil authenticated-root status
Authenticated Root status: enabled
```

Außerdem ist das Snapshot-Laufwerk als **schreibgeschützt** eingehängt:

```bash
mount
/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)
```

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [SyScan360 – Stefan Esser – OS X El Capitan: Das Versinken der S\H/IP](https://www.slideshare.net/i0n1c/syscan360-stefan-esser-os-x-el-capitan-sinking-the-ship)
- [2] [CVE-2019-8561 – Objective-See-Blog](https://objective-see.org/blog/blog_0x42.html)
- [3] [CVE-2020–9854: „Unauthd“ (three) logic bugs ftw! – Objective-See-Blog](https://objective-see.org/blog/blog_0x4D.html)
- [4] [Microsoft entdeckt neue macOS-Sicherheitslücke „Shrootless“, die den Systemintegritätsschutz umgehen könnte](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [5] [Technische Analyse: CVE-2022-22583 – Perception Point](https://perception-point.io/blog/technical-analysis-cve-2022-22583/)
- [6] [Apples fruchtloser Rootless-Schutz durch Code geknackt, der in einen Tweet passt – The Register](https://www.theregister.com/2016/03/30/apple_os_x_rootless/)
- [7] [\[0day\]: Apples Systemintegritätsschutz umgehen – Objective-See-Blog](https://objective-see.org/blog/blog_0x14.html)
- [8] [DEF CON 31 – Migräne bekommen – Einzigartiger SIP-Bypass auf MacOS – von Pearse und Bohra](https://www.youtube.com/watch?v=zxZesAN-TEk)
- [9] [Apple behebt Sicherheitslücken in Installationsskripten – Kandji-Blog](https://blog.kandji.io/apple-mitigates-vulnerabilities-installer-scripts)
- [10] [CVE-2022-26712: Der POC für den SIP-Bypass ist sogar tweetbar](https://jhftss.github.io/CVE-2022-26712-The-POC-For-SIP-Bypass-Is-Even-Tweetable/)

{{#include ../../../banners/hacktricks-training.md}}
