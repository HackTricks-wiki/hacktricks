# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / Quarantäne / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

**Gatekeeper** ist eine für Mac-Betriebssysteme entwickelte Sicherheitsfunktion, die sicherstellen soll, dass Nutzer auf ihren Systemen **nur vertrauenswürdige Software ausführen** . Sie funktioniert, indem sie Software **überprüft** , die Nutzer herunterladen und aus **Quellen außerhalb des App Store** zu öffnen versuchen, etwa eine App, ein Plug-in oder ein Installationspaket.

Der zentrale Mechanismus von Gatekeeper ist der **Überprüfungsprozess** . Dabei wird geprüft, ob die heruntergeladene Software **von einem anerkannten Entwickler signiert wurde**, um ihre Echtheit sicherzustellen. Außerdem wird geprüft, ob die Software **von Apple notarisiert wurde**. Damit wird bestätigt, dass sie keine bekannte schädliche Inhalte enthält und seit der Notarisierung nicht manipuliert wurde.

Darüber hinaus stärkt Gatekeeper die Kontrolle der Nutzer und die Sicherheit, indem es **Nutzer auffordert, dem Öffnen** heruntergeladener Software beim ersten Mal zuzustimmen. Diese Schutzmaßnahme hilft zu verhindern, dass Nutzer versehentlich möglicherweise schädlichen ausführbaren Code ausführen, den sie fälschlicherweise für eine harmlose Datendatei gehalten haben.

### <span class="translation-source-anchor" id="application-signatures"></span>Programmsignaturen

Programmsignaturen, auch Codesignaturen genannt, sind ein wesentlicher Bestandteil der Sicherheitsinfrastruktur von Apple. Sie dienen dazu, **die Identität des Softwareautors** (des Entwicklers) zu überprüfen und sicherzustellen, dass der Code seit seiner letzten Signierung nicht manipuliert wurde.

So funktioniert es:

1. **Signieren der App:** Wenn ein Entwickler bereit ist, seine App zu veröffentlichen, **signiert er sie mit einem privaten Schlüssel**. Dieser private Schlüssel ist einem **Zertifikat zugeordnet, das Apple dem Entwickler ausstellt** , wenn dieser sich für das Apple Developer Program registriert. Beim Signieren wird ein kryptografischer Hash aller Bestandteile der App erstellt und mit dem privaten Schlüssel des Entwicklers verschlüsselt.
2. **Verteilen der App:** Anschließend wird die signierte App zusammen mit dem Zertifikat des Entwicklers an die Nutzer verteilt, das den zugehörigen öffentlichen Schlüssel enthält.
3. **Überprüfen der App:** Wenn ein Nutzer die App herunterlädt und auszuführen versucht, verwendet das Mac-Betriebssystem den öffentlichen Schlüssel aus dem Zertifikat des Entwicklers, um den Hash zu entschlüsseln. Anschließend berechnet es den Hash auf Grundlage des aktuellen Zustands der App neu und vergleicht ihn mit dem entschlüsselten Hash. Stimmen sie überein, bedeutet das, dass **die App nicht verändert wurde** , seit der Entwickler sie signiert hat, und das System erlaubt ihre Ausführung.

Programmsignaturen sind ein wesentlicher Bestandteil der Gatekeeper-Technologie von Apple. Wenn ein Nutzer versucht, **eine aus dem Internet geladene App zu öffnen**, überprüft Gatekeeper die Programmsignatur. Wurde die App mit einem von Apple für einen bekannten Entwickler ausgestellten Zertifikat signiert und der Code nicht manipuliert, erlaubt Gatekeeper ihre Ausführung. Andernfalls blockiert Gatekeeper die App und benachrichtigt den Nutzer.

Seit macOS Catalina **prüft Gatekeeper außerdem, ob die App von Apple notarisiert wurde** , und fügt so eine zusätzliche Sicherheitsebene hinzu. Beim Notarisierungsprozess wird die App auf bekannte Sicherheitsprobleme und schädlichen Code geprüft. Wenn sie diese Prüfungen besteht, fügt Apple der App ein Ticket hinzu, das Gatekeeper überprüfen kann.

#### <span class="translation-source-anchor" id="check-signatures"></span>Signaturen überprüfen

Wenn Sie eine **Malware-Probe** untersuchen, sollten Sie bei der Binärdatei immer **die Signatur überprüfen** , da der **Entwickler** , der sie signiert hat, möglicherweise bereits mit **Malware** **in Verbindung steht.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Beglaubigung

Apples Beglaubigungsprozess bietet einen zusätzlichen Schutz, um Benutzer vor potenziell schädlicher Software zu schützen. Dabei **reicht der Entwickler seine Anwendung zur Prüfung ein** , und zwar beim **Notarisierungsdienst von Apple**, der nicht mit der App-Prüfung verwechselt werden sollte. Dieser Dienst ist ein **automatisiertes System** , das die eingereichte Software auf **schädliche Inhalte** und mögliche Probleme mit der Codesignierung untersucht.

Wenn die Software diese Prüfung **besteht** , ohne Bedenken hervorzurufen, erstellt der Notarisierungsdienst ein Beglaubigungsticket. Der Entwickler muss dieses Ticket anschließend **an seine Software anhängen**; dieser Vorgang wird als „Stapling“ bezeichnet. Außerdem wird das Beglaubigungsticket online veröffentlicht, wo Gatekeeper, Apples Sicherheitstechnologie, darauf zugreifen kann.

Bei der ersten Installation oder Ausführung der Software durch den Benutzer **zeigt das Vorhandensein des Beglaubigungstickets Gatekeeper an, dass die Software von Apple beglaubigt wurde** – unabhängig davon, ob es an die ausführbare Datei angeheftet oder online gefunden wurde. Daraufhin zeigt Gatekeeper im Dialogfeld beim ersten Start eine beschreibende Meldung an, die darauf hinweist, dass Apple die Software auf schädliche Inhalte überprüft hat. Dieser Prozess stärkt somit das Vertrauen der Benutzer in die Sicherheit der Software, die sie auf ihren Systemen installieren oder ausführen.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl und syspolicyd

> [!CAUTION]
> Beachten Sie, dass **`spctl`** ab Sequoia keine Änderungen an der Gatekeeper-Konfiguration mehr zulässt.

**`spctl`** ist das CLI-Tool zum Auflisten und Interagieren mit Gatekeeper (über XPC-Nachrichten mit dem `syspolicyd`-Daemon). Zum Beispiel lässt sich der **Status** von GateKeeper wie folgt anzeigen:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Beachten Sie, dass GateKeeper Signaturprüfungen nur für **Dateien mit dem Quarantäneattribut** durchführt, nicht für jede Datei.

GateKeeper prüft anhand der **Einstellungen und der Signatur** , ob eine Binärdatei ausgeführt werden kann:

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

**`syspolicyd`** ist der Haupt-Daemon, der für die Durchsetzung von Gatekeeper zuständig ist. Er verwaltet eine Datenbank unter `/var/db/SystemPolicy`, und den Code zur Unterstützung der [Datenbank finden Sie hier](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) und die [SQL-Vorlage hier](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Beachten Sie, dass die Datenbank nicht durch SIP geschützt ist und von Root beschrieben werden kann. Die Datenbank `/var/db/.SystemPolicy-default` dient als ursprüngliche Sicherung, falls die andere beschädigt wird.

Außerdem enthalten die Bundles **`/var/db/gke.bundle`** und **`/var/db/gkopaque.bundle`** Dateien mit Regeln, die in die Datenbank eingefügt werden. Sie können diese Datenbank als Root wie folgt überprüfen:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

**`syspolicyd`** stellt außerdem einen XPC-Server mit verschiedenen Operationen wie `assess`, `update`, `record` und `cancel` bereit, die auch über die APIs von **`Security.framework` (`SecAssessment*`)** erreichbar sind, und **`spctl`** kommuniziert tatsächlich über XPC mit **`syspolicyd`** .

Beachten Sie, dass die erste Regel mit „**App Store**“ und die zweite mit „**Developer ID**“ endete und dass im vorherigen Bild **die Ausführung von Apps aus dem App Store und von identifizierten Entwicklern aktiviert war**.\
Wenn Sie diese Einstellung auf „App Store“ **ändern** , verschwinden die Regeln „**Notarized Developer ID**“.

Es gibt außerdem Tausende Regeln vom **Typ GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Das sind Hashes, die von folgenden Elementen stammen:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Oder Sie können die vorherigen Informationen wie folgt auflisten:

```bash
sudo spctl --list
```

Die Optionen **`--master-disable`** und **`--global-disable`** von **`spctl`** werden diese Signaturprüfungen vollständig **deaktivieren** :

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Wenn die Funktion vollständig aktiviert ist, wird eine neue Option angezeigt:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Mit folgendem Befehl lässt sich **prüfen, ob Gatekeeper eine App zulässt** :

```bash
spctl --assess -v /Applications/App.app
```

Unter macOS 14 und neuer ist **`syspolicy_check`** eine nützliche, übergeordnete Prüfung eines App-Bundles vor der Verteilung. Das Tool liefert aussagekräftigere Diagnosen zur Vertrauenswürdigkeit und Ausführung als eine einfache `spctl`-Ausgabe. Apple empfiehlt jedoch weiterhin, den tatsächlichen Ablauf beim Herunterladen, Entpacken und erstmaligen Starten zu testen, da dabei auch die Weitergabe des Quarantänestatus geprüft wird.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Mit folgendem Befehl lassen sich in Gatekeeper neue Regeln hinzufügen, um die Ausführung bestimmter Apps zu erlauben:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Für **Kernel-Erweiterungen** enthält der Ordner `/var/db/SystemPolicyConfiguration` Dateien mit Listen der Kexts, deren Laden zulässig ist. Außerdem verfügt `spctl` über die Berechtigung `com.apple.private.iokit.nvram-csr`, da es neue vorab genehmigte Kernel-Erweiterungen hinzufügen kann, die auch in NVRAM unter dem Schlüssel `kext-allowed-teams` gespeichert werden müssen.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Gatekeeper unter macOS 15 (Sequoia) und neuer verwalten

- Die seit Langem verfügbare Umgehungsmöglichkeit über den Finder mit **Strg+Öffnen / Rechtsklick → Öffnen** wurde entfernt. Nutzer müssen eine blockierte App nach dem ersten Sperrdialog ausdrücklich unter **Systemeinstellungen → Datenschutz & Sicherheit → Dennoch öffnen** zulassen.<sup>[[4]](#references)</sup>
- `spctl --master-disable/--global-disable` wird nicht mehr als unbeaufsichtigte Richtlinienänderung akzeptiert. Vorgänge, die die Regeldatenbank oder den globalen Bewertungsstatus ändern, sind veraltet. Verwenden Sie daher `spctl` zur Bewertung und konfigurieren Sie die Durchsetzung über die Benutzeroberfläche oder MDM.

Ab macOS 15 Sequoia können Endbenutzer die Gatekeeper-Richtlinie nicht mehr über `spctl` umschalten. Die Verwaltung erfolgt über die Systemeinstellungen oder durch Bereitstellung eines MDM-Konfigurationsprofils mit der Nutzlast `com.apple.systempolicy.control`. Beispiel für einen Profilausschnitt, der den App Store und identifizierte Entwickler zulässt (aber nicht „Überall“):

<details>
<summary>MDM-Profil zum Zulassen des App Store und identifizierter Entwickler</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Dateien in Quarantäne

Beim **Herunterladen** einer Anwendung oder Datei **fügen bestimmte macOS-Programme** , etwa Webbrowser oder E-Mail-Clients, **ein erweitertes Dateiattribut hinzu**, das üblicherweise als „**Quarantäne-Flag**“ bezeichnet wird. Dieses Attribut dient als Sicherheitsmaßnahme, um **die Datei zu kennzeichnen** , damit erkennbar ist, dass sie aus einer nicht vertrauenswürdigen Quelle (dem Internet) stammt und möglicherweise Risiken birgt. Allerdings fügen nicht alle Anwendungen dieses Attribut hinzu. Beispielsweise umgehen gängige BitTorrent-Clientprogramme diesen Prozess normalerweise.

**Das Vorhandensein eines Quarantäne-Flags signalisiert macOS’ Gatekeeper-Sicherheitsfunktion, wenn ein Benutzer versucht, die Datei auszuführen**.

Wenn das **Quarantäne-Flag nicht vorhanden ist** (wie bei Dateien, die über manche BitTorrent-Clients heruntergeladen wurden), werden Gatekeepers **Prüfungen möglicherweise nicht durchgeführt**. Daher sollten Benutzer beim Öffnen von Dateien, die aus weniger sicheren oder unbekannten Quellen heruntergeladen wurden, Vorsicht walten lassen.

> [!NOTE] > **Die Prüfung** der **Gültigkeit** von Codesignaturen ist ein **ressourcenintensiver** Vorgang, der das Erzeugen kryptografischer **Hashes** des Codes und aller mitgelieferten Ressourcen umfasst. Außerdem erfordert die Prüfung der Zertifikatsgültigkeit eine **Online-Abfrage** bei den Servern von Apple, um festzustellen, ob das Zertifikat nach seiner Ausstellung widerrufen wurde. Aus diesen Gründen ist es **unpraktisch, bei jedem Start einer App eine vollständige Prüfung der Codesignatur und der Beglaubigung durchzuführen**.
>
> Daher werden diese Prüfungen **nur beim Ausführen von Apps mit dem Quarantäneattribut durchgeführt.**

> [!WARNING]
> Dieses Attribut muss von der **Anwendung gesetzt werden, die die Datei erstellt/herunterlädt** .
>
> Bei Dateien, die in einer Sandbox erstellt werden, wird dieses Attribut jedoch für jede Datei gesetzt. Und Apps außerhalb einer Sandbox können es selbst setzen oder den Schlüssel [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) in der **Info.plist** angeben, wodurch das System das erweiterte Attribut `com.apple.quarantine` für die erstellten Dateien setzt,

Außerdem werden alle Dateien unter Quarantäne gestellt, die von einem Prozess erstellt werden, der **`qtn_proc_apply_to_self`** aufruft. Oder die API **`qtn_file_apply_to_path`** fügt das Quarantäneattribut zu einem angegebenen Dateipfad hinzu.

Der Status lässt sich **überprüfen und aktivieren/deaktivieren** (Root-Rechte erforderlich) mit:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Außerdem lässt sich mit folgendem Befehl **prüfen, ob eine Datei das erweiterte Quarantäneattribut besitzt** :

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Mit folgendem Befehl kann der **Wert** der **erweiterten** **Attribute** überprüft und die App ermittelt werden, die das Quarantäneattribut geschrieben hat:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

Tatsächlich kann ein Prozess „Quarantäne-Flags für die von ihm erstellten Dateien setzen“ (ich habe bereits versucht, das USER_APPROVED-Flag auf eine erstellte Datei anzuwenden, aber es wird nicht übernommen):

<details>

<summary>Quarantäne-Flags im Quellcode anwenden</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Und dieses Attribut mit folgendem Befehl **entfernen** :

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Und mit folgendem Befehl alle Dateien in Quarantäne finden:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Quarantäneinformationen werden auch in einer zentralen, von LaunchServices verwalteten Datenbank unter **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** gespeichert, sodass die grafische Benutzeroberfläche Informationen über die Herkunft der Datei abrufen kann. Außerdem können Anwendungen, die ihre Herkunft verbergen möchten, diese Informationen überschreiben. Außerdem ist dies über die LaunchServices-APIs möglich.

#### **libquarantine.dylib**

Diese Bibliothek exportiert mehrere Funktionen, mit denen sich die Felder des erweiterten Attributs bearbeiten lassen.

Die `qtn_file_*`-APIs befassen sich mit Quarantänerichtlinien für Dateien, die `qtn_proc_*`-APIs werden auf Prozesse angewendet (Dateien, die vom Prozess erstellt wurden). Die nicht exportierten Funktionen `__qtn_syscall_quarantine*` wenden die Richtlinien an. Dazu rufen sie `mac_syscall` mit „Quarantine“ als erstem Argument auf, wodurch die Anfragen an `Quarantine.kext` gesendet werden.

#### **Quarantine.kext**

Die Kernel-Erweiterung ist nur über den **Kernel-Cache auf dem System** verfügbar. Du _kannst_ jedoch das **Kernel Debug Kit von** [**https://developer.apple.com/**](https://developer.apple.com/) herunterladen, das eine symbolisierte Version der Erweiterung enthält.

Diese Kext klinkt sich über MACF in mehrere Aufrufe ein, um alle Ereignisse im Lebenszyklus von Dateien abzufangen: Erstellen, Öffnen, Umbenennen, Erstellen von Hardlinks … und sogar `setxattr`, um zu verhindern, dass das erweiterte Attribut `com.apple.quarantine` gesetzt wird.

Außerdem verwendet sie einige MIBs:

- `security.mac.qtn.sandbox_enforce`: Erzwingt die Quarantäne zusammen mit der Sandbox
- `security.mac.qtn.user_approved_exec`: Quarantänisierte Prozesse können nur genehmigte Dateien ausführen

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Provenance-xattr (Ventura und neuer)

macOS 13 Ventura führte einen separaten Provenance-Mechanismus ein, der beim ersten erlaubten Start einer quarantänisierten App befüllt wird.<sup>[[2]](#references)</sup> Es werden zwei Artefakte erstellt:

- Das xattr `com.apple.provenance` im `.app`-Bundle-Verzeichnis (ein Binärwert fester Größe, der einen Primärschlüssel und Flags enthält).
- Eine Zeile in der Tabelle `provenance_tracking` in der ExecPolicy-Datenbank unter `/var/db/SystemPolicyConfiguration/ExecPolicy/`, in der der cdhash und Metadaten der App gespeichert sind.

Praktische Verwendung:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

XProtect ist eine in macOS integrierte **Anti-Malware-Funktion** . XProtect **prüft jede App beim ersten Start oder nach einer Änderung anhand seiner Datenbank** bekannter Malware und unsicherer Dateitypen. Wenn du eine Datei über bestimmte Apps wie Safari, Mail oder Nachrichten lädst, scannt XProtect die Datei automatisch. Wenn die Datei mit bekannter Malware aus der Datenbank übereinstimmt, **verhindert XProtect, dass sie ausgeführt wird** , und weist dich auf die Bedrohung hin.

Apple **aktualisiert die XProtect-Datenbank regelmäßig** mit neuen Malware-Definitionen. Diese Aktualisierungen werden automatisch auf deinen Mac geladen und installiert. So ist XProtect stets auf dem neuesten Stand der bekannten Bedrohungen.

Beachte jedoch, dass **XProtect keine vollwertige Antivirenlösung ist**. Es prüft nur eine bestimmte Liste bekannter Bedrohungen und bietet keine Zugriffsscans wie die meisten Antivirenprogramme.

Informationen zum neuesten XProtect-Update erhältst du mit folgendem Befehl:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

XProtect befindet sich an einem durch SIP geschützten Speicherort unter **/Library/Apple/System/Library/CoreServices/XProtect.bundle** . Im Bundle findest du Informationen, die XProtect verwendet:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Ermöglicht Code mit diesen cdhashes, veraltete Entitlements zu verwenden.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: Liste von Plug-ins und Erweiterungen, deren Laden anhand von BundleID und TeamID untersagt ist oder für die eine Mindestversion festgelegt ist.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Yara-Regeln zur Erkennung von Malware.
- **`XProtect.bundle/Contents/Resources/gk.db`**: SQLite3-Datenbank mit Hashes blockierter Anwendungen und TeamIDs.

Beachte, dass es unter **`/Library/Apple/System/Library/CoreServices/XProtect.app`** eine weitere App im Zusammenhang mit XProtect gibt, die nicht am Gatekeeper-Prozess beteiligt ist.

> XProtect Remediator: In modernen macOS-Versionen stellt Apple On-Demand-Scanner (XProtect Remediator) bereit, die regelmäßig über launchd ausgeführt werden, um Malware-Familien zu erkennen und zu beseitigen. Diese Scans lassen sich in den vereinheitlichten Protokollen beobachten:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Nicht Gatekeeper

> [!CAUTION]
> Beachte, dass Gatekeeper **nicht jedes Mal ausgeführt wird** , wenn du eine Anwendung ausführst. Nur _**AppleMobileFileIntegrity**_ (AMFI) **überprüft Signaturen von ausführbarem Code** , wenn du eine App ausführst, die bereits zuvor von Gatekeeper ausgeführt und überprüft wurde.

Daher war es früher möglich, eine App auszuführen, damit Gatekeeper sie zwischenspeichert, und anschließend **nicht ausführbare Dateien der Anwendung zu ändern** (wie Electron-asar- oder NIB-Dateien). Wenn keine weiteren Schutzmaßnahmen vorhanden waren, wurde die Anwendung mit den **schädlichen** Ergänzungen **ausgeführt** .

Das ist nun jedoch nicht mehr möglich, da macOS **Änderungen an Dateien** innerhalb von App-Paketen verhindert. Wenn du also den [Dirty-NIB](../macos-proces-abuse/macos-dirty-nib.md)-Angriff ausprobierst, wirst du feststellen, dass er sich nicht mehr ausnutzen lässt: Nachdem du die App ausgeführt hast, damit Gatekeeper sie zwischenspeichert, kannst du das Paket nicht mehr ändern. Und wenn du beispielsweise den Namen des Contents-Verzeichnisses wie im Exploit angegeben in NotCon änderst und anschließend die Hauptbinärdatei der App ausführst, damit Gatekeeper sie zwischenspeichert, wird ein Fehler ausgelöst und die App nicht ausgeführt.

Für einen Dylib-Hijacking-Test mit einer heruntergeladenen App, bei dem externe relative Pfade erhalten bleiben müssen, siehe [symbolisch verknüpfte ausführbare Datei und App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Gatekeeper-Umgehungen

Jede Möglichkeit, Gatekeeper zu umgehen (also den Nutzer dazu zu bringen, etwas herunterzuladen und auszuführen, obwohl Gatekeeper dies verhindern sollte), gilt als Sicherheitslücke in macOS. Dies sind einige CVEs für Techniken, mit denen Gatekeeper in der Vergangenheit umgangen werden konnte:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Es wurde festgestellt, dass Dateien mit **Pfaden von mehr als 886 Zeichen** das erweiterte Attribut com.apple.quarantine nicht erhalten, wenn das **Archivierungsprogramm** zum Entpacken verwendet wird. Dadurch können diese Dateien unbeabsichtigt die Sicherheitsprüfungen von Gatekeeper **umgehen** .<sup>[[5]](#references)</sup>

Weitere Informationen findest du im [**Originalbericht**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810).<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Wenn eine Anwendung mit **Automator** erstellt wird, befinden sich die Informationen darüber, was sie ausführen soll, in `application.app/Contents/document.wflow` und nicht in der ausführbaren Datei. Die ausführbare Datei ist lediglich eine generische Automator-Binärdatei namens **Automator Application Stub**.

Daher könntest du `application.app/Contents/MacOS/Automator\ Application\ Stub` **mithilfe eines symbolischen Links auf einen anderen Automator Application Stub im System verweisen lassen** . Dieser führt dann den Inhalt von `document.wflow` aus (dein Skript), **ohne Gatekeeper auszulösen** , da die tatsächliche ausführbare Datei nicht über das Quarantäne-xattr verfügt.<sup>[[6]](#references)</sup>

Beispiel für den erwarteten Speicherort: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Weitere Informationen findest du im [**Originalbericht**](https://ronmasas.com/posts/bypass-macos-gatekeeper).<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

Bei dieser Umgehungsmethode wurde eine ZIP-Datei erstellt, deren Komprimierung mit `application.app/Contents` statt mit `application.app` begann. Daher wurde das **Quarantäneattribut** auf alle **Dateien aus `application.app/Contents`** angewendet, aber **nicht auf `application.app`**, das Gatekeeper überprüfte. Dadurch wurde Gatekeeper umgangen: Beim Ausführen von `application.app` **hatte diese nicht das Quarantäneattribut.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Weitere Informationen finden Sie im [**Originalbericht**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/).<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Auch wenn sich die Komponenten unterscheiden, ähnelt die Ausnutzung dieser Sicherheitslücke stark der vorherigen. In diesem Fall erstellen wir ein Apple-Archiv aus **`application.app/Contents`** , sodass **`application.app` beim Entpacken kein Quarantäneattribut erhält** , wenn es mit dem **Archivierungsprogramm** entpackt wird.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Weitere Informationen finden Sie im [**Originalbericht**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/).<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

Mit der ACL **`writeextattr`** lässt sich verhindern, dass jemand ein Attribut in eine Datei schreibt:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Informationen zum Mechanismus `com.apple.acl.text`/AppleDouble und zur vollständigen Reproduktion der Sidecar-Datei finden Sie unter [Reproduktion der AppleDouble-ACL-Umgehung des Quarantäneschutzes](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). Die ZIP-Variante der Gatekeeper-App verwendet die folgende Abfolge:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Weitere Informationen finden Sie im [**Originalbericht**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/).<sup>[[9]](#references)</sup>

Beachten Sie, dass sich dies auch mit AppleArchives ausnutzen ließ:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Es wurde entdeckt, dass **Google Chrome heruntergeladenen Dateien das Quarantäneattribut nicht zuwies** , und zwar aufgrund interner Probleme von macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

AppleDouble speichert die Attribute einer Datei in einer separaten Datei, deren Name mit `._` beginnt; so lassen sich Dateiattribute **zwischen macOS-Computern** kopieren. Nach dem Entpacken einer AppleDouble-Datei erhielt die Datei mit dem Präfix `._` jedoch **nicht das Quarantäneattribut**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Dateien erstellen zu können, denen kein Quarantäneattribut zugewiesen wird, ermöglichte es, **Gatekeeper zu umgehen.** Der Trick bestand darin, eine **DMG-Datei-Anwendung zu erstellen** , die der AppleDouble-Namenskonvention folgt (mit `._` beginnt), und eine **sichtbare Datei als symbolischen Link auf diese verborgene** Datei ohne Quarantäneattribut anzulegen.\
Wird die **DMG-Datei ausgeführt**, **umgeht sie Gatekeeper**, da sie kein Quarantäneattribut hat.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Apple behob mit verbesserten Prüfungen einen Logikfehler in LaunchServices in macOS Sonoma 14.0. In der öffentlichen Sicherheitshinweis wird lediglich erwähnt, dass eine App Gatekeeper umgehen konnte. Leiten Sie daher allein aus dem CVE-Eintrag weder ein bestimmtes Trägerformat noch eine konkrete Ausnutzungskette ab.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Eine Gatekeeper-Umgehung in macOS 14.4 (veröffentlicht im März 2024), die auf die Verarbeitung schädlicher ZIP-Dateien durch `libarchive` zurückzuführen war, ermöglichte es Apps, der Prüfung zu entgehen. Aktualisieren Sie auf Version 14.4 oder höher, in der Apple das Problem behoben hat.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Ein in eine heruntergeladene App eingebetteter **Automator-Workflow für eine Schnellaktion** konnte ohne Gatekeeper-Prüfung ausgelöst werden, weil Workflows als Daten behandelt und vom Automator-Hilfsprogramm außerhalb des üblichen Ablaufs der Notarisierungsabfrage ausgeführt wurden. Eine entsprechend präparierte `.app`, die eine Schnellaktion zum Ausführen eines Shellskripts enthielt (z. B. in `Contents/PlugIns/*.workflow/Contents/document.wflow`), konnte daher unmittelbar beim Start ausgeführt werden. Apple hat in Ventura **13.7**, Sonoma **14.7** und Sequoia **15** einen zusätzlichen Zustimmungsdialog hinzugefügt und den Prüfpfad korrigiert.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Fehler bei der Weitergabe der Quarantäne an Extraktions- und Kopiergrenzen

Eine Studie aus dem Jahr 2024 stellte Lücken bei der Weitergabe in den getesteten Versionen von iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) und 7z Utility (DMG/ZIP/7Z) fest. Außerdem beobachtete sie, dass das Attribut beim Kopieren von VMware Tools vom Host zum Gast verloren ging. Mehrere Anbieter kündigten anschließend Fehlerbehebungen an. Betrachten Sie diese Namen daher als Ansatzpunkte für **versionsspezifische erneute Tests** und nicht als dauerhafte Liste anfälliger Software. Dasselbe Problem an Vertrauensgrenzen betrifft native Unix-Workflows: `curl`/`scp` fügen keine Quarantäne hinzu, und Kommandozeilenprogramme wie `tar`/`unzip` übernehmen sie nicht automatisch aus einem Trägerarchiv.<sup>[[15]](#references)</sup>

Vergleichen Sie bei offensiven Tests den Träger und die endgültige App nach **jedem** Übergang durch Browser, E-Mail-Client, Archiv, Disk-Image, Cloud-Synchronisierung, freigegebenen Ordner und VM-Kopie. Eine ausdrückliche Ablehnung durch `spctl` behebt kein fehlendes xattr: Ohne Quarantäne wird die reguläre Gatekeeper-Prüfung beim ersten Öffnen möglicherweise nie angefordert.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (aus diesem [Vortrag](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Erstellen Sie ein Verzeichnis mit einer App.
- Fügen Sie der App uchg hinzu.
- Komprimieren Sie die App in eine tar.gz-Datei.
- Senden Sie die tar.gz-Datei an ein Opfer.
- Das Opfer öffnet die tar.gz-Datei und führt die App aus.
- Gatekeeper überprüft die App nicht.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Quarantäne-xattr verhindern

Wird einem „.app“-Bundle das Quarantäne-xattr nicht hinzugefügt, wird beim Ausführen **Gatekeeper nicht ausgelöst**.

Unter [macOS FS Tricks](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) finden Sie dateisystem-, flag-, ACL- und AppleDouble-basierte Methoden, mit denen sich erweiterte Attribute verhindern oder verwerfen lassen.





## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Apple Platform Security: Informationen zum Sicherheitsinhalt von macOS Sonoma 14.4 (einschließlich CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Wie macOS jetzt die Herkunft von Apps nachverfolgt](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: Informationen zum Sicherheitsinhalt von macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: macOS 15 Sequoia entfernt die Gatekeeper-Umgehung über „Öffnen“ per Ctrl-Klick](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: Die Entdeckung von CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990: Gatekeeper von macOS umgehen](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Jamf Threat Labs entdeckt Safari-Sicherheitslücke, die eine Umgehung von Gatekeeper ermöglicht](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Jamf Threat Labs entdeckt eine Schwachstelle im macOS-Archivierungsprogramm, die eine Umgehung von Gatekeeper ermöglicht (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Gatekeepers Achillesferse: Eine macOS-Schwachstelle aufgedeckt](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: Entdeckung einer Gatekeeper-Umgehung (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Mit Unterstützung von Mac Monitor einen Gatekeeper-Umgehungs-Exploit finden und melden](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: Umgehung der macOS-Sicherheits- und Datenschutzmechanismen – von Gatekeeper bis zum Systemintegritätsschutz (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: Informationen zum Sicherheitsinhalt von macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Apple Developer Forums: Ein notarisiertes Produkt testen](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: Gatekeeper-Umgehung – Schwachstellen in einem macOS-Sicherheitsmechanismus aufdecken](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
