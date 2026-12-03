# macOS-Red-Teaming

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="abusing-mdms"></span>MDMs ausnutzen

- JAMF Pro: `jamf checkJSSConnection`
- Kandji

Wenn es Ihnen gelingt, **Administrator-Anmeldedaten zu kompromittieren** , um auf die Verwaltungsplattform zuzugreifen, können Sie **potenziell alle Computer kompromittieren** , indem Sie Ihre Malware auf den Geräten verteilen.

Für Red Teaming in macOS-Umgebungen empfiehlt es sich dringend, ein gewisses Verständnis davon zu haben, wie MDMs funktionieren:


{{#ref}}
macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="using-mdm-as-a-c2"></span>MDM als C2 verwenden

Ein MDM hat die Berechtigung, Profile zu installieren, abzufragen oder zu entfernen, Anwendungen zu installieren, lokale Administratorkonten zu erstellen, ein Firmware-Passwort festzulegen, den FileVault-Schlüssel zu ändern ...

Um ein eigenes MDM zu betreiben, müssen Sie **Ihre CSR von einem Anbieter signieren lassen**, was Sie mit [**https://mdmcert.download/**](https://mdmcert.download/) versuchen könnten. Für den Betrieb eines eigenen MDM für Apple-Geräte können Sie auch [**MicroMDM**](https://github.com/micromdm/micromdm) verwenden.

Die MDM-Registrierung macht das TLS-Zertifikat des Verwaltungsservers **nicht** automatisch zu einer vertrauenswürdigen Zertifizierungsstelle und gewährt auch keine App-Signaturidentität. Verwendet der Server eine private Zertifizierungsstelle, müssen deren Stamm- und Zwischenzertifikate im Registrierungsprofil oder in einem separaten Vertrauensprofil bereitgestellt werden. Die für die MDM-Authentifizierung verwendete Client-Identität ist ein anderes Zertifikat.<sup>[[7]](#references)</sup>

Ein heruntergeladenes MDM-Registrierungsprofil (`.mobileconfig`) muss geöffnet und unter **Systemeinstellungen → Allgemein → Geräteverwaltung** genehmigt werden. Es reicht nicht aus, es in ein als Root installiertes `.pkg` oder ein mit Safari geöffnetes ZIP-Archiv zu legen, um einen aktuellen Mac unbemerkt zu registrieren. Siehe [Verhalten von Konfigurationsprofilen](../macos-auto-start-locations.md#configuration-profiles-mobileconfig).<sup>[[8]](#references)</sup>

Die automatische Geräteregistrierung während des Systemassistenten ist ein separater Ablauf. Die abweichenden Voraussetzungen finden Sie unter [unrechtmäßige Registrierung eines Geräts einer anderen Organisation](macos-mdm/enrolling-devices-in-other-organisations.md).<sup>[[9]](#references)</sup>

**Der Mythic-Agent Orthrus** verwendet diese Technik.

### <span class="translation-source-anchor" id="deploying-a-package-through-a-controlled-mdm"></span>Ein Paket über ein kontrolliertes MDM bereitstellen

Auf einem **überwachten Mac mit macOS 26 oder neuer** ermöglicht die Kontrolle über den MDM-Dienst eine Deklaration von `com.apple.configuration.package` im Systembereich.<sup>[[10]](#references)</sup> Das Paket muss über eine Signatur verfügen, die das Gerät überprüfen kann, aber seine App benötigt keine separate Developer-ID-Signatur: Gatekeeper überprüft keine Apps, die über die Geräteverwaltung installiert wurden.<sup>[[11]](#references)</sup> Ein vertrauenswürdiges TLS-Serverzertifikat allein verschafft dem Betreiber weder den privaten Schlüssel noch die erforderliche Signierberechtigung für diese Paketsignatur. dem Betreiber weder den privaten Schlüssel noch die erforderliche Signierberechtigung für diese Paketsignatur.<sup>[[11]](#references)[[12]](#references)</sup>

Erstellen Sie ein signiertes Testpaket, berechnen Sie dessen Digest und veröffentlichen Sie sowohl das Paket als auch eine `ManifestURL`-Plist über HTTPS. Das Manifest benötigt ein `software-package`-Asset mit URL und SHA-256 sowie eine eindeutige `bundle-identifier` und `bundle-version`.<sup>[[11]](#references)</sup> Senden Sie anschließend eine Paketdeklaration mit dieser Manifest-URL und setzen Sie `InstallBehavior.Install` auf `Required`; prüfen Sie das Statuselement `package.list` auf Installationsstatus oder Fehler.<sup>[[10]](#references)[[11]](#references)</sup>

```bash
pkgbuild --component ./Test.app --install-location /Applications --sign "Package Signing Certificate" ./Test.pkg
shasum -a 256 ./Test.pkg
```

Eine minimale erforderliche Installationsdeklaration, die über den MDM-Dienst übermittelt wird, sieht folgendermaßen aus (ersetzen Sie die URL und beide UUIDs).<sup>[[10]](#references)</sup>

```json
{
  "Type": "com.apple.configuration.package",
  "Identifier": "11111111-1111-4111-8111-111111111111",
  "ServerToken": "22222222-2222-4222-8222-222222222222",
  "Payload": {
    "ManifestURL": "https://mdm.example.org/TestPackage.plist",
    "InstallBehavior": {"Install": "Required"}
  }
}
```

### <span class="translation-source-anchor" id="abusing-jamf-pro"></span>JAMF PRO missbrauchen

JAMF kann **benutzerdefinierte Skripte** (vom Systemadministrator entwickelte Skripte), **native Payloads** (lokale Kontoerstellung, EFI-Passwort festlegen, Datei-/Prozessüberwachung …) und **MDM** (Gerätekonfigurationen, Gerätezertifikate …) ausführen.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="jamf-self-enrolment"></span>JAMF-Selbstregistrierung

Rufen Sie eine Seite wie `https://<company-name>.jamfcloud.com/enroll/` auf, um zu prüfen, ob die **Selbstregistrierung aktiviert** ist. Falls ja, werden möglicherweise **Anmeldedaten für den Zugriff angefordert**.

Mit dem Skript [**JamfSniper.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfSniper.py) können Sie einen Password-Spraying-Angriff durchführen.

Außerdem könnten Sie nach dem Finden gültiger Anmeldedaten mit dem folgenden Formular weitere Benutzernamen per Brute-Force-Angriff ausprobieren:

![JAMF PRO missbrauchen – JAMF-Selbstregistrierung: Außerdem könnten Sie nach dem Finden gültiger Anmeldedaten mit dem folgenden Formular weitere Benutzernamen per Brute-Force-Angriff ausprobieren](<../../images/image (107).png>)

#### <span class="translation-source-anchor" id="jamf-device-authentication"></span>JAMF-Geräteauthentifizierung

<figure><img src="../../images/image (167).png" alt=""><figcaption></figcaption></figure>

Die Binärdatei **`jamf`** enthielt das Geheimnis zum Öffnen des Schlüsselbunds, das zum Zeitpunkt der Entdeckung für alle **freigegeben** war. Es lautete: **`jk23ucnq91jfu9aj`**.<sup>[[5]](#references)</sup>\
Außerdem bleibt jamf als **LaunchDaemon** unter **`/Library/LaunchAgents/com.jamf.management.agent.plist`** **dauerhaft aktiv** .

#### <span class="translation-source-anchor" id="jamf-device-takeover"></span>JAMF-Geräteübernahme

Die **JSS** - (Jamf Software Server-)**URL** , die **`jamf`** verwendet, befindet sich unter **`/Library/Preferences/com.jamfsoftware.jamf.plist`**.\
Diese Datei enthält im Wesentlichen die URL:

```bash
plutil -convert xml1 -o - /Library/Preferences/com.jamfsoftware.jamf.plist

[...]
	<key>is_virtual_machine</key>
	<false/>
	<key>jss_url</key>
	<string>https://subdomain-company.jamfcloud.com/</string>
	<key>last_management_framework_change_id</key>
	<integer>4</integer>
[...]
```

Ein Angreifer könnte also ein bösartiges Paket (`pkg`) einschleusen, das bei der Installation **diese Datei überschreibt** und dabei die **URL auf einen Mythic-C2-Listener eines Typhon-Agenten setzt** , sodass JAMF als C2 missbraucht werden kann.

```bash
# After changing the URL you could wait for it to be reloaded or execute:
sudo jamf policy -id 0

# TODO: There is an ID, maybe it's possible to have the real jamf connection and another one to the C2
```

#### <span class="translation-source-anchor" id="jamf-impersonation"></span>JAMF-Imitation

Um zwischen einem Gerät und JMF die **Kommunikation nachzuahmen** , benötigen Sie:

- Die **UUID** des Geräts: `ioreg -d2 -c IOPlatformExpertDevice | awk -F" '/IOPlatformUUID/{print $(NF-1)}'`
- Den **JAMF-Schlüsselbund** aus `/Library/Application\ Support/Jamf/JAMF.keychain`, der das Gerätezertifikat enthält

Anhand dieser Informationen **erstellen Sie eine VM** mit der **gestohlenen** Hardware-**UUID** und **deaktiviertem SIP**, schleusen Sie den **JAMF-Schlüsselbund** ein, **hängen Sie sich in den** Jamf-**Agenten** ein und stehlen Sie dessen Informationen.

#### <span class="translation-source-anchor" id="secrets-stealing"></span>Geheimnisse stehlen

<figure><img src="../../images/image (1025).png" alt=""><figcaption><p>a</p></figcaption></figure>

Sie können auch den Speicherort `/Library/Application Support/Jamf/tmp/` auf **benutzerdefinierte Skripte** überwachen, die Administratoren möglicherweise über Jamf ausführen möchten, da sie dort **abgelegt, ausgeführt und entfernt** werden. Diese Skripte **könnten Anmeldedaten enthalten**.

Allerdings könnten **Anmeldedaten** diesen Skripten als **Parameter** übergeben werden. Daher sollten Sie `ps aux | grep -i jamf` überwachen (auch ohne Root-Rechte).

Das Skript [**JamfExplorer.py**](https://github.com/WithSecureLabs/Jamf-Attack-Toolkit/blob/master/JamfExplorer.py) kann auf neu hinzugefügte Dateien und neue Prozessargumente lauschen.

### <span class="translation-source-anchor" id="macos-remote-access"></span>Remotezugriff auf macOS

Und auch etwas zu den „speziellen“ **Netzwerk** -**Protokollen** von **macOS** :


{{#ref}}
../macos-security-and-privilege-escalation/macos-protocols.md
{{#endref}}

## Active Directory

Manchmal stellt man fest, dass der **MacOS-Computer mit einem AD verbunden ist**. In diesem Szenario sollten Sie versuchen, das Active Directory wie gewohnt zu **enumerieren** . Auf den folgenden Seiten finden Sie **Hilfe** :


{{#ref}}
../../network-services-pentesting/pentesting-ldap.md
{{#endref}}


{{#ref}}
../../windows-hardening/active-directory-methodology/
{{#endref}}


{{#ref}}
../../network-services-pentesting/pentesting-kerberos-88/
{{#endref}}

Einige **lokale MacOS-Tools** können ebenfalls hilfreich sein, zum Beispiel `dscl`:

```bash
dscl "/Active Directory/[Domain]/All Domains" ls /
```

Außerdem gibt es einige für MacOS entwickelte Tools, mit denen sich das AD automatisch enumerieren und Kerberos erkunden lässt:

- [**Machound**](https://github.com/XMCyber/MacHound): MacHound ist eine Erweiterung des Auditing-Tools Bloodhound, mit der sich Active-Directory-Beziehungen auf MacOS-Hosts erfassen und in die Datenbank einlesen lassen.<sup>[[2]](#references)</sup>
- [**Bifrost**](https://github.com/its-a-feature/bifrost): Bifrost ist ein Objective-C-Projekt zur Interaktion mit den Heimdal-krb5-APIs unter macOS. Ziel des Projekts ist es, bessere Sicherheitstests rund um Kerberos auf macOS-Geräten mithilfe nativer APIs zu ermöglichen, ohne dass weitere Frameworks oder Pakete auf dem Zielsystem erforderlich sind.
- [**Orchard**](https://github.com/its-a-feature/Orchard): Ein JavaScript-for-Automation-Tool (JXA) zur Enumeration von Active Directory.

### <span class="translation-source-anchor" id="domain-information"></span>Domäneninformationen

```bash
echo show com.apple.opendirectoryd.ActiveDirectory | scutil
```

### <span class="translation-source-anchor" id="users"></span>Benutzer

Es gibt drei Arten von MacOS-Benutzern:

- **Lokale Benutzer** — Sie werden vom lokalen OpenDirectory-Dienst verwaltet und sind in keiner Weise mit Active Directory verbunden.
- **Netzwerkbenutzer** — Flüchtige Active-Directory-Benutzer, die für die Authentifizierung eine Verbindung zum DC-Server benötigen.
- **Mobile Benutzer** — Active-Directory-Benutzer mit einer lokalen Sicherung ihrer Anmeldedaten und Dateien.

Die lokalen Informationen zu Benutzern und Gruppen werden im Ordner _/var/db/dslocal/nodes/Default._ gespeichert.\
Beispielsweise sind die Informationen zum Benutzer _mark_ unter _/var/db/dslocal/nodes/Default/users/mark.plist_ und die Informationen zur Gruppe _admin_ unter _/var/db/dslocal/nodes/Default/groups/admin.plist_ gespeichert.

Zusätzlich zu den HasSession- und AdminTo-Kanten fügt **MacHound der Bloodhound-Datenbank drei neue Kanten hinzu** :<sup>[[2]](#references)</sup>

- **CanSSH** – Entität, die per SSH auf den Host zugreifen darf
- **CanVNC** – Entität, die per VNC auf den Host zugreifen darf
- **CanAE** – Entität, die AppleEvent-Skripte auf dem Host ausführen darf

```bash
#User enumeration
dscl . ls /Users
dscl . read /Users/[username]
dscl "/Active Directory/TEST/All Domains" ls /Users
dscl "/Active Directory/TEST/All Domains" read /Users/[username]
dscacheutil -q user

#Computer enumeration
dscl "/Active Directory/TEST/All Domains" ls /Computers
dscl "/Active Directory/TEST/All Domains" read "/Computers/[compname]$"

#Group enumeration
dscl . ls /Groups
dscl . read "/Groups/[groupname]"
dscl "/Active Directory/TEST/All Domains" ls /Groups
dscl "/Active Directory/TEST/All Domains" read "/Groups/[groupname]"

#Domain Information
dsconfigad -show
```

Weitere Informationen unter [https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)<sup>[[3]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="computer-password"></span>Computer$-Passwort

Passwörter abrufen mit:

```bash
bifrost --action askhash --username [name] --password [password] --domain [domain]
```

Es ist möglich, auf das **`Computer$`** -Passwort im System-Schlüsselbund zuzugreifen.

### <span class="translation-source-anchor" id="over-pass-the-hash"></span>Über-Pass-the-Hash

Ein TGT für einen bestimmten Benutzer und Dienst abrufen:

```bash
bifrost --action asktgt --username [user] --domain [domain.com] \
       --hash [hash] --enctype [enctype] --keytab [/path/to/keytab]
```

Sobald das TGT erfasst wurde, kann es mit folgendem Befehl in die aktuelle Sitzung injiziert werden:

```bash
bifrost --action asktgt --username test_lab_admin \
       --hash CF59D3256B62EE655F6430B0F80701EE05A0885B8B52E9C2480154AFA62E78 \
       --enctype aes256 --domain test.lab.local
```

### Kerberoasting

```bash
bifrost --action asktgs --spn [service] --domain [domain.com] \
       --username [user] --hash [hash] --enctype [enctype]
```

Mit den erhaltenen Servicetickets kann versucht werden, auf Freigaben anderer Computer zuzugreifen:

```bash
smbutil view //computer.fqdn
mount -t smbfs //server/folder /local/mount/point
```

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Zugriff auf den Schlüsselbund

Der Schlüsselbund enthält mit hoher Wahrscheinlichkeit sensible Informationen, die bei einem Zugriff ohne Auslösen einer Eingabeaufforderung dazu beitragen können, eine Red-Team-Übung voranzubringen:


{{#ref}}
macos-keychain.md
{{#endref}}

## <span class="translation-source-anchor" id="external-services"></span>Externe Dienste

Red Teaming unter macOS unterscheidet sich vom üblichen Red Teaming unter Windows, da **macOS in der Regel direkt in mehrere externe Plattformen integriert ist**. Eine gängige macOS-Konfiguration ermöglicht den Zugriff auf den Computer mit **synchronisierten OneLogin-Anmeldedaten sowie den Zugriff auf verschiedene externe Dienste** (wie GitHub, AWS usw.) über OneLogin.

## <span class="translation-source-anchor" id="misc-red-team-techniques"></span>Sonstige Red-Team-Techniken

### Safari

Wenn in Safari eine Datei heruntergeladen wird und es sich um eine „sichere“ Datei handelt, wird sie **automatisch geöffnet**. Wenn Sie beispielsweise **eine ZIP-Datei herunterladen**, wird sie automatisch entpackt:<sup>[[1]](#references)</sup>

<figure><img src="../../images/image (226).png" alt=""><figcaption></figcaption></figure>



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Gone Apple Pickin’: Red Teaming MacOS Environments in 2021 – Cedric Owens (DEF CON 29)](https://www.youtube.com/watch?v=IiMladUbL6E)
- [2] [MacHound: Eine Lösung für auf Active Directory basierende Angriffe auf macOS](https://medium.com/xm-cyber/introducing-machound-a-solution-to-macos-active-directory-based-attacks-2a425f0a22b6)
- [3] [its-a-feature – Domain Enumeration Commands (dscl / net / ldapsearch equivalents)](https://gist.github.com/its-a-feature/1a34f597fb30985a2742bb16116e74e0)
- [4] [Komm auf die dunkle Seite, wir haben Äpfel: So wird die macOS-Verwaltung böse](https://www.youtube.com/watch?v=pOQOh07eMxY)
- [5] [OBTS v3.0: „An Attackers Perspective on Jamf Configurations“ – Luke Roberts / Calum Hall](https://www.youtube.com/watch?v=ju1IYWUv4ZA)
- [6] [Active Directory Discovery with a Mac – its-a-feature](https://its-a-feature.github.io/posts/2018/01/Active-Directory-Discovery-with-a-Mac/)
- [7] [Apple – Verwalten von Zertifikaten für Geräteverwaltungsdienste und Geräte](https://developer.apple.com/documentation/devicemanagement/managing-certificates-for-device-management-services-and-devices)
- [8] [Apple – Konfigurationsprofile auf dem Mac verwenden](https://support.apple.com/en-gb/guide/mac-help/mh35561/mac)
- [9] [Apple – Geräteverwaltung mithilfe von Registrierungsprofilen bereitstellen](https://developer.apple.com/documentation/devicemanagement/deploying-device-management-enrollment-profiles)
- [10] [Apple – Paketdeklaration](https://developer.apple.com/documentation/devicemanagement/package)
- [11] [Apple – Pakete installieren](https://developer.apple.com/documentation/devicemanagement/installing-packages)
- [12] [Apple – Identitäten](https://developer.apple.com/documentation/security/identities)
{{#include ../../banners/hacktricks-training.md}}
