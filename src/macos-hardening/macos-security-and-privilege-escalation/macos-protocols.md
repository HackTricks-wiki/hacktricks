# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>macOS-Netzwerkdienste und -protokolle

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Dienste für den Fernzugriff

Dies sind gängige Dienste für den Fernzugriff auf macOS-Systeme.<sup>[[11]](#references)</sup>\
Sie können diese Dienste unter `System Settings` --> `Sharing`<sup>[[1]](#references)</sup> aktivieren/deaktivieren.

- **VNC**, bekannt als „Bildschirmfreigabe“ (TCP: 5900)
- **SSH**, bezeichnet als „Entfernte Anmeldung“ (TCP: 22)
- **Apple Remote Desktop** (ARD) oder „Entfernte Verwaltung“ (TCP: 3283, TCP: 5900)
- **AppleEvent**, bekannt als „Entfernte Apple-Ereignisse“ (TCP: 3031)

Prüfen Sie mit folgendem Befehl, ob einer dieser Dienste aktiviert ist:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Freigabekonfiguration lokal auflisten

Wenn Sie bereits lokale Codeausführung auf einem Mac haben, **prüfen Sie den konfigurierten Status** und nicht nur die lauschenden Sockets. `systemsetup` und `launchctl` zeigen normalerweise an, ob der Dienst administrativ aktiviert ist, während `kickstart` und `system_profiler` dabei helfen, die effektive ARD-/Freigabekonfiguration zu bestätigen:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>ARD-Penetrationstests

Apple Remote Desktop (ARD) ist eine erweiterte, auf macOS zugeschnittene Version von [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing) mit zusätzlichen Funktionen. Eine bemerkenswerte Schwachstelle von ARD ist die Authentifizierung des Steuerbildschirm-Passworts, bei der nur die ersten 8 Zeichen des Passworts verwendet werden, wodurch der Dienst anfällig für [Brute-Force-Angriffe](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) mit Tools wie Hydra oder [GoRedShell](https://github.com/ahhh/GoRedShell/) ist, da standardmäßig keine Ratenbegrenzung gilt.<sup>[[2]](#references)</sup>

Verwundbare Instanzen lassen sich mit dem `vnc-info`-Skript von **nmap** identifizieren. Dienste, die `VNC Authentication (2)` unterstützen, sind aufgrund der Beschränkung auf 8 Zeichen besonders anfällig für Brute-Force-Angriffe.

Um ARD für verschiedene administrative Aufgaben wie Rechteausweitung, GUI-Zugriff oder Benutzerüberwachung zu aktivieren, verwenden Sie den folgenden Befehl:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

ARD bietet flexible Steuerungsebenen, darunter Beobachtung, gemeinsame Steuerung und vollständige Kontrolle. Die Sitzungen bleiben auch nach einer Änderung des Benutzerpassworts bestehen. Damit können Unix-Befehle direkt gesendet und für administrative Benutzer als Root ausgeführt werden. Zu den bemerkenswerten Funktionen zählen die Aufgabenplanung und die Remote-Spotlight-Suche, mit der sich sensible Dateien auf mehreren Rechnern aus der Ferne und mit geringer Auswirkung suchen lassen.

Aus Sicht eines Operators hat **Monterey 12.1+ die Abläufe zur Aktivierung des Fernzugriffs geändert** – insbesondere in verwalteten Geräteflotten. Wenn Sie bereits die Kontrolle über das MDM des Opfers haben, ist Apples Befehl `EnableRemoteDesktop` oft die sauberste Möglichkeit, die Remotedesktopfunktion auf neueren Systemen zu aktivieren. Wenn Sie bereits Zugriff auf den Host haben, eignet sich `kickstart` weiterhin dazu, ARD-Berechtigungen über die Befehlszeile zu prüfen oder neu zu konfigurieren.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Missbrauch der Apple-Bildschirmfreigabe (RFB 003.889 / Sicherheitstyp 36) zum Dateikopieren vor der Authentifizierung

Aktuelle Untersuchungen zu `screensharingd` haben gezeigt, dass Apples Bildschirmfreigabe nicht immer nur die klassische VNC-Authentifizierung verwendet: Neuere Builds nutzen **RFB `003.889`** und geben **Sicherheitstyp `36`** bekannt, wobei die Authentifizierung zunächst über **SRP** erfolgt und **ChaCha20-Poly1305** erst aktiviert wird, nachdem `ccsrp_server_verify_session` erfolgreich war. Der öffentliche Bericht gibt an, dass der Fehler in **macOS Tahoe 26.6** (**27. Juli 2026**) behoben wurde.<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Ein nützliches Muster, das man sich merken sollte, ist die **Umgehung durch einen veralteten Statuswert im Parser**: Nach einem erfolgreichen Lesen der 4-Byte-Länge muss jeder Zweig für übergroße Werte oder Fehler einen neuen Fehler zurückgeben. Bei betroffenen Builds führt eine SRP-Frame-Länge in Big-Endian-Format **`>= 32768`** dazu, dass der Ablehnungspfad den vorherigen Erfolg von `NetBufferRead` (`0`) wiederverwendet. Dadurch setzt der Aufrufer die Sitzung als authentifiziert, obwohl kein Passwortnachweis erbracht und keine Transportverschlüsselung eingerichtet wurde. Da ungelesene Bytes im gemeinsamen Socket-Puffer verbleiben, kann ein Angreifer **fehlerhafte SRP-Daten und RFB-Nachrichten nach der Authentifizierung in einem TCP-Burst bündeln** , sodass sie als **unverschlüsselter authentifizierter Datenverkehr** verarbeitet werden.<sup>[[8]](#references)</sup>

Nach der Umgehung wird Apples proprietäre Nachricht zum **Dateikopieren** **`0x22`** zu einer **Primitivfunktion zum Lesen und Schreiben beliebiger Dateien als Root** , da `screensharingd` mit Root-Rechten läuft:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: beliebige Dateien lesen
- `kind=2` / `StartFileReceive`: beliebige Dateien schreiben
- Unterschiedliche Werte für `sid` ermöglichen es, mehrere Transaktionen über eine Verbindung zu bündeln
- Setzen Sie bei `kind=101` (`NewItem`) Byte `14` / `arg[0]` für eine reguläre Datei auf `0x01`, den Payload-Offset `+42` auf eine **von null verschiedene** Dateigröße in Big-Endian-Format und den Payload-Offset `+0x5a` auf den gewünschten Unix-Modus (`0600`, wenn eine Crontab als Ziel dienen soll)

Interessante Möglichkeiten für Folgeaktionen nach dem Schreiben in beschreibbare Pfade sind **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** und **`/var/root/.ssh/authorized_keys`**. **SIP verhindert weder die Authentifizierungsumgehung noch das Lesen von Dateien mit Root-Rechten**, verhindert jedoch das Schreiben in manche Ziele wie **`/var/at`**, sodass eine Ausführung über cron nur bei deaktiviertem SIP funktioniert. Auf Hosts mit standardmäßig aktiviertem SIP sollten Sie eher an **„das Schreiben von Dateien mit Root-Rechten in privilegierte, automatisch eingelesene Dateien“** denken als an eine sofortige Codeausführung.<sup>[[8]](#references)</sup>

Ein weiterer Fallstrick bei SRP aus derselben Untersuchung: Server müssen **`A mod N != 0`** (gemäß RFC 5054) validieren, nicht nur `A > 0`. Die Akzeptanz von **`A = N`** kann dazu führen, dass das gemeinsame Geheimnis null ist, und die Passwortüberprüfung untergraben.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Ideen zur Erkennung**

- Sitzungen mit Sicherheitstyp `36`, bei denen die Länge des ersten SRP-Frames **`>= 32768`** beträgt
- Sitzungen, die mit der Verarbeitung unverschlüsselter Dateikopierdaten **`0x22`** beginnen, bevor ein erfolgreicher SRP-Nachweis erbracht oder eine Verschlüsselung eingerichtet wurde
- Wiederholte kurzlebige Verbindungsversuche gegen **TCP/5900** sowie mehrere Dateikopier-`sid`-Werte in einem Burst
- Unerwartete Erstellung von **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, oder **`/var/root/.ssh/authorized_keys`** nach einer Aktivierung der Bildschirmfreigabe

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Penetrationstests für Remote Apple Events (RAE / EPPC)

Apple bezeichnet diese Funktion in den aktuellen Systemeinstellungen als **Remote-Skripting für Apps** . Im Hintergrund stellt sie den **Apple Event Manager** über **EPPC** auf **TCP/3031** über den Dienst `com.apple.AEServer` remote bereit. Palo Alto Unit 42 hob die Funktion erneut als praktische Möglichkeit zur **lateralen Bewegung unter macOS** hervor, da gültige Zugangsdaten und ein aktivierter RAE-Dienst es einem Angreifer ermöglichen, skriptfähige Anwendungen auf einem entfernten Mac zu steuern.<sup>[[6]](#references)</sup>

Nützliche Prüfungen:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Wenn Sie bereits über Administrator-/Root-Rechte auf dem Zielsystem verfügen und die Funktion aktivieren möchten:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Einfacher Verbindungstest von einem anderen Mac aus:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

In der Praxis beschränkt sich der Missbrauch nicht auf den Finder. Jede **skriptfähige Anwendung** , die die erforderlichen Apple Events akzeptiert, wird zu einer Angriffsfläche aus der Ferne. Dadurch ist RAE insbesondere nach dem Diebstahl von Zugangsdaten in internen macOS-Netzwerken interessant.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Aktuelle Sicherheitslücken bei der Bildschirmfreigabe / ARD (2023–2025)

| Jahr | CVE | Komponente | Auswirkungen | Behoben in |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Bildschirmfreigabe|Durch eine fehlerhafte Darstellung der Sitzung konnte der *falsche* Schreibtisch oder das falsche Fenster übertragen werden, wodurch vertrauliche Informationen offengelegt werden konnten.|macOS Sonoma 14.2.1 (Dez. 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Bildschirmfreigabeserver|Aufgrund eines Problems bei der Zustandsverwaltung kann ein Benutzer mit Zugriff auf die Bildschirmfreigabe möglicherweise den **Bildschirm eines anderen Benutzers** sehen.|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (Okt.–Dez. 2024) <sup>[[7]](#references)</sup>|

**Tipps zur Absicherung**

* Deaktivieren Sie *Bildschirmfreigabe*/*Fernverwaltung* , wenn sie nicht unbedingt erforderlich ist.
* Halten Sie macOS vollständig auf dem neuesten Stand (Apple veröffentlicht Sicherheitsupdates in der Regel für die letzten drei Hauptversionen).
* Verwenden Sie ein **sicheres Passwort** *und* sorgen Sie dafür, dass die Option *„VNC-Viewer dürfen den Bildschirm mit einem Passwort steuern“* nach Möglichkeit **deaktiviert** ist.
* Schalten Sie dem Dienst ein VPN vor, statt TCP 5900/3283 im Internet zugänglich zu machen.
* Fügen Sie eine Regel zur Anwendungsfirewall hinzu, um `ARDAgent` auf das lokale Subnetz zu beschränken:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Bonjour-Protokoll

Bonjour, eine von Apple entwickelte Technologie, ermöglicht es **Geräten im selben Netzwerk, die angebotenen Dienste der jeweils anderen zu erkennen**. Auch bekannt als Rendezvous, **Zero Configuration** oder Zeroconf, ermöglicht Bonjour einem Gerät, einem TCP/IP-Netzwerk beizutreten, **automatisch eine IP-Adresse auszuwählen** und seine Dienste anderen Netzwerkgeräten bekannt zu machen.

Zero-Configuration Networking, bereitgestellt von Bonjour, stellt sicher, dass Geräte Folgendes können:

- **Automatisch eine IP-Adresse beziehen** , auch wenn kein DHCP-Server vorhanden ist.
- Eine **Namensauflösung** durchführen, ohne einen DNS-Server zu benötigen.
- Im Netzwerk verfügbare **Dienste erkennen** .

Geräte, die Bonjour verwenden, weisen sich selbst eine **IP-Adresse aus dem Bereich 169.254/16** zu und prüfen, ob sie im Netzwerk eindeutig ist. Macs führen einen Routingtabelleneintrag für dieses Subnetz, der sich mit `netstat -rn | grep 169` überprüfen lässt.

Für DNS verwendet Bonjour das **Multicast-DNS-Protokoll (mDNS)**. mDNS arbeitet über **Port 5353/UDP** und verwendet **standardmäßige DNS-Abfragen** , richtet diese jedoch an die **Multicast-Adresse 224.0.0.251**. Dadurch können alle lauschenden Geräte im Netzwerk die Abfragen empfangen und beantworten, sodass ihre Einträge aktualisiert werden.

Beim Beitritt zum Netzwerk wählt jedes Gerät selbst einen Namen aus, der typischerweise auf **.local** endet und vom Hostnamen abgeleitet oder zufällig generiert sein kann.

Die Diensterkennung im Netzwerk wird durch **DNS Service Discovery (DNS-SD)** ermöglicht. DNS-SD nutzt das Format von DNS-SRV-Einträgen und verwendet **DNS-PTR-Einträge** , um mehrere Dienste aufzulisten. Ein Client, der einen bestimmten Dienst sucht, fordert einen PTR-Eintrag für `<Service>.<Domain>` an und erhält, sofern der Dienst auf mehreren Hosts verfügbar ist, eine Liste von PTR-Einträgen im Format `<Instance>.<Service>.<Domain>`.

Das Dienstprogramm `dns-sd` kann zum **Erkennen und Ankündigen von Netzwerkdiensten** verwendet werden. Hier einige Anwendungsbeispiele:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Nach SSH-Diensten suchen

Um im Netzwerk nach SSH-Diensten zu suchen, wird folgender Befehl verwendet:

```bash
dns-sd -B _ssh._tcp
```

Dieser Befehl startet die Suche nach \_ssh.\_tcp-Diensten und gibt Details wie Zeitstempel, Flags, Schnittstelle, Domain, Diensttyp und Instanznamen aus.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Einen HTTP-Dienst bekannt machen

Um einen HTTP-Dienst bekannt zu machen, können Sie Folgendes verwenden:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Mit diesem Befehl wird ein HTTP-Dienst namens „Index“ auf Port 80 mit dem Pfad `/index.html` registriert.

Um anschließend im Netzwerk nach HTTP-Diensten zu suchen:

```bash
dns-sd -B _http._tcp
```

Wenn ein Dienst gestartet wird, kündigt er seine Verfügbarkeit allen Geräten im Subnetz an, indem er seine Präsenz per Multicast bekannt macht. Geräte, die an diesen Diensten interessiert sind, müssen keine Anfragen senden, sondern können einfach auf diese Ankündigungen warten.

Eine benutzerfreundlichere Oberfläche bietet die im Apple App Store verfügbare App **Discovery – DNS-SD Browser** , mit der sich die im lokalen Netzwerk angebotenen Dienste visualisieren lassen.

Alternativ können benutzerdefinierte Skripte geschrieben werden, um mithilfe der Bibliothek `python-zeroconf` Dienste zu durchsuchen und zu entdecken. Das Skript [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) zeigt, wie ein Dienstebrowser für `_http._tcp.local.`-Dienste erstellt wird, der hinzugefügte oder entfernte Dienste ausgibt:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Bonjour-Suche speziell für macOS

In macOS-Netzwerken ist Bonjour häufig der einfachste Weg, **Fernverwaltungsoberflächen** zu finden, ohne direkt auf das Ziel zuzugreifen. Apple Remote Desktop kann Clients selbst über Bonjour entdecken, sodass dieselben Entdeckungsdaten auch für Angreifer nützlich sind.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Weitere Informationen zu Techniken für **mDNS-Spoofing, Identitätsvortäuschung und subnetzübergreifende Erkennung** finden Sie auf der entsprechenden Seite:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Bonjour im Netzwerk aufzählen

* **Nmap NSE** – über einen einzelnen Host angekündigte Dienste entdecken:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Das Skript `dns-service-discovery` sendet eine `_services._dns-sd._udp.local`-Abfrage und zählt anschließend jeden angekündigten Diensttyp auf. 

* **mdns_recon** – ein Python-Tool, das ganze Adressbereiche nach *falsch konfigurierten* mDNS-Respondern durchsucht, die auf Unicast-Abfragen antworten (nützlich, um Geräte zu finden, die subnetz- oder WAN-übergreifend erreichbar sind):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Dadurch werden Hosts angezeigt, die SSH über Bonjour außerhalb des lokalen Netzwerksegments bereitstellen. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Sicherheitsaspekte und aktuelle Schwachstellen (2024–2025)

| Jahr | CVE | Schweregrad | Problem | Behoben in |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Mittel|Ein Logikfehler in *mDNSResponder* ermöglichte es, durch ein speziell gestaltetes Paket einen **Denial-of-Service** auszulösen.|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (September 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Hoch|Ein Korrektheitsproblem in *mDNSResponder* konnte für eine **lokale Rechteausweitung** ausgenutzt werden.|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (Mai 2025) <sup>[[5]](#references)</sup>|

**Hinweise zur Abwehr**

1. UDP 5353 auf den *Link-Local* -Bereich beschränken – den Datenverkehr auf WLAN-Controllern, Routern und hostbasierten Firewalls blockieren oder drosseln.
2. Bonjour auf Systemen, die keine Diensterkennung benötigen, vollständig deaktivieren:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. In Umgebungen, in denen Bonjour intern benötigt wird, aber niemals Netzwerkgrenzen überschreiten darf, Einschränkungen für das Profil *AirPlay-Empfänger* (MDM) oder einen mDNS-Proxy verwenden.
4. **Systemintegritätsschutz (SIP)** aktivieren und macOS auf dem neuesten Stand halten – beide oben genannten Sicherheitslücken wurden schnell behoben, für den vollständigen Schutz musste SIP jedoch aktiviert sein.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Bonjour deaktivieren

Wenn Sicherheitsbedenken oder andere Gründe dafür sprechen, Bonjour zu deaktivieren, kann dies mit folgendem Befehl erfolgen:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Das Hacker-Handbuch für den Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx – macOS Red Teaming 206: ARD (Apple Remote Desktop Protocol)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 – Laterale Bewegung unter macOS: einzigartige und beliebte Techniken und Beispiele aus der Praxis](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Apple Support – Informationen zum Sicherheitsinhalt von macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Apple Screen Sharing: Pre-Auth-RCE](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Apple Support – Informationen zum Sicherheitsinhalt von macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 – Verwendung des Secure-Remote-Password-Protokolls (SRP) zur TLS-Authentifizierung](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [The Art of Mac Malware, Band I: Analyse – Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
