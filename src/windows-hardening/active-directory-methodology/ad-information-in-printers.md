# <span class="translation-source-anchor" id="information-in-printers"></span>Informationen zu Druckern

{{#include ../../banners/hacktricks-training.md}}

Ein Drucker, auf dem LDAP-Anmeldedaten gespeichert sind, kann diese preisgeben, wenn seine Servereinstellung geändert wird und er sich anschließend bei einem bösartigen Endpunkt authentifiziert.<sup>[[2]](#references)</sup> Das Ergebnis hängt von der Bind-Methode ab: Bei einem ungeschützten einfachen Bind wird das Passwort offengelegt, während ein SASL-Challenge-Response-Bind es nicht im Klartext preisgibt.<sup>[[8]](#references)</sup> Siehe [LDAP-Authentifizierung und Transportsicherheit](../../network-services-pentesting/pentesting-ldap.md#cleartext-credentials-and-tls-downgrade-risks).

Außerdem enthalten viele Drucker **Protokolle mit Benutzernamen** oder können möglicherweise sogar **alle Benutzernamen** vom Domänencontroller herunterladen.

All diese **sensiblen Informationen** und der weit verbreitete **Mangel an Sicherheit** machen Drucker für Angreifer sehr interessant.

Einige einführende Blogbeiträge zu diesem Thema:

- [https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)<sup>[[4]](#references)</sup>
- [https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)<sup>[[5]](#references)</sup>

---

## <span class="translation-source-anchor" id="printer-configuration"></span>Druckerkonfiguration

- **Ort**: Die LDAP-Serverliste befindet sich üblicherweise in der Weboberfläche (z. B. *Netzwerk ➜ LDAP-Einstellung ➜ LDAP einrichten*).
- **Verhalten**: Bei vielen eingebetteten Webservern lassen sich LDAP-Server **ohne erneute Eingabe der Anmeldedaten** ändern (Komfortfunktion → Sicherheitsrisiko).
- **Ausnutzung**: Ändern Sie die LDAP-Serveradresse in die eines vom Angreifer kontrollierten Hosts und verwenden Sie die Schaltfläche *Verbindung testen* / *Adressbuch synchronisieren* , um den Drucker zu veranlassen, eine Bind-Verbindung zu Ihrem Host herzustellen.

---

## <span class="translation-source-anchor" id="capturing-credentials"></span>Anmeldedaten abfangen

### <span class="translation-source-anchor" id="method-1--netcat-listener"></span>Methode 1 – Netcat-Listener

```bash
sudo nc -k -v -l -p 389     # Plain LDAP only
```

Ein einfacher BindRequest kann den Bind-DN und das Passwort im BER-Datenstrom offenlegen, selbst wenn der Server die Anmeldung anschließend zurückweist. Eine anonyme Abfrage oder eine SASL-Aushandlung allein legt dieses gespeicherte Passwort nicht offen.<sup>[[8]](#references)</sup>

Ein einfacher `nc`-Listener auf Port 636/3269 sieht einen TLS-Handshake, keinen LDAP-Bind. LDAPS erfordert einen TLS-fähigen Endpunkt. Die Zertifikatsprüfung allein verhindert kein Pass-back, wenn der Drucker einen geänderten Hostnamen akzeptiert und der neue Endpunkt über ein gültiges Zertifikat für diesen Hostnamen verfügt; der Client muss außerdem einschränken, welcher Server die gespeicherten Anmeldedaten empfangen darf.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="method-2--full-rogue-ldap-server-recommended"></span>Methode 2 – Vollständiger bösartiger LDAP-Server (empfohlen)

Ein Drucker benötigt möglicherweise eine gültige LDAP-Antwort, bevor er einen Bind-Versuch unternimmt.<sup>[[10]](#references)</sup> Ein vollständiger LDAP-Server kann diesen anfänglichen Austausch abwickeln, aber er kann einen Client, der auf einen starken SASL-Mechanismus oder den vorgesehenen TLS-Server festgelegt ist, nicht dazu bringen, sein Passwort preiszugeben.<sup>[[8]](#references)[[10]](#references)</sup>

```bash
# Debian/Ubuntu example
sudo apt install slapd ldap-utils
sudo dpkg-reconfigure slapd   # use a base DN compatible with the printer lookup

# run slapd in foreground / debug 2
slapd -d 2 -h "ldap:///"      # only LDAP, no LDAPS
```

Betrachten Sie eine Abfrage als Beleg für eine Verbindung, nicht als Beweis für die Offenlegung eines Passworts. Ein Passwort wird nur dann offengelegt, wenn der Client einen Bind mit einem passwortführenden Klartext sendet. Prüfen Sie den tatsächlich verwendeten Bind-Mechanismus und den TLS-Status.<sup>[[8]](#references)</sup>

> 💡 Responder umfasst bösartige LDAP- und SMB-Authentifizierungsdienste. Bei einem einfachen LDAP-Bind kann das konfigurierte Passwort offengelegt werden, während eine NTLM-Authentifizierung Challenge-Response-Daten liefert. Beschreiben Sie nicht beide Ergebnisse als Klartextpasswort.

### <span class="translation-source-anchor" id="sasl-mechanism-selection"></span>Auswahl des SASL-Mechanismus

Einige LDAP-Clients von Druckern wählen aus den Mechanismen aus, die ein LDAP-Server anbietet.<sup>[[8]](#references)[[10]](#references)</sup> Untersuchungen ergaben, dass ein Client, der bereit ist, einen angebotenen SASL-Mechanismus mit Klartext zu akzeptieren, ein Passwort senden könnte, während bei seiner üblichen NTLM-Aushandlung lediglich Challenge-Response-Daten anfallen würden.<sup>[[9]](#references)[[10]](#references)</sup> Dies ist ein **Fehler in der Client-Richtlinie** und keine Eigenschaft aller SASL-Binds: Ein Client, der einen stärkeren Mechanismus voraussetzt oder den vorgesehenen TLS-Server festlegt, sollte stattdessen die Verbindung sicher abbrechen.<sup>[[8]](#references)</sup> OpenLDAP deaktiviert SASL-Mechanismen, die Klartext unterstützen, standardmäßig, daher belegt ein unveränderter Daemon nicht, dass dieses Verhalten bei einem Drucker auftritt.<sup>[[11]](#references)</sup>

---

## <span class="translation-source-anchor" id="recent-pass-back-vulnerabilities-2024-2025"></span>Aktuelle Pass-Back-Schwachstellen (2024–2025)

Pass-Back ist *kein* theoretisches Problem – Anbieter veröffentlichen 2024/2025 immer wieder Sicherheitshinweise, die diese Angriffsklasse genau beschreiben.

### <span class="translation-source-anchor" id="xerox-versalink--cve-2024-12510--cve-2024-12511"></span>Xerox VersaLink – CVE-2024-12510 und CVE-2024-12511

Die Firmware ≤ 57.69.91 von Xerox VersaLink C70xx-MFPs ermöglichte es einem authentifizierten Administrator (oder jeder Person, wenn die Standardanmeldedaten nicht geändert wurden):

* **CVE-2024-12510 – LDAP-Pass-Back**: die LDAP-Serveradresse zu ändern und eine Abfrage auszulösen, wodurch das Gerät die konfigurierten Windows-Anmeldedaten an den vom Angreifer kontrollierten Host weitergab.
* **CVE-2024-12511 – SMB-/FTP-Pass-Back**: dasselbe Problem über *Scan-to-Folder* -Ziele, wobei NetNTLMv2- oder FTP-Anmeldedaten im Klartext offengelegt wurden.<sup>[[2]](#references)</sup>

Ein einfacher Listener wie:

```bash
sudo nc -k -v -l -p 389     # capture LDAP bind
```

oder ein manipuliertes SMB-Serverprogramm (`impacket-smbserver`) reicht aus, um die Anmeldedaten abzufangen.  

### <span class="translation-source-anchor" id="canon-imagerunner--imageclass--advisory-20-may-2025"></span>Canon imageRUNNER / imageCLASS – Sicherheitshinweis vom 20. Mai 2025

Canon bestätigte eine **SMTP-/LDAP-Pass-Back** -Schwachstelle in Dutzenden Laser- und MFP-Produktreihen. Ein Angreifer mit Administratorzugriff kann die Serverkonfiguration ändern und die gespeicherten Anmeldedaten für LDAP **oder** SMTP auslesen (viele Unternehmen verwenden für Scan-to-Mail ein privilegiertes Konto).<sup>[[3]](#references)</sup>

Der Anbieter empfiehlt ausdrücklich:

1. Sobald verfügbar, auf eine gepatchte Firmware zu aktualisieren.
2. Starke, einzigartige Administratorpasswörter zu verwenden.
3. Für die Druckerintegration auf privilegierte AD-Konten zu verzichten.

---

### <span class="translation-source-anchor" id="brother-devices-and-oem-variants--serial-derived-admin-access-to-service-credentials"></span>Brother-Geräte und OEM-Varianten – Zugriff auf Dienstanmeldedaten über seriennummernbasierten Administratorzugang

Eine koordinierte Offenlegung im Jahr 2025 demonstrierte eine besonders nützliche Angriffskette bei betroffenen Brother-Geräten. Teile der Schwachstellen betreffen auch OEM-Modelle. Überprüfen Sie daher das genaue Modell anhand des Sicherheitshinweises des Anbieters. Ein nicht authentifizierter Angreifer kann bei anfälliger Firmware die Geräteseriennummer über HTTP/HTTPS/IPP ermitteln; Seriennummern können auch über Verwaltungsprotokolle wie SNMP oder PJL verfügbar sein. Wurde das werkseitige Passwort nie geändert, lässt sich daraus deterministisch das Administratorpasswort ableiten. Nach der Authentifizierung legt die separate Pass-Back-Schwachstelle CVE-2024-51984 konfigurierte Passwörter für externe Dienste, etwa LDAP oder FTP, im Klartext offen. So wird der Zugriff auf die Druckerverwaltung zu wiederverwendbaren Netzwerkanmeldedaten. Die Firmware behebt die Offenlegung der Dienstpasswörter. Bei bereits hergestellten Geräten muss der Betreiber jedoch weiterhin das anfängliche, aus der Seriennummer abgeleitete Administratorpasswort ersetzen.<sup>[[6]](#references)</sup>

Das aktuelle Metasploit enthält ein Zusatzmodul, das die Seriennummer über HTTP, SNMP oder PJL ermittelt, das mögliche Anfangspasswort generiert und es optional an der Webkonsole überprüft. `DiscoverSerialVia=AUTO` probiert die unterstützten Ermittlungsmethoden aus. Wenn die Seriennummer bereits im Anlagenverzeichnis steht, geben Sie stattdessen `TargetSerial` an.<sup>[[7]](#references)</sup>

```text
msfconsole -q
use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978
set RHOSTS <printer-ip>
set DiscoverSerialVia AUTO
run
```

Verwenden Sie das Ergebnis nur zur Überprüfung autorisierter Geräte. Ob das Passwort funktioniert, hängt vom genauen Modell und vor allem davon ab, ob das werkseitige Administratorpasswort bereits geändert wurde.<sup>[[6]](#references)[[7]](#references)</sup>

---

## <span class="translation-source-anchor" id="automated-enumeration--exploitation-tools"></span>Tools zur automatisierten Enumeration und Ausnutzung

| Werkzeug | Zweck | Beispiel |
|------|---------|---------|
| **PRET** (Toolkit zur Ausnutzung von Druckern) | Missbrauch von PostScript/PJL/PCL, Zugriff auf das Dateisystem, Prüfung auf Standardanmeldedaten, *SNMP-Erkennung*; siehe [PJL-Bewertung](../../network-services-pentesting/9100-pjl.md) | `python pret.py 192.168.1.50 pjl` |
| **Praeda** | Konfiguration über HTTP/HTTPS auslesen (einschließlich Adressbüchern und LDAP-Anmeldedaten) | `perl praeda.pl -t 192.168.1.50` |
| **Responder / ntlmrelayx** | Nicht autorisierte Authentifizierungsdienste betreiben und NetNTLM über SMB-Callbacks erfassen/weiterleiten | `sudo responder -I eth0 -v` |
| **Metasploit-Brother-Hilfsmodul** | Eine Seriennummer ermitteln, daraus das mögliche werkseitige Administratorkennwort ableiten und den Zugriff auf die Webkonsole überprüfen | `use auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978` |

---

## <span class="translation-source-anchor" id="hardening--detection"></span>Härtung und Erkennung

1. MFPs zeitnah **patchen / Firmware aktualisieren** (Sicherheitshinweise des Herstellers prüfen).
2. **Werkseitige Administratorkennwörter ersetzen** – ein Firmware-Update allein entfernt nicht die aus der Seriennummer abgeleiteten ursprünglichen Kennwörter von bereits hergestellten betroffenen Brother-/OEM-Geräten.<sup>[[6]](#references)</sup>
3. **Dienstkonten mit den geringsten Berechtigungen** – niemals „Domain Admin“ für LDAP/SMB/SMTP verwenden; auf *schreibgeschützte* OU-Bereiche beschränken.
4. **Verwaltungszugriff beschränken** – Drucker-Web-/IPP-/SNMP-Schnittstellen in einem Verwaltungs-VLAN oder hinter einer ACL/einem VPN platzieren.
5. **Ausgehende Verbindungen des Druckers einschränken** – jedem Gerät nur Verbindungen zu den erwarteten Zielen für DC/LDAP, E-Mail, DNS/NTP, Druck und Scan-Dateien erlauben. Für Pass-back ist ein Rückruf an einen vom Angreifer ausgewählten Endpunkt erforderlich.
6. **Nicht verwendete Protokolle deaktivieren** – FTP, Telnet, Raw-9100 und ältere SSL-Chiffren.
7. **Audit-Protokollierung aktivieren** – einige Geräte können LDAP-/SMTP-Fehler per Syslog protokollieren; unerwartete Bind-Vorgänge korrelieren.
8. **Authentifizierungsziele überwachen** – alarmieren, wenn ein Drucker LDAP-, SMB-, SMTP- oder FTP-Verbindungen zu einem Host außerhalb seiner Zulassungsliste initiiert, insbesondere unmittelbar nach einer Verwaltungsanmeldung oder einer Konfigurationsänderung.
9. **SNMPv3 verwenden oder SNMP deaktivieren** – die Community `public` gibt häufig Geräte- und Seriennummerninformationen preis.

---



---



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Ist doch nur ein Drucker … Was kann schon schlimmstenfalls passieren?](https://grimhacker.com/2018/03/09/just-a-printer/)
- [2] [Xerox Versalink C7025 Multifunktionsdrucker: Schwachstellen durch Pass-Back-Angriffe (behoben)](https://www.rapid7.com/blog/post/2025/02/14/xerox-versalink-c7025-multifunction-printer-pass-back-attack-vulnerabilities-fixed/)
- [3] [CP2025-004 Maßnahmen zur Behebung/Minderung von Sicherheitslücken bei Produktionsdruckern, Multifunktionsdruckern für Büros und kleine Büros sowie Laserdruckern](https://psirt.canon/advisory-information/cp2025-004/)
- [4] [Domain-Anmeldedaten über einen Drucker mit Netcat abrufen](https://www.ceos3c.com/hacking/obtaining-domain-credentials-printer-netcat/)
- [5] [Multifunktionsdrucker während eines Penetrationstests ausnutzen](https://medium.com/@nickvangilder/exploiting-multifunction-printers-during-a-penetration-test-engagement-28d3840d8856)
- [6] [Mehrere Brother-Geräte: mehrere Schwachstellen (BEHOBEN)](https://www.rapid7.com/blog/post/multiple-brother-devices-multiple-vulnerabilities-fixed/)
- [7] [Metasploit: Modul zum Umgehen der standardmäßigen Administrator-Authentifizierung bei Brother-Geräten](https://github.com/rapid7/metasploit-framework/blob/master/modules/auxiliary/admin/misc/brother_default_admin_auth_bypass_cve_2024_51978.rb)
- [8] [RFC 4513 – LDAP-Authentifizierungsmethoden und Sicherheitsmechanismen](https://datatracker.ietf.org/doc/html/rfc4513)
- [9] [Docker-Server für LDAP-Passback](https://github.com/cybertrinchera/ldap-passback-docker)
- [10] [LDAP-Passback-Angriff – ACCEIS](https://www.acceis.fr/ldap-pass-back-attack/)
- [11] [slapd-config(5) – SASL-Sicherheitseigenschaften](https://man7.org/linux/man-pages/man5/slapd-config.5.html)
{{#include ../../banners/hacktricks-training.md}}
