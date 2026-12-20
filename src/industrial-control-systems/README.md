# <span class="translation-source-anchor" id="industrial-control-systems-hacking"></span>Hacking von industriellen Steuerungssystemen

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="about-this-section"></span>Über diesen Abschnitt

Dieser Abschnitt stellt Komponenten, Architekturen und Protokolle industrieller Steuerungssysteme (ICS) sowie Methoden zur Sicherheitsbewertung vor. ICS sind Teil des umfassenderen Bereichs der Betriebstechnologie (OT): programmierbare Systeme und Geräte, die physische Prozesse überwachen oder Veränderungen daran bewirken. Zu den gängigen Beispielen zählen Überwachungs-, Steuerungs- und Datenerfassungssysteme (SCADA), verteilte Steuerungssysteme (DCS) und speicherprogrammierbare Steuerungen (SPS).<sup>[[1]](#references)</sup>

Sicherheitsarbeit in diesen Umgebungen muss Anforderungen berücksichtigen, die sich von denen der herkömmlichen IT unterscheiden, darunter Prozesssicherheit, Zuverlässigkeit, Verfügbarkeit, deterministischer Betrieb und Gerätelebenszyklen. Eine technisch valide Sicherheitsmaßnahme kann dennoch ungeeignet sein, wenn sie den physischen Prozess beeinträchtigt. Daher sollten Tests und Abhilfemaßnahmen mit dem Systemverantwortlichen und dem Betriebspersonal abgestimmt werden.<sup>[[1]](#references)</sup>

Eine Kompromittierung oder versehentliche Störung kann die Produktion zum Stillstand bringen, Geräte beschädigen, gefährliche Stoffe freisetzen, die Umwelt schädigen oder Verletzungen und Todesfälle verursachen. Diese möglichen physischen Auswirkungen sind der Grund dafür, dass das Verständnis des gesteuerten Prozesses und seiner sicheren Betriebsgrenzen vor aktiven Tests an erster Stelle stehen muss.<sup>[[1]](#references)</sup>

Viele OT-Installationen verwenden weiterhin ältere Betriebssysteme, Anwendungen und Protokolle, da Geräte eine lange Nutzungsdauer haben und Änderungen betriebliche Tests sowie Sicherheitstests erfordern. Einige Protokolle wurden ohne moderne Authentifizierung oder Verschlüsselung entwickelt, und das Einspielen von Patches kann durch Herstellersupport oder Wartungsfenster eingeschränkt sein. Wo direkte Upgrades nicht möglich sind, sollte dies durch Segmentierung, Zugriffskontrollen und Überwachung ausgeglichen werden.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="assessment-priorities"></span>Schwerpunkte bei der Bewertung

Machen Sie sich zunächst mit dem gesteuerten Prozess, den Systemgrenzen, der Netzwerktopologie, den Anlagen, Datenflüssen, Vertrauensbeziehungen und externen Verbindungen vertraut. Ähnliche Gerätetypen können an verschiedenen Standorten unterschiedliche Funktionen erfüllen. Gehen Sie daher nicht davon aus, dass die Architektur oder das Auswirkungsmodell einer Installation auf eine andere übertragbar ist.<sup>[[1]](#references)</sup>

Bevorzugen Sie nach Möglichkeit passive Erkennung und vorhandene technische Dokumentation. Aktive Scans oder Exploits sollten nur gemäß einem genehmigten Testplan durchgeführt werden, der Sicherheitsbeschränkungen, Wartungsfenster, Wiederherstellungsverfahren und Abbruchbedingungen festlegt. Befunde sollten sowohl hinsichtlich ihrer Auswirkungen auf die Cybersicherheit als auch möglicher Folgen für den physischen Prozess bewertet werden.<sup>[[1]](#references)</sup>

Dasselbe Architekturwissen unterstützt defensive Maßnahmen wie Anlageninventarisierung, Netzwerksegmentierung, Überwachung, Reaktion auf Sicherheitsvorfälle und risikobasiertes Schwachstellenmanagement.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Missbrauch einer übergeordneten Kälteanlagensteuerung

Ein Kälteanlagenmanager koordiniert Kompressor- und Kühlstellenregler, kühlt die Kühlstellen jedoch nicht selbst. Der Zugriff auf seine Verwaltungsoberfläche kann daher durch die übliche Verteilung von Konfigurationen die Kontrolle über zahlreiche untergeordnete Geräte ermöglichen. Das unterscheidet sich davon, einen einzelnen Thermostat zu verstellen oder einen Kompressor direkt anzusteuern.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Anmeldung mit einem aus dem Datum abgeleiteten Wartungscode

Bei betroffenen Danfoss-Systemmanagern akzeptiert eine alternative XML-Anmeldung einen aus dem Datum des Controllers abgeleiteten Code anstelle eines Kontopassworts.<sup>[[2]](#references)[[3]](#references)</sup> Beim SM800 und SC255 hat Synacktiv die Attribute `eds_only` und `quantum_only` über `xml_load_file` und `check_authorize` bis zu `check_code_of_day` verfolgt. Der Sicherheitshinweis zeigt außerdem, dass `read_date_time` auf `xml.cgi` ohne Authentifizierung das Datum des Controllers preisgibt.<sup>[[2]](#references)</sup> Claroty fand einen entsprechenden `getauth`-Pfad auf dem AK-SM 800A, hat dessen Triggerattribute jedoch redigiert; es sollte nicht davon ausgegangen werden, dass die Attributnamen älterer Modelle auf dieser Plattform funktionieren.<sup>[[3]](#references)</sup>

Synacktiv dokumentiert die nicht authentifizierte Datumsabfrage wie folgt:<sup>[[2]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Der Code enthält kein gerätespezifisches Geheimnis: Die Rekonstruktion des Algorithmus aus der [Firmware](../hardware-physical-access/firmware-analysis/) kann ein für das Datum gültiges Anmeldedatum für Geräte mit derselben betroffenen Implementierung ergeben.<sup>[[2]](#references)[[3]](#references)</sup> Prüfen Sie zuerst Modell und Firmware. Eine Datumsantwort allein belegt weder, dass die alternative Anmeldung verfügbar ist, noch, dass eine Sitzung eingerichtet wurde.

### <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Massenkonfiguration und Missbrauch der Abtauheizung

Identifizieren Sie nach dem Erhalt administrativer Zugriffsrechte die dem Systemmanager zugeordneten Kühlstellenregler und prüfen Sie, ob seine Konfigurationsverteilungsfunktion diese gemeinsam aktualisieren kann. Eine Änderung des Sollwerts einer Kühlstelle erwärmt den Schrank normalerweise nur bis zur Raumtemperatur. Um ihn über die Umgebungstemperatur hinaus zu erwärmen, ist die elektrische Verdampfer-Abtauheizung des Kühlstellenreglers maßgeblich: Beim Abtauen wird die Kühlung gestoppt und die Heizung betrieben, bis ein Sensor oder ein Timer den Zyklus beendet. Durch Ändern der Abtaumethode, des Zeitplans, der Abschalttemperatur und der Zeitbegrenzung kann die Heizung stattdessen dauerhaft eingeschaltet bleiben. Der Manager kann diese Änderungen auf zahlreiche Kühlstellen verteilen und zugehörige Alarme unterdrücken. So wird aus der Kompromittierung eines einzelnen übergeordneten Systems eine standortweite Prozessänderung.<sup>[[4]](#references)</sup>

Dies ist eine Gefährdung des physischen Prozesses und kein sicherer Machbarkeitsnachweis an einem laufenden System. Sofern vorhanden, können thermische Schutzschalter den Heizbetrieb begrenzen. Dauerbetrieb kann jedoch eine bereits geschwächte elektrische Verbindung überhitzen. Validieren Sie Konfiguration und Auswirkungen nur in einem genehmigten Labor oder gemäß dem Prozesssicherheitsplan des Betreibers.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="protocol-entry-points"></span>Protokoll-Einstiegspunkte

Die protokollspezifischen Testkapitel finden Sie unter Netzwerkdienste. Wählen Sie das beim Zielsystem beobachtete Protokoll aus, statt diese Übersicht zur OT-Bewertung als Ersatz für die dienstspezifischen Prüfungen zu verwenden:

- [Impersonation bei DDS/RTPS-Erkennung und -Diensten](../network-services-pentesting/dds-rtps-security.md#ddsrtps-attack-surface) umfasst Vertrauensgrenzen für Teilnehmer, Topics und Service-Gateways in der Robotik und anderen Echtzeitsystemen.
- [Modbus (TCP und serielle Varianten)](../network-services-pentesting/pentesting-modbus.md) behandelt Funktionscodes und den Registerzugriff.
- [IEC 61850 MMS](../network-services-pentesting/102-pentesting-iec-61850-mms.md) behandelt den MMS-Dienst und den zugehörigen GOOSE-/SV-Datenverkehr.
- [IEC 60870-5-104](../network-services-pentesting/2404-pentesting-iec-60870-5-104.md) behandelt die Diensterkennung und Steuerpunkte.
- [DNP3](../network-services-pentesting/20000-pentesting-dnp3.md) behandelt Funktionscodes und die Steuerungssemantik.
- [EtherNet/IP (CIP)](../network-services-pentesting/44818-ethernetip.md) behandelt die Geräteidentität und die CIP-Aufzählung.
- [PROFINET IO](../network-services-pentesting/pentesting-profinet.md) behandelt DCP, RT und CM-RPC.
- [OPC UA](../network-services-pentesting/4840-pentesting-opc-ua.md) behandelt den industriellen Datenaustauschdienst.
- [BACnet](../network-services-pentesting/47808-udp-bacnet.md) umfasst Steuerungsnetzwerke für die Gebäudeautomation.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [NIST SP 800-82 Rev. 3 – Leitfaden zur Sicherheit von Operational Technology (OT)](https://csrc.nist.gov/pubs/sp/800/82/r3/final)
- [2] [Synacktiv – Authentifizierungsumgehung in Danfoss System-Managern SM800 und SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [3] [Claroty Team82 – Den Controller einfrieren, die Lebensmittel auftauen](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [4] [Pen Test Partners – Man braucht keinen Nationalstaat, um einen Kühlschrank aufzuwärmen](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
