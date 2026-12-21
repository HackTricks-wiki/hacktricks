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

Ein modellspezifisches Beispiel für die Steuerung von Kühltheken finden Sie unter [missbräuchliche Nutzung von datumsbasiertem Wartungscode-Login und Massenkonfiguration/Abtauheizung](supervisory-refrigeration-controller-abuse.md).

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

{{#include ../banners/hacktricks-training.md}}
