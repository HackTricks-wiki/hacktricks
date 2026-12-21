# <span class="translation-source-anchor" id="supervisory-refrigeration-controller-abuse"></span>Missbrauch eines übergeordneten Kälteanlagenreglers

{{#include ../banners/hacktricks-training.md}}

Informationen zu OT-Prozesssicherheitsvoraussetzungen vor einer aktiven Prüfung finden Sie unter [OT/ICS-Prüfung und Sicherheit](README.md#assessment-priorities).

Ein Kälteanlagenmanager koordiniert Kompressor- und Kühlstellenregler, kühlt die Kühlstellen jedoch nicht selbst. Der Zugriff auf seine Verwaltungsoberfläche kann daher durch die übliche Verteilung von Konfigurationen die Kontrolle über zahlreiche untergeordnete Geräte ermöglichen. Dies unterscheidet sich davon, ein einzelnes Thermostat zu ändern oder einen Kompressor direkt anzusteuern.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="date-derived-maintenance-code-login"></span>Anmeldung mit einem aus dem Datum abgeleiteten Wartungscode

Bei betroffenen Danfoss-Systemmanagern akzeptiert eine alternative XML-Anmeldung einen aus dem Datum des Reglers abgeleiteten Code anstelle eines Kontopassworts.<sup>[[1]](#references)[[2]](#references)</sup> Bei SM800 und SC255 verfolgte Synacktiv die Attribute `eds_only` und `quantum_only` über `xml_load_file` und `check_authorize` bis zu `check_code_of_day`. Der Sicherheitshinweis zeigt außerdem, dass `read_date_time` auf `xml.cgi` das Datum des Reglers ohne Authentifizierung offenlegt.<sup>[[1]](#references)</sup> Claroty fand einen entsprechenden `getauth`-Pfad auf dem AK-SM 800A, veröffentlichte jedoch die zugehörigen Trigger-Attribute nicht; es sollte nicht davon ausgegangen werden, dass die Attributnamen älterer Modelle auf dieser Plattform funktionieren.<sup>[[2]](#references)</sup>

Synacktiv dokumentiert die nicht authentifizierte Datumsabfrage wie folgt:<sup>[[1]](#references)</sup>

```bash
curl -k -d '<cmd action="read_date_time"/>' https://<controller>/xml.cgi
```

Der Code enthält kein gerätespezifisches Geheimnis: Die Wiederherstellung des Algorithmus aus der [Firmware](../hardware-physical-access/firmware-analysis/) kann ein für das jeweilige Datum gültiges Anmeldekennwort für Geräte mit derselben betroffenen Implementierung ergeben.<sup>[[1]](#references)[[2]](#references)</sup> Bestätigen Sie zuerst Modell und Firmware. Eine Datumsantwort allein belegt weder, dass die alternative Anmeldung verfügbar ist, noch, dass eine Sitzung eingerichtet wurde.

## <span class="translation-source-anchor" id="bulk-configuration-and-defrost-heater-abuse"></span>Massenkonfiguration und Missbrauch der Abtauheizung

Identifizieren Sie nach dem Erhalt administrativer Zugriffsrechte die dem Systemmanager zugeordneten Kühlstellenregler und prüfen Sie, ob seine Konfigurationsverteilungsfunktion diese gemeinsam aktualisieren kann. Eine Änderung des Sollwerts einer Kühlstelle erwärmt den Schrank normalerweise nur bis zur Raumtemperatur. Um ihn über die Umgebungstemperatur hinaus zu erwärmen, ist die elektrische Verdampfer-Abtauheizung des Kühlstellenreglers maßgeblich: Beim Abtauen wird die Kühlung gestoppt und die Heizung betrieben, bis ein Sensor oder ein Timer den Zyklus beendet. Durch Ändern der Abtaumethode, des Zeitplans, der Abschalttemperatur und der Zeitbegrenzung kann die Heizung stattdessen dauerhaft eingeschaltet bleiben. Der Manager kann diese Änderungen auf zahlreiche Kühlstellen verteilen und zugehörige Alarme unterdrücken. So wird aus einem einzelnen Angriff auf die übergeordnete Steuerung eine standortweite Prozessänderung.<sup>[[3]](#references)</sup>

Dies ist eine Gefährdung des physischen Prozesses und kein sicherer Machbarkeitsnachweis an einem laufenden System. Sofern vorhanden, können thermische Schutzschalter den Heizbetrieb begrenzen. Dauerbetrieb kann jedoch eine bereits geschwächte elektrische Verbindung überhitzen. Konfiguration und Auswirkungen dürfen nur in einem genehmigten Labor oder gemäß dem Prozesssicherheitsplan des Betreibers überprüft werden.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Synacktiv – Authentifizierungsumgehung bei Danfoss System-Managern SM800 und SC255](https://www.synacktiv.com/sites/default/files/2023-10/synacktiv-danfoss-sm800-sc255-sc355-auth-bypass.pdf)
- [2] [Claroty Team82 – Den Controller einfrieren, die Lebensmittel auftauen](https://claroty.com/team82/research/freeze-the-controller-defrost-the-food-uncovering-vulnerabilities-in-danfoss-refrigeration-controllers)
- [3] [Pen Test Partners – Man braucht keinen Nationalstaat, um einen Kühlschrank aufzuwärmen](https://pentestpartners.com/security-blog/you-dont-need-a-nation-state-to-warm-up-a-fridge)

{{#include ../banners/hacktricks-training.md}}
