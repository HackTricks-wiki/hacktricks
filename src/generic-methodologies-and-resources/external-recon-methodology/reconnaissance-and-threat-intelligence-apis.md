# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>APIs für Reconnaissance und Threat Intelligence

{{#include ../../banners/hacktricks-training.md}}

Diese Dienste unterstützen Reconnaissance-, Reputations-, Breach- oder Enrichment-Workflows. APIs, Kontingente, Preise und zulässige Nutzungsarten ändern sich häufig. Prüfen Sie daher die aktuelle Dokumentation des Anbieters und die Autorisierung für den Auftrag, bevor Sie Kundenkennungen oder sensible Daten übermitteln. Die Abfolge zur Asset-Erkennung finden Sie in der [Methodik für externe Reconnaissance](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Projekt Honigtopf](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Prüfen Sie, ob eine IP-Adresse mit verdächtigen oder böswilligen Aktivitäten in Verbindung gebracht wurde. Für den Zugriff sind möglicherweise ein Konto oder ein API-Schlüssel erforderlich.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Prüfen Sie, ob eine IP-Adresse, ein Benutzername oder eine E-Mail-Adresse mit automatisierten Kontoanmeldungen oder anderen gemeldeten Bot-Aktivitäten in Verbindung gebracht wurde.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Finden und überprüfen Sie geschäftliche E-Mail-Adressen und Kontaktmuster im Zusammenhang mit Domains. Informieren Sie sich im aktuellen Tarif über Anfragebeschränkungen und zulässige Nutzungsarten.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Suchen Sie nach Threat-Intelligence-Indikatoren und Aktivitäten im Zusammenhang mit IP-Adressen und Domains.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Reichern Sie eine E-Mail-Adresse, Domain oder ein Unternehmen mit verfügbaren Geschäfts- und Profildaten an. Datenabdeckung, Zugriff und Datenschutzbeschränkungen hängen vom aktuellen Produkt und Tarif ab.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Ermitteln Sie Technologien, die auf Websites beobachtet wurden, und erhalten Sie historische Daten oder Beziehungsdaten, sofern der gewählte Tarif dies zulässt.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Prüfen Sie, ob eine IP-Adresse mit verdächtigen oder böswilligen Aktivitäten in Verbindung gebracht wird. Informieren Sie sich über die aktuellen API-Tarife und -Kontingente.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Rufen Sie die Kategorisierung und Threat Intelligence von FortiGuard für Domains, URLs oder IP-Adressen ab. Die Verfügbarkeit variiert je nach Dienst.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Prüfen Sie, ob eine IP-Adresse wegen gemeldeter Spam-Aktivitäten gelistet ist.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Rufen Sie die Reputation einer Domain ab, die auf der Community des Dienstes und anderen Signalen basiert.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Ermitteln Sie Geolokalisierungs-, ASN-, Organisations- und weitere Metadaten zu einer IP-Adresse. Prüfen Sie die Kontingente des aktuellen Tarifs.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Diese Plattform bietet DNS- und Infrastrukturinformationen, etwa zu historischen Auflösungen, mit IP-Adressen oder Nameservern verknüpften Domains und verwandten Datensätzen. Historische DNS-Daten können eine frühere Ursprungsadresse offenlegen, umgehen jedoch nicht zuverlässig ein CDN und müssen überprüft werden.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Reichern Sie eine E-Mail-Adresse, Domain oder einen Firmennamen mit verfügbaren Identitäts- und Unternehmensmerkmalen an. Verarbeiten Sie personenbezogene Daten gemäß den geltenden Berechtigungs- und Datenschutzanforderungen.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (Übergang von der Legacy-Version) <sup>[[14]](#references)</sup>

Die PassiveTotal-Funktionen von RiskIQ wurden in Microsoft Defender Threat Intelligence überführt. Produktzugriff, APIs und beibehaltene Funktionen haben sich geändert. Verwenden Sie daher die aktuelle Dokumentation von Microsoft und nicht die Annahmen zur früheren PassiveTotal-Version.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Durchsuchen Sie Domains, IP-Adressen und E-Mail-Adressen sowie indexierte historische oder geleakte Daten gemäß den Zugriffskontrollen des Dienstes.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-Force-Austausch](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Durchsuchen Sie IP-Adressen und andere Indikatoren nach Informationen zu Bedrohungsdaten und Reputation.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Durchsuchen Sie IP-Adressen oder -Bereiche nach Beobachtungen von Internet-Scans und häufigen Dienstaktivitäten. Prüfen Sie die aktuellen Bedingungen für Testversionen und den Community-Zugang.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Rufen Sie Informationen zu Internet-Scans und Diensten für eine IP-Adresse, einen Host oder eine Suchanfrage ab. Der API-Zugriff hängt vom Kontotarif ab.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Durchsuchen Sie Datensätze zu Hosts, Zertifikaten, Domains und Internetdiensten. Datenmodell und Abdeckung unterscheiden sich von denen von Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[GrayHatWarfare-Bucket-Suche](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Durchsuchen Sie den Index des Anbieters nach öffentlich beobachteten Cloud-Speicherobjekten und -Buckets anhand von Stichwörtern.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Durchsuchen Sie indexierte Daten aus Datenschutzverletzungen nach E-Mail-Adressen, Benutzernamen, Domains und zugehörigen Datensätzen. Verwenden Sie den Dienst nur mit entsprechender Berechtigung und vermeiden Sie die unnötige Offenlegung von Daten aus Datenschutzverletzungen.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Durchsuchen Sie indexierte Paste-Inhalte nach Vorkommen einer E-Mail-Adresse oder eines anderen Begriffs. Prüfen Sie vor der Integration, ob der Dienst noch verfügbar ist.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Ruft Reputations- und Risikosignale für eine E-Mail-Adresse ab.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (historisch) <sup>[[24]](#references)</sup>

Bewarb in der Vergangenheit Suchanfragen in geleakten E-Mail-/Passwortdaten. Behandeln Sie den Dienst als risikoreichen Drittanbieter und prüfen Sie vor der Nutzung seine Verfügbarkeit, Rechtmäßigkeit und Autorisierung.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (eingestellt) <sup>[[25]](#references)</sup>

Bot Daten zu Internet-Scans, Sicherheitslücken und Bedrohungsinformationen für IP-Adressen und zugehörige Assets. Die Website leitet jetzt zu einem Hinweis zum Übergang zu Coalition weiter und die API lehnt Anfragen ab. Daher ist der Dienst als nicht verfügbar zu betrachten.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Wurde ich gehackt?](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Prüft, ob eine E-Mail-Adresse oder verifizierte Domain in bekannten Datenlecks vorkommt. Der separate Dienst Pwned Passwords prüft Passwort-Hashes anhand ihres Präfixes; er legt Passwörter **nicht** im Klartext offen.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Wurde ich erpresst?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Prüfen Sie, ob eine E-Mail-Adresse, Telefonnummer, ein Benutzername oder eine Domain in Daten zu Ransomware-Leaks, Stealer-Logs oder Datenschutzverletzungen auftaucht. Die API benötigt das persönliche Token eines kostenpflichtigen Tarifs, das als `Authorization: Bearer <token>` gesendet wird.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Durchsuchen Sie Beiträge zu Ransomware und Datenschutzverletzungen, die von Leak-Seiten gesammelt wurden, einschließlich Quelle und Entdeckungsdatum jedes Beitrags. Der API-Zugriff ist im Professional-Tarif enthalten; das Token gehört in `Authorization: Bearer <token>` oder in den Header `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Ruft IP-Geolokalisierung, Rechenzentrums-, ASN-, Proxy-/VPN- und zugehörige Anreicherungsdaten ab. Die Kontingente hängen vom aktuellen Tarif ab.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
IP-Geolokalisierung und OSINT-orientierte Anreicherung mit ausgewählten Datenpunkten. Prüfen Sie die aktuellen Bedingungen für die kommerzielle Nutzung.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Rufen Sie Informationen zu einer Domain (Registrar, Registrierungs- und Ablaufdatum, Nameserver, Hosting-IP und Land) oder einer IP-Adresse (die anderen darauf gehosteten Domains) ab und prüfen Sie, ob eine Domain oder IP-Adresse auf den kostenlosen Listen kompromittierter Systeme steht: Phishing- und sinkhole-umgeleitete Malware-Domains sowie Adressen, die in den letzten 48 Stunden die Honeypot-Sensoren angegriffen haben. Für die Webabfragen und die API zur Prüfung kompromittierter Systeme ist kein Konto erforderlich; der API-Zugriff auf die Abfragen setzt einen kostenpflichtigen Tarif voraus.


[DNSDumpster](https://dnsdumpster.com/) liefert Ergebnisse der DNS-Aufklärung.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) liefert Informationen zu Websites, Hosting und Internetinfrastruktur.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) bietet eine Online-Oberfläche zur Erkennung von Subdomains.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Projekt Honey Pot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX API](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Vertrauensnetzwerk](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender-Bedrohungsinformationen](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force-Austausch](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Forschung der Cornell University – Protokolle zur Überprüfung kompromittierter Zugangsdaten (einschließlich GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [Wurde ich gehackt? API](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [NMMapper-Subdomain-Finder](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI-API-Dokumentation](https://netapi.com/help/api/)
- [33] [Wurde ich erpresst? API](https://haveibeenransom.com/howapi)
- [34] [Breach-House-API-Dokumentation](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
