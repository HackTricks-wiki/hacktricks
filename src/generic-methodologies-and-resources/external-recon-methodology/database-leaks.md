# <span class="translation-source-anchor" id="database-leaks"></span>Datenlecks

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Suchmaschinen für Datenlecks

Informationen zum API-Zugriff und zu dienstspezifischen Einschränkungen bei der Suche nach Daten zu Sicherheitsverletzungen oder Reputationsdaten finden Sie im [Katalog für Reconnaissance- und Threat-Intelligence-APIs](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) – IPs und CIDR-Blöcke nachschlagen und Scanner-Aktivitäten anhand von Tags, CVEs und Metadaten abfragen.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) – Nach offengelegten Daten anhand von Benutzernamen, E-Mail-Adressen, IP-Adressen und anderen Suchkriterien suchen; Überwachung und eine API sind ebenfalls verfügbar.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) – Prüfen, ob eine E-Mail-Adresse in bekannten Datenlecks oder Paste-Einträgen vorkommt; Benachrichtigungen und eine API sind ebenfalls verfügbar.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) – Gemeldete Betrügerprofile anhand von Profilbild, E-Mail-Adresse, Benutzername, Telefonnummer, Krypto-Adresse oder Website durchsuchen.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) – Indizierte Quellen anhand von Suchkriterien wie E-Mail-Adressen, Domains, URLs, IPs und CIDR-Blöcken durchsuchen.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) – Eine geschäftliche E-Mail-Adresse oder Domain auf offengelegte Zugangsdaten, mit Infostealern infizierte Identitäten und gestohlene Sitzungscookies überprüfen.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) – Durchgesickerte Datenbanken anhand von Domains, Namen, E-Mail-Adressen, IDs, Telefonnummern, IPs, URLs oder Hashes durchsuchen.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) – Prüfen, ob Ihre E-Mail-Adresse oder Ihr Benutzername kompromittiert wurde.
- [LeakCheck](https://leakcheck.io/) – Nach offengelegten Daten zu E-Mail-Adressen, Benutzernamen, Telefonnummern, Hashes oder Domains suchen und neue Einträge überwachen.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) – E-Mail-Adressen zu einem bestimmten Unternehmen finden.
- [Library of Leaks](https://search.libraryofleaks.org/) – Öffentliche Dokumente, Unternehmen und Personen durchsuchen, einschließlich Datensätzen aus Datenlecks.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) – Durchgesickerte Zugangsdaten anhand von E-Mail-Adresse, Domain oder Zeichenfolge durchsuchen und neue Offenlegungen überwachen.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) – Infostealer-Protokolle von infizierten Geräten durchsuchen und neue Daten überwachen.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) – Datenlecks durchsuchen und die Offenlegung von Zugangsdaten überwachen.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) – Von der Community betriebene Suchmaschine für Datenbanklecks.
- [Leaked.domains](https://leaked.domains/) – Durchgesickerte Zugangsdaten und zugehörige Einträge anhand von Domain, E-Mail-Adresse, Benutzername, Passwort, IP und anderen Suchkriterien durchsuchen.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) – Aktivitäten im Darknet, Zugangsdatenlecks, Infostealer-Daten und Markenerwähnungen überwachen.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) – Plattform zur Suche und Überwachung von Pastebin-Dumps.
- [Have I Been Ransomed?](https://haveibeenransom.com/) – Prüfen, ob eine E-Mail-Adresse, Telefonnummer, ein Benutzername oder eine Domain in Ransomware-Leckdaten, Stealer-Protokollen oder Datenlecks vorkommt; eine API ist ebenfalls verfügbar.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) – Ransomware- und Datenleckbeiträge durchsuchen, die von Leak-Seiten gesammelt wurden, einschließlich Quelle und Entdeckungsdatum jedes Beitrags; eine API ist ebenfalls verfügbar.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Tools zum Auffinden von Datenlecks

- [Leaker](https://github.com/vflame6/leaker) – CLI zur passiven Suche nach Datenlecks, die mehrere Online-Quellen anhand von E-Mail-Adresse, Benutzername, Domain, Stichwort oder Telefonnummer durchsucht.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Verwendung des GreyNoise Visualizer](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Wurde ich gehackt?](https://haveibeenpwned.com/)
- [4] [Globale Betrugsdatenbank – ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Prüfen Sie Ihre Gefährdung – SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Suchmaschine für Datenlecks – LeakCheck](https://leakcheck.io/)
- [9] [Bibliothek der Datenlecks](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup – Suchmaschine für Datenlecks](https://leak-lookup.com/)
- [13] [Leaked.Domains – Universelle Suche](https://leaked.domains/)
- [14] [WhiteIntel – Plattform für Dark-Web-Informationen und -Überwachung](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Wurde ich erpresst? API](https://haveibeenransom.com/howapi)
- [17] [Breach House API-Dokumentation](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
