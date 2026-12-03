# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Offensive Infrastruktur und Verschleierung der Zuordnung

{{#include ../banners/hacktricks-training.md}}

Ein Operator erlangt selten durch einen einzelnen Proxy sinnvolle Anonymität. Reale Kampagnen bauen einen **Trennungsgraphen**: Der Operator erreicht einen Zugangsknoten, Transitknoten verbergen diesen vor dem Ausgangsknoten, Redirectoren schützen das eigentliche C2, und Wegwerfnamen verweisen auf den öffentlichen Rand.

Nutzen Sie den [Katalog für Techniken des anonymen Internetzugangs](anonymous-internet-access-techniques.md), um jeden Pfad nach normalisierten Vor- und Nachteilen, Bereitstellung und Erkennung zu bewerten. Diese Seite geht näher auf die Zusammensetzung adversärer Infrastruktur ein.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

Die letzte Adresse, die ein Ziel sieht, ist daher ein Hinweis auf einen Pfad, aber kein Beweis dafür, wer die Tastatur bedient hat. MITRE ordnet die wichtigsten Komponenten den Techniken Acquire Infrastructure (T1583), Compromise Infrastructure (T1584), Proxy (T1090), Dynamic Resolution (T1568) und Web Service (T1102) zu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Infrastrukturklassen

| Klasse | Warum ein Akteur sie nutzt | Dauerhafte Exposition | Bester Ansatzpunkt für Verteidiger |
|---|---|---|---|
| Gemieteter VPS/Cloud-Server | Schnell, vorhersehbar, routbar und leicht neu aufzusetzen | Mandant, Abrechnung, Konsole, Quell-Login und Image-Verlauf | Ereignisse im Konto/in der Steuerungsebene und wiederkehrender Server-Fingerabdruck |
| Kommerzielles VPN/Tor | Großer gemeinsamer Ausgangs-IP-Pool; keine Serveradministration | Einblick des Anbieters/Guards und Timing über die gesamte Verbindung | Verhalten am Ziel, Endpunktnachweise und Flow-Korrelation |
| Residential-/Mobilfunk-Proxy | Consumer-ASN und geografische Plausibilität | Daten des Brokers/Kunden; Proxyware- oder Verhalten infizierter Hosts | Unmögliche Reisen, Proxy-Protokolle und Adresswechsel pro Sitzung |
| Kompromittierter Server/Router/IoT | Nutzt die Reputation und Gerichtsbarkeit des Opfers | Implantat, Verwaltungsverkehr und wiederkehrender vorgeschalteter Controller | Gerätetelemetrie und ORB-Topologie, nicht eine einzelne Exit-IP-Adresse |
| CDN/redirector | Trennt den öffentlichen Edge vom Backend-C2 | TLS-/HTTP-Syntax, Zertifikat, Routing- und Cloud-Konto-Artefakte | Korrelation zwischen Edge und Ursprung sowie Clustering anhand von Anforderungsmustern |
| Legitimer Webdienst | Geht im erlaubten GitHub-/Cloud-/Social-Media-Datenverkehr unter | API-Token, Mandanten-/Objektkennungen und ungewöhnliche Prozessabstammung | Endpunktprozess plus Dienst-/API-Semantik |
| Physischer/mobilfunk-/satellitengestützter Pfad | Ändert den scheinbaren physischen Ursprung | Funk-, Netzbetreiber-, Teilnehmer-, Geräte- und Standortdaten | Kombinierte Funk-/physische und Netzwerkbelege |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Netzwerke operativer Relay-Boxen

Ein **ORB-Netzwerk** ist ein verwalteter Proxy-Verbund, der als zwischengeschalteter Dienst eingesetzt wird. Mandiant unterteilt sie in bereitgestellte Netzwerke aus gemieteten Servern, nicht bereitgestellte Netzwerke aus kompromittierten Routern/IoT-Geräten und hybride Netzwerke. Eine ausgereifte Topologie hat vier logische Rollen:<sup>[[2]](#references)</sup>

1. **Administrationsserver (ACOS):** verwaltet Inventar, Anmeldedaten, Integritätsstatus und Routingrichtlinien.
2. **Zugangs-/Relay-Knoten:** authentifiziert Kunden oder Betreiber; er ist der stabile Zugang zu einem sich verändernden Mesh.
3. **Traversal-Knoten:** ein oder mehrere gemietete oder kompromittierte Systeme leiten undurchsichtige Verbindungen weiter.
4. **Exit-/Staging-Knoten:** präsentiert die endgültige Quelladresse für Ziele der Aufklärung, Ausnutzung oder C2-Kommunikation.

Das Mesh kann Exits nach Land, ASN, Latenz oder Verfügbarkeit auswählen und ausgefallene Knoten ersetzen. Mehrere Bedrohungsgruppen können dasselbe Netzwerk mieten. Mandiant beobachtete, dass eine IPv4-Adresse nur 31 Tage lang mit bestimmten ORBs verknüpft blieb; daher empfiehlt es, das **Netzwerk als eine sich entwickelnde, akteursähnliche Entität** zu betrachten, anstatt eine veraltete Liste von IP-Adressen zu blockieren.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>Was dadurch möglich wird – und was es verrät

- Das Ziel sieht einen Exit, der geografisch nahe und scheinbar privat ist.
- Der Exit sieht das Ziel und den vorherigen Hop, aber nicht unbedingt den Betreiber.
- Der Zugangsservice sieht den Kunden und die Routenanfrage. Ein unabhängig verwaltetes Mesh kann den Kunden von den Exit-Knoten trennen, schafft jedoch einen aussagekräftigen Datensatz über den Kommunikationspartner.
- Wiederkehrende Ports, Handshake-Reihenfolge, Server-Banner, Zertifikate, Verfügbarkeitsfenster und Controller-Beziehungen können die gesamte Flotte offenlegen, selbst wenn die IPs wechseln.
- Bei einem kompromittierten Router fehlt häufig die Telemetrie des Endgeräts, aber der Internetanbieter verfügt weiterhin über Teilnehmer- und Verbindungsdaten; eine Beschlagnahmung legt Implantat- und Konfigurationsartefakte offen.

{% hint style="info" %}
Reproduzieren Sie für eine autorisierte Übung die Topologie mit organisationsinternen VMs oder Routern und bewahren Sie die Zuordnungstabelle des Controllers auf. Rekrutieren Sie keine offenen Proxys oder Geräte Dritter. Der [Laborleitfaden](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) bildet dieselbe für Verteidiger sichtbare Hop-Struktur nach, ohne einen Vermittler zum Opfer zu machen.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Private und mobile Proxy-Netzwerke

Dienste für private Proxys weisen Sitzungen Breitbandadressen von Privatkunden zu; mobile Proxys nutzen für den ausgehenden Datenverkehr NAT-Pools von Mobilfunkanbietern. Die Geräte können aus ausdrücklich angemeldeten Appliances, in Verbraucher-Apps gebündelter SDK-/Proxyware, von Wiederverkäufern oder aus Schadsoftware stammen. Diese Herkunftsquellen sind nicht gleichwertig: Fehlt die informierte Einwilligung, wird aus einem Datenschutzdienst kompromittierte Infrastruktur.

Rotationsmodi wirken sich auf die Erkennung aus:

- **Rotation pro Anfrage** führt zu schnellen Wechseln von IP-Adresse, ASN und Geografie, während die Identität auf höheren Protokollebenen stabil bleibt;
- **Persistente Sitzungen** behalten einen Exit-Knoten minuten- oder stundenlang bei und ähneln damit einem gewöhnlichen Teilnehmer;
- **Backconnect-Gateways** zeigen dem Kunden einen einzelnen Broker-Endpunkt und wählen die Exit-Knoten intern aus;
- **Mobilfunk-Pools** bündeln zahlreiche echte Teilnehmer hinter einer kleinen Anzahl von NAT-Adressen des Mobilfunkanbieters, wodurch eine IP-Sperre kostspielig wird.

Verteidiger sollten die IP-Adresse mit der authentifizierten Sitzung, dem TLS-/Client-Fingerabdruck, der HTTP-Reihenfolge, dem Geräte-Cookie und dem Verhalten abgleichen. Ein vermeintlich lokaler Login über einen privaten Anschluss, auf den ein Login aus einem anderen Land folgt, während alle Merkmale höherer Protokollebenen identisch bleiben, ist aussagekräftiger als der Ruf allein. Andererseits führen gemeinsam genutzte Adressen und Übergaben zwischen Mobilfunkzellen zu legitimen Wechseln. Die Einstufung als Privatkunden- oder Proxy-IP ist daher niemals ein abschließendes Urteil.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Steuerungsebenen von Proxyware und Überschneidungen bei Wiederverkäufern

Modellieren Sie einen Pool privater Proxys nicht als einfache Liste von Exit-Knoten. Die Analyse des IPIDEA-Ökosystems offenbarte eine wiederverwendbare **zweistufige Steuerungsebene**: Ein eingebettetes SDK meldet Geräte- und Registrierungsmetadaten zunächst an eine Tier-One-Domain und erhält Zeitplanungsdaten sowie IP:Port-Paare für `connect`/`proxy` auf Tier Two. Der Knoten fragt regelmäßig den Connect-Port von Tier Two nach einer codierten Aufgabe ab, öffnet eine zweite Verbindung zum zugehörigen Proxy-Port und leitet die bereitgestellten Bytes an das angeforderte Ziel weiter. SDKs und Proxy-Marken, die nominell unterschiedlich waren, nutzten getrennte Discovery-Domains, liefen jedoch über gemeinsame Eigentums- und Wiederverkäuferbeziehungen auf derselben Tier-Two-Infrastruktur und sich überschneidenden Exit-Pools zusammen.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Dadurch ergeben sich robustere Ansatzpunkte für die Suche als eine Sperrliste privater IP-Adressen:<sup>[[13]](#references)</sup>

- Ein unerwarteter Prozess eines Hilfsprogramms, VPNs, Spiels oder eingebetteten Geräts sendet eine stabile Geräte-ID oder einen Kunden-Schlüssel und erhält eine wechselnde Serverliste;
- Der Endpunkt fragt eine direkte IP-Adresse an einem ungewöhnlichen Port ab und verbindet sich dann unmittelbar vor dem Öffnen eines neuen Ziel-Sockets mit einem anderen Port derselben Adresse;
- Mehrere scheinbare Marken teilen sich Tier-Two-Adressen, Protokollgrammatik, SDK-Code oder Überschneidungen bei Exit-Knoten;
- Verschiedene Anwendungen, die unterschiedliche Tier-One-Domains kontaktieren, erhalten Adressen aus demselben Tier-Two-Pool.

Die Überschneidung erschwert auch die Zuordnung: Eine IP-Adresse in einem beworbenen Pool eines Anbieters belegt nicht, welcher Reseller, Kunde oder Bedrohungsakteur sie zum fraglichen Zeitpunkt verwendet hat. Bewahren Sie Flow-Zeitstempel, Prozessabstammung, Tier-One-Antwortinhalte und Tier-Two-Aufgabenkennungen auf.<sup>[[13]](#references)</sup> Simulieren Sie diese Hierarchie in einer autorisierten Übung ausschließlich mit organisationsinternen Endpunkten; nehmen Sie niemals Geräte von Verbrauchern oder Proxyware Dritter auf.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Mehrstufige Proxyketten

MITRE unterscheidet externe Proxys von **Mehrstufigen Proxys (T1090.003)**. Entscheidend ist nicht die Anzahl der Hops, sondern die Trennung von Wissen und Administration.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

Wenn eine Partei A und B betreibt, können gemeinsame Protokolle oder der zeitliche Ablauf der Datenflüsse den Verbindungspfad rekonstruieren. Wer vom selben Endpunkt oder Konto aus nacheinander kommerzielle VPNs hinzufügt, erhöht möglicherweise die Latenz, während gemeinsame Identitäts-, Zahlungs- und Zeitablaufspuren bestehen bleiben. Tor verringert dieses Problem durch unabhängig ausgewählte Relays und ein gemeinsames Clientdesign. Ein interaktives Netzwerk mit niedriger Latenz kann jedoch keinen Schutz vor einem Beobachter garantieren, der beide Enden überwacht.

Häufige Fehler sind DNS- oder IPv6-Umgehungen, Anwendungen, die eigene Sockets öffnen, direkter Zugriff des Verwaltungsverkehrs auf Relays, synchronisierte Aktivitäten, wiederverwendete SSH-Schlüssel und Anmeldungen bei identifizierenden Konten. Die richtige Überprüfung ist ein Ausfalltest: Stoppen Sie jedes Relay einzeln und weisen Sie nach, dass die Arbeitslast nicht auf eine unverschlüsselte Verbindung zurückfallen kann.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Tunnelkollaps und Lecks zum Upstream

Eine Relay-Architektur lässt sich oft am besten zuordnen, wenn sie ausfällt. Unit 42 dokumentierte einen mehrstufigen Spionagepfad mit VPS-Systemen auf Opferseite, Relay-VPS-Systemen, Residential-Proxys, Tor und anderen Proxydiensten. Wurde ein Tunnel ausgelassen oder brach er zusammen, verband sich verborgene Upstream-Infrastruktur direkt mit Relay- und opferseitigen Systemen. Dieselbe Untersuchung nutzte außerdem ein X.509-Zertifikat, das kurzzeitig auf der Upstream-Infrastruktur offengelegt war, als Ansatzpunkt für eine tierübergreifende Zuordnung.<sup>[[14]](#references)</sup>

Halten Sie die **Datenebene** (`victim <-> exit`) von der **Steuerungsebene** (`operator/upstream -> relay administration`) getrennt. Bewahren Sie Eingangs- und Authentifizierungsprotokolle auf jeder organisationsinternen Ebene, Zertifikathistorien und kurze fehlgeschlagene Verbindungen auf – nicht nur erfolgreiche C2-Sitzungen. Eine Quelle, die nur bei Relay-Ausfällen auftaucht oder mehrere opferseitige Knoten direkt verwaltet, ist ein aussichtsreicherer Upstream-Kandidat als ein gewöhnlicher Exit. Ihre ASN und Geolokalisierung bleiben jedoch eine Hypothese und sind kein Beweis für die Identität des Betreibers.

In einer autorisierten Laborumgebung sollte die Arbeitslast bei einem Fehler geschlossen bleiben. Bei einer in einem Linux-Netzwerk-Namespace isolierten Arbeitslast muss die erste Route den Tunnel verwenden. Wird dieser entfernt, müssen sowohl die Anfrage als auch die Routenabfrage fehlschlagen, statt die physische Uplink-Verbindung zu wählen:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Wiederholen Sie den Test für DNS und IPv6 sowie an jeder Relay-Grenze. Wenn eine Probe erfolgreich ist, halten Sie die tatsächliche Schnittstelle und Quelladresse fest, bevor Sie das Policy-Routing oder die Firewall korrigieren; diese Beobachtung ist das Zuordnungsleck, das ein Ermittler sehen würde.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Redirector-Ebenen und Traffic Shaping

Ein öffentlicher **Redirector** nimmt Datenverkehr entgegen, der einer operationsspezifischen Grammatik entspricht, und leitet ihn an einen geschützten Teamserver weiter. Alles andere kann abgewiesen oder mit harmlosen Inhalten beantwortet werden.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Mehrere Ebenen begrenzen die Offenlegung: Wird eine öffentliche Domain kompromittiert, muss dadurch nicht der Teamserver offengelegt werden. CDNs bieten Anycast-Kapazität und eine seriös wirkende übergeordnete Domain, doch das CDN-Konto und die Edge-Protokolle werden zu Ansatzpunkten für die Zuordnung. TLS-Fingerprints, Zertifikatsverläufe, charakteristische Pfade und Header-Reihenfolgen, Antwortgrößen, Weiterleitungsverhalten und Zulassungslisten für Ursprungsserver können vermeintlich unabhängige Fronts miteinander in Verbindung bringen.

Zur Erkennung sollten Reverse-Proxy-Felder vor der Normalisierung erfasst, SNI, Host und Authority verglichen, seltene Header-Kombinationen untersucht, Antwortinhalte und TLS-Fingerprints gruppiert sowie Cloud- und CDN-Auditprotokolle auf Konfigurationsüberschneidungen geprüft werden. Autorisierte Red Teams sollten keine echten Marken kopieren und keine Erfassung von Zugangsdaten hinter einem unbeteiligten Dritten platzieren.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Domain Fronting und domainloses Fronting

Beim klassischen **Domain Fronting (T1090.004)** gibt die TLS-Verbindung im SNI eine zulässige Front-Domain an, während der verschlüsselte HTTP-Wert `Host` oder die HTTP/2-Angabe `:authority` eine andere Backend-Domain anfordert. Ein kooperierendes CDN leitet anhand des inneren Werts weiter. Ein Netzwerkbeobachter ohne TLS-Entschlüsselung sieht die Front; das CDN sieht beide Werte und den Ursprungsserver. Bei domainlosen Varianten kann SNI leer sein, während ein anderes Routing-Feld das Ziel auswählt.<sup>[[4]](#references)</sup>

Das ist keine magische Identitätsvortäuschung: Es funktioniert nur, wenn der Vermittler die Abweichung absichtlich oder versehentlich zulässt und weiß, wie der innere Name weiterzuleiten ist. Große Anbieter haben Domain Fronting über Kontogrenzen hinweg eingeschränkt. Encrypted ClientHello (ECH) verändert, was ein Beobachter auf dem Übertragungsweg sehen kann, löscht jedoch keine CDN-, Endpunkt- oder Anwendungsprotokolle.

Zu den Erkennungspunkten gehören:

- Abstammung des Endpunktprozesses und für diese Anwendung unerwartetes Ziel;
- Abweichungen zwischen SNI und HTTP Authority, sofern TLS-Inspektion rechtlich zulässig und verfügbar ist;
- CDN-Protokolle, die zeigen, dass ein Mandant oder eine Front zu einer anderen Authority oder einem anderen Ursprungsserver weiterleitet;
- ungewöhnlich lange oder regelmäßige Sitzungen mit einem normalerweise interaktiven Dienst;
- stabile Größen und Taktung verschlüsselter Datenströme über wechselnde Front-Domains hinweg.

Das sichere Labor simuliert die Abweichung beim Routing auf einem eigenen Reverse-Proxy; es missbraucht kein öffentliches CDN.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Dynamische Auflösung: DDNS, DGA und Fast Flux

Dynamische Auflösung entkoppelt einen logischen Dienst von einer festen Infrastruktur:

- **DDNS:** Ein authentifizierter Client aktualisiert einen stabilen Namen, nachdem sich seine Adresse geändert hat.
- **DGA:** Der Endpunkt leitet Domainnamen aus einem Seed ab, häufig aus einer Zeitangabe oder einem Schlüssel, manchmal aber auch aus veränderlichen öffentlichen Inhalten; der Betreiber richtet DNS für den aktiven Namen ein.<sup>[[17]](#references)</sup>
- **Fast Flux:** Ein Name liefert eine schnell wechselnde Gruppe kompromittierter oder als Proxy verwendeter Adressen zurück, oft mit kurzen TTLs.
- **Double Flux:** Sowohl die Dienstadressen als auch die Adressen der autoritativen Nameserver wechseln; dadurch wird auch die Steuerungsebene verborgen.

Fast Flux ist ein adversariales Muster zur Lastverteilung und bedeutet nicht einfach nur „viele DNS-Antworten“. Aussagekräftigere Belege kombinieren kurze TTLs, eine hohe Zahl eindeutiger Adressen, eine breite Streuung über ASNs und geografische Regionen, kurze Lebensdauer der Knoten, wiederholtes Anwendungsverhalten und eine verdächtige Registrierungshistorie. CDNs weisen legitimerweise mehrere dieser Eigenschaften auf. MITRE empfiehlt, DNS-Verhalten mit dem Prozess und den nachfolgenden Verbindungen zu korrelieren.<sup>[[5]](#references)</sup>

Ein DGA lässt sich anhand lexikalischer Entropie, Konsonanten-/Ziffernmustern, NXDOMAIN-Spitzen, zeitlich synchronen erstmals beobachteten Domains und des Prozesskontexts erkennen. Wortlisten-DGAs und generative Modelle umgehen einfache Entropieregeln, wodurch zeitliche Clusteranalysen im gesamten Gerätebestand und die Herkunft des Endpunkts wichtiger werden.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Veränderlicher Bild-Seed für ein Wortlisten-DGA

Ein DGA muss nicht von der Zeit abhängen. Ein Loader ruft die Seite eines öffentlichen Telegram-Kanals ab, liest das `src`-Attribut des Elements `tgme_page_photo_image`, lädt das Profilbild herunter und hasht dessen **letzte 50 Datei-Bytes** statt der dekodierten Pixel. Vier Hash-Seeds wählen ein Adjektiv, ein Substantiv, ein Verb und eine Zahl aus. Wird das Bild geändert, ändert sich der daraus abgeleitete DNS-Name, ohne dass ein neuer Client ausgeliefert werden muss. Verwenden Sie auf beiden Seiten exakt dieselben heruntergeladenen Bildbytes und dieselbe Reihenfolge der Wortlisten; eine erneute Kodierung des Bildes oder eine andere Listenreihenfolge ergibt andere Namen.<sup>[[17]](#references)</sup>

Mit den aus dem Client wiederhergestellten Wortlisten lässt sich dieser Schritt der Namensauswahl reproduzieren. Der byteweise Hash der Quelle verwendet einen 64-Bit-Akkumulator, den Multiplikator `0x1000193` und separate Seeds für jede Komponente:<sup>[[17]](#references)</sup>

<details>
<summary>Die Auswahl eines bildbasierten Wortlistennamens reproduzieren</summary>

```python
def wordlist_domain(image: bytes, adjectives: list[str], nouns: list[str], verbs: list[str], suffix: str) -> str:
    if len(image) < 50:
        raise ValueError("Image must contain at least 50 bytes")
    tail = image[-50:]
    def hashed(seed: int) -> int:
        value = seed
        for byte in tail:
            value = ((value ^ byte) * 0x1000193) & 0xFFFFFFFFFFFFFFFF
        return value
    a = adjectives[hashed(0x811C9DC5) % len(adjectives)]
    n = nouns[hashed(0xAF0154A5) % len(nouns)]
    v = verbs[hashed(0xFE5439E4) % len(verbs)]
    digit = hashed(0xFFA7471A) % 1000
    return f"{a}-{n}-{v}-{digit}.{suffix}"
```

</details>

Anders als ein [Dead-Drop-Resolver](#web-services-and-dead-drop-resolvers), der den Endpunkt selbst veröffentlicht, liefert das öffentliche Objekt hier lediglich einen veränderlichen Seed; der Client leitet den Endpunkt lokal ab.

Anschließend wird der generierte Name über `https://dns.google/resolve?name=<domain>&type=TXT` für einen DNS-TXT-Eintrag abgefragt. Der Client dekodiert das Feld `data` der JSON-Antwort aus Base64, überprüft eine Ed25519-Signatur mit seinem eingebetteten öffentlichen Schlüssel und entschlüsselt den Befehl erst dann mit AES-ECB. Der beobachtete Klartext beginnt mit einem Methodenselektor und einer URL für eine verschlüsselte Payload. Durch die Signaturprüfung reicht ein auflösbarer TXT-Eintrag allein nicht aus, um akzeptierte Steuerbefehle bereitzustellen.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Kompromittierte Domains und Domain Shadowing

Ein Akteur kann ein Registrar-/DNS-Konto kapern, eine verwaiste Subdomain übernehmen oder Einträge unterhalb einer ansonsten angesehenen Domain hinzufügen. **Domain Shadowing** lässt die legitime Apex-Domain unangetastet, während zahlreiche vom Angreifer kontrollierte Subdomains auf wechselnde Auslieferungs- oder C2-Hosts verweisen. Es nutzt das Alter und den guten Ruf der Domain aus und kann einer domainweiten Sperrung entgehen.<sup>[[6]](#references)</sup>

Verteidiger benötigen Auditprotokolle von Registraren und autoritativen DNS-Servern, MFA, Registry-/Registrar-Sperren, Warnmeldungen bei neuen Delegierungen/API-Tokens/Nameservern, die Überwachung von Certificate Transparency und ein Inventar der Cloud-Ressourcen, auf die DNS verweist. Untersuchen Sie die Auflösung und den Zertifikatsverlauf einer Subdomain unabhängig vom Ruf der Apex-Domain.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Webdienste und Dead-Drop-Resolver

Ein **Dead-Drop-Resolver (T1102.001)** speichert einen kodierten Verweis auf das aktuelle C2 in einem legitimen Beitrag, Profil, Dokument, Repository, Cloud-Objekt oder Blockchain-Feld. Die Malware ruft das öffentliche Objekt ab, dekodiert eine Domain/IP-Adresse und kontaktiert die nächste Stufe. Bidirektionale Varianten tauschen Befehle oder Dateien über Service-APIs aus.<sup>[[7]](#references)</sup>

Eine GitHub-spezifische Variante dieses Resolvers verwendet die Issues Search API nur dann, wenn ein authentifizierter Repository-Kanal ausfällt. Der Client sucht nach Issues, die zum aktuellen Datum, Repository und Issue-Typ passen, ruft die Kommentar-URL jedes Issues auf und extrahiert den Chiffretext zwischen den Markierungen `<!--` und `-->`. Nach der hostbezogenen, aus dem Datum abgeleiteten Entschlüsselung ersetzen Felder wie `Owner`, `LicRepo` und `LicToken` den primären Repository-Eigentümer, den Pfad und das Token. So kann der Betreiber Zugangsdaten und Endpunkte wechseln, ohne den Client ersetzen zu müssen; der Issue-Kommentar dient als Resolver, während die Repository-Dateien weiterhin den Tasking-Kanal bilden.<sup>[[15]](#references)</sup>

Eine Android-Variante wählt beim Start eine von zwei öffentlichen Telegram-Seiten aus und extrahiert den Chiffretext zwischen zwei Vorkommen einer im APK eingebetteten Markierung. Sie dekodiert den Wert mit Base64URL und entschlüsselt ihn mit AES-128-CBC: Die ersten 16 Bytes von `SHA-256(marker)` bilden den Schlüssel, die übrigen 16 Bytes den IV. Der Klartext ist die tatsächliche C2-Basis-URL, nicht die URL der Telegram-Seite. Bewahren Sie beim Nachbilden der Auflösung den Seiteninhalt und die exakte Markierung unverändert auf; durch Ändern der öffentlichen Seite lässt sich der Endpunkt wechseln, ohne das APK neu zu erstellen.<sup>[[16]](#references)</sup>

Das sorgt für Ausfallsicherheit und verbirgt das C2-Back-End vor der statischen Binäranalyse. Zugleich entstehen stabile Kennungen für Objekte, Mandanten, Repositories und APIs sowie stabile Zugriffsmuster. Verteidiger sollten folgende Informationen zusammenführen:

1. den Prozess, der den Dienst kontaktiert hat;
2. den exakten API-Pfad bzw. das Objekt und den Antwort-Hash;
3. Dekodierungs- oder Zeichenkettenverarbeitungsaktivitäten;
4. die kurz darauf neu aufgebaute ausgehende Verbindung; und
5. identisches Verhalten an anderer Stelle in der Flotte.

Alle Zugriffe auf GitHub, Cloud-Speicher oder soziale Medien zu blockieren, ist selten praktikabel. Dienstbewusste Richtlinien für ausgehenden Datenverkehr und Korrelation auf Prozessebene sind einer reinen Domain-Blockierung überlegen.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Personas, Konten und Beschaffungskompartmentierung

Die Anonymität der Infrastruktur ist gefährdet, wenn eine Persona, eine Wiederherstellungs-E-Mail-Adresse, eine Telefonnummer, eine Zahlungsmethode, ein Browser oder eine Admin-IP verschiedene Kompartimente miteinander verbindet. Staatlich verbundene Akteure haben soziale Profile, E-Mail-Identitäten und Cloud-Konten lange vor ihrer Nutzung aufgebaut; ATT&CK erfasst dies als Establish Accounts (T1585), einschließlich der Untertechniken für soziale Medien, E-Mail und Cloud.<sup>[[8]](#references)</sup>

Verteidiger oder Ermittler erstellen aus folgenden Informationen einen Graphen:

- Erstellungszeitpunkt und erste Anmeldung, Gebietsschema, Zeitzone und Arbeitszeiten;
- Wiederherstellungsdaten, MFA-Geräte, Ausweisdokumente und Zahlungsmittel;
- Browser-/TLS-Fingerprints und Verlauf der Quellnetzwerke;
- wiederverwendete Avatare, Herkunft von Bildern, Schreibstil und Wachstum des sozialen Graphen;
- gemeinsame Domain-Registrierungsdaten, Nameserver, Zertifikate, Analytics-IDs oder Repository-Commits;
- Aktionen auf der Managementebene, die die öffentliche Relay-Architektur umgehen.

Bei einem autorisierten Red-Team-Einsatz sollten synthetische Personas gegenüber der Einsatzleitung dokumentiert werden, organisationsinterne Wiederherstellungs- und Zahlungskanäle verwenden, dürfen keine unbeteiligten realen Personen imitieren und müssen planmäßig außer Betrieb genommen werden. Das SOC darf im Dunkeln bleiben; der Einsatz darf jedoch nicht ohne Rechenschaftspflicht erfolgen.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Neue kombinierte Muster für die Bedrohungsmodellierung

Bei den folgenden Beispielen handelt es sich um **von Verteidigern entwickelte Kombinationen**, nicht um Behauptungen, ein namentlich genannter Akteur habe jedes dieser Designs genau so eingesetzt. Sie kombinieren bereits beobachtete Grundelemente und eignen sich als Hypothesen für Purple Teams.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Asymmetrische Einweg-Steuerung

Befehle treffen über eine öffentliche, per Broadcast verbreitete oder nur ergänzbare Quelle ein, während Ergebnisse zeitversetzt über einen davon unabhängigen Kanal gesendet werden. Beispiele für dieses Grundelement sind Einwegkommunikation über Webdienste und Dead Drops. Die Trennung verhindert, dass ein einzelner Datenfluss bidirektional wirkt, und erschwert eine einfache Korrelation von Anfrage und Antwort.<sup>[[9]](#references)</sup>

**Erkennung:** Objektzugriffe aufzeichnen und anschließend Zustandsänderungen von Prozessen sowie spätere ausgehende Übertragungen über einen längeren Zeitraum hinweg korrelieren. Suchen Sie nach einem seltenen Prozess, der dasselbe öffentliche Objekt liest, auch wenn keine unmittelbare Antwort folgt.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Mehrstufige Kanalumschaltung

Eine unauffällige erste Stufe erfasst Inventardaten und schaltet nur ausgewählte Systeme auf einen unabhängigen Kanal der zweiten Stufe um. Der zweite Endpunkt, das Protokoll und der Prozess haben möglicherweise keine gemeinsame Infrastruktur mit der ersten Stufe. Dadurch wird die leistungsfähige Infrastruktur weniger exponiert; dieses Vorgehen wird ausdrücklich in ATT&CK T1104 modelliert.<sup>[[10]](#references)</sup>

**Erkennung:** Verknüpfen Sie `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; schließen Sie den Vorfall nicht ab, nachdem Sie die erste Domain blockiert haben.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Protokollübergreifende Relay-Übersetzung

Verschiedene Zwischenstationen übersetzen HTTPS, QUIC, WebSocket, DNS, SSH oder eine Message-Queue-API, statt Pakete transparent weiterzuleiten. Durch die Übersetzung entfällt ein einzelner, durchgängiger Protokoll-Fingerabdruck; zugleich entstehen Gateways mit charakteristischem Timing, Pufferverhalten und semantischer Konvertierung. Protokolltunneling (T1572) lässt sich mit Proxys und dem Vortäuschen von Diensten kombinieren.<sup>[[11]](#references)</sup>

**Erkennung:** Suchen Sie nach Gateway-Hosts, die ein Protokoll empfangen und ein anderes initiieren, wobei Byte- und Zeitverhalten eng gekoppelt sind; vergleichen Sie die beabsichtigte Funktion eines Endpunkts mit dem tatsächlich übertragenen Protokoll.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Passive Aktivierung auf Edge-Geräten

Anstatt Beacon-Signale zu senden, überwacht ein Implantat den Datenverkehr, der einen Router oder ein VPN ohnehin erreicht, und wird nur bei einem magischen Wert, einem Quellportmuster oder einem authentifizierten Token aktiv. Der normale Datenverkehr wird weiterhin an den echten Dienst geleitet. ATT&CK bezeichnet dies als Traffic Signaling (T1205) und führt dokumentierte Beispiele für Netzwerkgeräte und APTs an.<sup>[[12]](#references)</sup>

**Erkennung:** Integrität von Firmware und Dateien, Mitschnitt von Rohpaketen bei einer autorisierten Untersuchung, unerwartete Socket-Filter und abweichendes Dienstverhalten. Das Fehlen eines periodischen Beacon-Signals beweist nicht, dass ein Edge-Gerät sauber ist.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Serverless- und kurzlebiger Wechsel der Ursprungsserver

Ein Frontend behält eine stabile logische Identität bei, während kurzlebige Funktionen oder Container einzelne Stufen in mehreren Regionen oder Konten abwickeln. Dadurch verkürzen sich die Lebensdauer auf der Festplatte und die Nutzung fester Ursprungs-IP-Adressen; dauerhaft nachvollziehbar bleiben jedoch die Steuerungsebenen-Erstellung, das Image oder Layer, die Rolle, das Secret, die Request-ID und die Abrechnungs-Telemetrie.

**Erkennung:** Bewahren Sie Cloud-Audit- und Aufrufprotokolle außerhalb der Workload auf; gruppieren Sie Bereitstellungsvorlagen, Rollen, Umgebungsschlüssel und Beziehungen zwischen Frontend und Ursprung.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Vielfalt der Datenschutzebenen

Eine Operation kann bewusst auf eine einzige homogene Kette verzichten: Beispielsweise nutzt ein Kanal einen gemieteten Relay, die Steuerung ein öffentliches Objekt, ein Exit eine eigene Mobilfunkverbindung im Labor und die Administration ein separates Organisationsnetzwerk. Dadurch sinkt der Nutzen, einen einzelnen Anbieter zu kompromittieren, während das Risiko durch Korrelation von Zeitabläufen über verschiedene Ebenen hinweg und durch Bedienfehler steigt.

**Erkennung:** Erstellen Sie Kampagnen-Zeitachsen anhand von Identitäts-, DNS-, SaaS-, Netzwerk- und Cloud-Sensoren. Suchen Sie nach synchronisierten Zustandsübergängen statt nach identischen Indikatoren.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Dezentrale oder auf Transparenzprotokollen basierende Dead Drops

Ein Angreifer kann einen kleinen verschlüsselten Zeiger in einem beliebigen dauerhaften öffentlichen Append-only-System, adressierbaren Speicher oder Feed nach dem Vorbild eines Transparenzprotokolls ablegen. Das öffentliche Objekt ist robust, doch sein genauer Index beziehungsweise Content-Hash und das Abrufverhalten des Clients werden zu stabilen Identifikatoren.

**Erkennung:** Erfassen Sie vollständige API-/Objektkennungen und Antwort-Hashes; lösen Sie einen Alarm aus, wenn ungewöhnliche Prozesse unveränderliche Objekte abrufen und anschließend Daten dekodieren oder neue Verbindungen aufbauen.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Verzögerte Store-and-Forward-Operationen

Interaktives C2 erzeugt starke zeitliche Korrelationen. Bei einem Store-and-Forward-Design werden verschlüsselte Aufträge gebündelt, und die Ergebnisse werden Minuten oder Stunden später über eine andere Warteschlange oder einen physischen Datentransfer zurückgesendet. Dies geht auf Kosten der Reaktionsfähigkeit und sorgt für eine schwächere Ende-zu-Ende-Zeitkorrelation.

**Erkennung:** Verlängern Sie Korrelationsfenster, modellieren Sie den regelmäßigen Zugriff auf Warteschlangen und untersuchen Sie die Bereitstellung von Dateien auf Endpunkten. Durch die Bündelung verlagert sich das Signal vom Paket-Timing auf das geplante Prozess- und Dateiverhalten; es verschwindet nicht.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Designprüfung: Denken Sie in Beobachtern

Füllen Sie diese Tabelle vor der Bereitstellung und nach der Datenerfassung für jeden Pfad aus:

| Ebene | Sieht die Quelle? | Sieht das Ziel? | Sieht den Inhalt? | Stabile Identifikatoren | Verantwortlicher für Aufbewahrung/Rechtsfragen |
|---|---:|---:|---:|---|---|
| lokales Netzwerk/Mobilfunkanbieter | | | | | |
| Einstiegs-/Zugriffsdienst | | | | | |
| Transitbetreiber | | | | | |
| exit/redirector/CDN | | | | | |
| autoritativer DNS-Server/Registrar | | | | | |
| Ziel | | | | | |
| Konto-/Zahlungsanbieter | | | | | |

Kann ein einzelner gewöhnlicher Anbieter jede Spalte ausfüllen, bietet die Architektur zwar Verschleierung gegenüber dem Ziel, aber keine robuste Trennung. Kann kein interner Verantwortlicher Aktivitäten einem Auftrag zuordnen, ist die Architektur für professionelles Red Teaming ungeeignet.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [MITRE ATT&CK — Infrastruktur beschaffen (T1583), Infrastruktur kompromittieren (T1584) und Proxy (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — Spionageakteure mit China-Bezug nutzen ORB-Netzwerke](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Multi-Hop-Proxy (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Domain-Fronting (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — Fast-Flux-DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Infrastruktur kompromittieren: Domains (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Webdienst: Dead-Drop-Resolver (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Konten einrichten (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Webdienst: Einwegkommunikation (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Mehrstufige Kanäle (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Protokolltunneling (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Traffic-Signalisierung (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Zerschlagung des weltweit größten Residential-Proxy-Netzwerks](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — Die Shadow-Kampagnen: Aufdeckung globaler Spionage](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - Blinder-Tunnel-Kampagne zielt auf irakische Infrastruktur](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: KI erstellte die Overlays. Die Opfer verlieren ihre PINs](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Tricks aus der Vergangenheit, verbreitet über signierte ChatGPT- und Claude-Binärdateien](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
