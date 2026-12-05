# <span class="translation-source-anchor" id="external-recon-methodology"></span>Methodik der externen Aufklärung

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Entdeckung von Assets

Eine kategorisierte Liste weiterer OSINT- und Web-Discovery-Projekte finden Sie unter [Drittanbieter-Tools und Ressourcen](../third-party-tools-and-resources.md#osint).

> Man hat Ihnen also gesagt, dass alles, was zu einem bestimmten Unternehmen gehört, zum Scope zählt, und Sie möchten herausfinden, was dieses Unternehmen tatsächlich besitzt.

Ziel dieser Phase ist es, alle **Unternehmen im Besitz des Hauptunternehmens** und anschließend alle **Assets** dieser Unternehmen zu ermitteln. Dazu werden wir:<sup>[[1]](#references)</sup>

1. Die Übernahmen des Hauptunternehmens ermitteln, um die Unternehmen innerhalb des Scope zu finden.
2. Die ASN jedes Unternehmens ermitteln (falls vorhanden), um die IP-Adressbereiche im Besitz des jeweiligen Unternehmens zu finden.
3. Reverse-Whois-Abfragen verwenden, um nach weiteren Einträgen (Organisationsnamen, Domains usw.) zu suchen, die mit dem ersten Eintrag in Zusammenhang stehen (dies lässt sich rekursiv durchführen).
4. Andere Techniken wie die `org`- und `ssl`-Filter von Shodan verwenden, um nach weiteren Assets zu suchen (der `ssl`-Trick lässt sich rekursiv durchführen).

Den gestaffelten Übergang von aufgelösten Subdomains zum HTTP-Crawling und zur Portsuche finden Sie in der [Pentest-Methodik](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Übernahmen**

Zunächst müssen wir wissen, welche **anderen Unternehmen dem Hauptunternehmen gehören**.\
Eine Möglichkeit ist, [https://www.crunchbase.com/](https://www.crunchbase.com) aufzurufen, nach dem **Hauptunternehmen** zu **suchen** und auf „**Übernahmen**“ zu **klicken**. Dort sehen Sie weitere Unternehmen, die vom Hauptunternehmen übernommen wurden.\
Eine weitere Möglichkeit ist, die **Wikipedia** -Seite des Hauptunternehmens aufzurufen und nach **Übernahmen** zu suchen.\
Bei börsennotierten Unternehmen sollten Sie die **SEC/EDGAR-Unterlagen**, die Seiten zur **Investor-Relations** oder lokale Unternehmensregister (z. B. **Companies House** im Vereinigten Königreich) prüfen.\
Für globale Unternehmensstrukturen und Tochtergesellschaften können Sie **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) und die **GLEIF-LEI** -Datenbank ([https://www.gleif.org/](https://www.gleif.org/)) verwenden.

> Okay, an diesem Punkt sollten Sie alle Unternehmen innerhalb des Scope kennen. Sehen wir uns an, wie Sie ihre Assets finden.

### **ASNs**

Eine autonome Systemnummer (**ASN**) ist eine **eindeutige Nummer** , die einem **autonomen System** (AS) von der **Internet Assigned Numbers Authority (IANA)** zugewiesen wird.\
Ein **AS** besteht aus **Blöcken** von **IP-Adressen** , für die eine klar definierte Richtlinie für den Zugriff auf externe Netzwerke gilt. Sie werden von einer einzelnen Organisation verwaltet, können sich jedoch aus mehreren Betreibern zusammensetzen.

Es ist interessant herauszufinden, ob dem **Unternehmen eine ASN zugewiesen wurde** , um seine **IP-Adressbereiche** zu ermitteln. Es ist sinnvoll, einen **Schwachstellentest** für alle **Hosts** innerhalb des **Scope** durchzuführen und in diesen IP-Adressbereichen nach **Domains** zu suchen.\
Sie können nach Firmennamen, IP-Adresse oder Domain in [https://bgp.he.net/](https://bgp.he.net) oder [https://ipinfo.io/](https://ipinfo.io/) suchen.\
**Je nach Region des Unternehmens können diese Links hilfreich sein, um weitere Daten zu sammeln:** [**AFRINIC**](https://www.afrinic.net) **(Afrika),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Nordamerika),** [**APNIC**](https://www.apnic.net) **(Asien),** [**LACNIC**](https://www.lacnic.net) **(Lateinamerika),** [**RIPE NCC**](https://www.ripe.net) **(Europa). Allerdings erscheinen wahrscheinlich bereits alle** nützlichen Informationen **(IP-Adressbereiche und Whois)** im ersten Link.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Außerdem aggregiert und fasst [**BBOT**](https://github.com/blacklanternsecurity/bbot)**'s** Aufzählung am Ende des Scans automatisch ASNs zusammen.

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

Die IP-Bereiche einer Organisation finden Sie auch mit [ASNLookup](https://asnlookup.com/), das eine kostenlose API-Nutzung mit Einschränkungen bietet.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Nach Schwachstellen suchen**

An diesem Punkt kennen wir **alle Assets im Scope**. Wenn es Ihnen erlaubt ist, können Sie daher einen **Schwachstellenscanner** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) auf allen Hosts ausführen.\
Außerdem können Sie [**Portscans**](../pentesting-network/index.html#discovering-hosts-from-the-outside) durchführen **oder Dienste wie** Shodan, Censys, oder ZoomEye verwenden, **um** offene Ports **zu finden. Je nachdem, was Sie entdecken, sollten Sie** in diesem Buch nachlesen, wie Sie verschiedene möglicherweise laufende Dienste pentesten.\
**Erwähnenswert ist außerdem, dass Sie Listen mit** Standardbenutzernamen **und** Passwörtern **erstellen und versuchen können, Dienste mit** [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) durch Brute-Force-Angriffe zu kompromittieren.

## <span class="translation-source-anchor" id="domains"></span>Domänen

> Wir kennen alle Unternehmen im Scope und ihre Assets. Nun ist es an der Zeit, die Domains im Scope zu finden.

_Bitte beachten Sie, dass Sie mit den im Folgenden vorgeschlagenen Techniken auch Subdomains finden können und diese Informationen nicht unterschätzt werden sollten._

Zunächst sollten Sie nach der/den **Hauptdomain(s)** jedes Unternehmens suchen. Bei _Tesla Inc._ wäre das beispielsweise _tesla.com_.

### **Reverse-DNS**

Nachdem Sie die IP-Adressbereiche der Domains ermittelt haben, können Sie für diese IP-Adressen **Reverse-DNS-Abfragen** durchführen, um weitere zum Scope gehörende Domains zu finden. Verwenden Sie einen DNS-Server des Opfers oder einen bekannten DNS-Server (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Damit dies funktioniert, muss der Administrator PTR manuell aktivieren.\
Für diese Informationen können Sie auch [SecurityTrails](https://securitytrails.com/) verwenden. Für historische DNS-Daten ist allerdings ein kostenpflichtiger Tarif erforderlich.\
Bei großen Bereichen eignen sich Tools wie [**massdns**](https://github.com/blechschmidt/massdns) und [**dnsx**](https://github.com/projectdiscovery/dnsx), um Reverse-Lookups und die Anreicherung der Ergebnisse zu automatisieren.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Reverse-Whois (Schleife)**

In einem **Whois** -Eintrag finden Sie viele interessante **Informationen** , zum Beispiel den **Organisationsnamen**, die **Adresse**, **E-Mail-Adressen**, Telefonnummern ... Noch interessanter ist jedoch, dass du **weitere Assets im Zusammenhang mit dem Unternehmen** finden kannst, wenn du für eines dieser Felder eine **Reverse-Whois-Suche** durchführst (zum Beispiel in anderen Whois-Registern, in denen dieselbe E-Mail-Adresse vorkommt).\
Dafür kannst du Onlinetools wie diese verwenden:

- [https://ip.thc.org/](https://ip.thc.org/) – **Kostenlos** (Web und API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) – **Kostenlos**
- [https://www.reversewhois.io/](https://www.reversewhois.io) – **Kostenlos**
- [https://www.whoxy.com/](https://www.whoxy.com) – **Kostenlose** Weboberfläche; API kostenpflichtig.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) – Kostenpflichtig
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) – Nicht kostenlos (nur **100 kostenlose** Suchanfragen)
- [https://www.domainiq.com/](https://www.domainiq.com) – Nicht kostenlos
- [https://securitytrails.com/](https://securitytrails.com/) – Begrenzter kostenloser API-Zugriff für aktuelle DNS-Daten und Subdomains; historische Daten und Reverse-Lookups erfordern einen kostenpflichtigen Tarif.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) – 500 kostenlose API-Credits bei der Registrierung; danach kostenpflichtig.

Du kannst diese Aufgabe mit [**DomLink** ](https://github.com/vysecurity/DomLink)automatisieren (erfordert einen Whoxy-API-Schlüssel).\
Mit [amass](https://github.com/owasp-amass/amass) kannst du auch einige Reverse-Whois-Suchen automatisieren: `amass intel -d tesla.com -whois`

**Beachte, dass du mit dieser Technik weitere Domainnamen entdecken kannst, sobald du eine neue Domain findest.**

### <span class="translation-source-anchor" id="trackers"></span>**Tracker**

Wenn du auf zwei verschiedenen Seiten dieselbe **ID desselben Trackers** findest, kannst du davon ausgehen, dass **beide Seiten** **vom selben Team verwaltet werden**.\
Wenn du beispielsweise auf mehreren Seiten dieselbe **Google-Analytics-ID** oder dieselbe **AdSense-ID** siehst.

Es gibt einige Seiten und Tools, mit denen du nach diesen und weiteren Trackern suchen kannst:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) – **Kostenpflichtiger** Web- und API-Dienst ([Preise](https://www.stackscan.com/pricing)); derzeit wird kein kostenloser Tarif angeboten. Suche anhand beliebiger bereitgestellter Assets statt nur anhand von Tracker-IDs: einem Skriptpfad, dem Namen eines selbst gehosteten Bundles oder dem Host, von dem ein Asset geladen wird. So erhältst du jede Website, auf der es vorkommt.

Die API gibt den Stack einer einzelnen Domain zurück. Das ist nützlich, um zu bestätigen, dass ein mögliches Asset zum selben Bestand gehört:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Gibt jede erkannte Technologie samt Kategorie zurück. Die Suche anhand von Assets ist derzeit nur im Web verfügbar; die API unterstützt die Suche für einzelne Domains.

### **Favicon**

Wussten Sie, dass wir verwandte Domains und Subdomains unseres Ziels finden können, indem wir nach demselben Favicon-Hash suchen? Genau das macht das von [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) entwickelte Tool [@m4ll0k2](https://twitter.com/m4ll0k2). So verwenden Sie es:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Favihash-Ergebnisse zum Entdecken von Domains mit demselben Favicon-Hash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Einfach gesagt: Mit favihash können wir Domains entdecken, deren Favicon-Hash mit dem unseres Ziels übereinstimmt.

![favihash-Ausgabe zum Entdecken von Domains mit demselben Favicon-Hash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Verwenden Sie einen bekannten Favicon-Hash als Ausgangspunkt für eine Suche in Shodan oder FOFA, um weitere exponierte Instanzen derselben Technologie zu finden.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

So können Sie den **Favicon-Hash berechnen** (MMH3 über die **Base64-kodierten** Favicon-Bytes einer Website):

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

Mit [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`) können Sie Favicon-Hashes auch in großem Umfang ermitteln und anschließend die Suche in Shodan/Censys fortsetzen.

Betrachten Sie Favicon-Fingerprints als Hinweise und überprüfen Sie sie anhand weiterer Signale.<sup>[[3]](#references)[[4]](#references)</sup>

- **Betrachten Sie den Hash als Indikator, nicht als Beweis**: MMH3 ist kompakt; Kollisionen, wiederverwendete Icons und gezielte Täuschungen sind möglich.
- **Untersuchen Sie mehr als nur** `/favicon.ico`: Prüfen Sie Framework-/Build-Pfade, Manifestdateien, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, Inline-Daten-URLs und HTML-Tags wie `<link rel="icon">`.
- **Statische Assets können trotz WAF-/SSO-/IdP-Kontrollen weiterhin erreichbar sein**: Rufen Sie das Icon direkt ab und prüfen Sie `ETag`, `Last-Modified`, Weiterleitungen und Cache-Header.
- **Überprüfen Sie Treffer anhand weiterer Signale**: Vergleichen Sie Titel, HTML-/Body-Hash, Header, TLS-Zertifikatssubjekte/SANs, Produktkomponenten und exponierte Ports.
- **Gruppieren Sie nach HTML-/Body-Hash**: Ein einheitliches Template stärkt den Fingerprint; unterschiedliche Templates deuten auf ein allgemeines oder gemeinsam genutztes Icon hin.
- **Ein Hash, der bei nicht zusammengehörigen Signaturen, Ports und Produkten auftaucht, sollte als möglicher Honeypot oder Platzhalter betrachtet werden.**
- **Vergleichen Sie bei uneindeutigen Zielen eine echte Seite mit einem nicht vorhandenen Pfad** , etwa `/_favicon_probe_<8-hex>`; übereinstimmende Antworten von Hosting- oder Parking-Seiten können das gemeinsame Icon erklären.
- **Beginnen Sie die Triage anhand von Nuclei-Erkennungsregeln oder öffentlichen Datensätzen** , die Favicon-Hashes Produkten und CPEs zuordnen.
- **Beachten Sie die IP-zentrierte Erfassungslücke**: Oberflächen hinter CDNs, über SNI geroutete, anycast- und domain-only erreichbare Dienste fehlen möglicherweise in Datensätzen wie denen von Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Copyright-/eindeutige Zeichenfolge**

Suchen Sie auf den Webseiten nach **Zeichenfolgen, die auf verschiedenen Websites derselben Organisation vorkommen könnten**. Die **Copyright-Zeichenfolge** ist ein gutes Beispiel. Suchen Sie dann bei **Google**, in anderen **Browsern** oder sogar bei **Shodan** nach dieser Zeichenfolge: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Zeitpunkt der Zertifikate**

Häufig gibt es einen Cronjob wie diesen:

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

um alle Zertifikate auf einem Server gleichzeitig zu erneuern. Durch den Abgleich von Zertifikat-Zeitstempeln oder Positionen in Certificate-Transparency-Protokollen lassen sich verwandte Domains erkennen.<sup>[[6]](#references)</sup>

Verwenden Sie auch direkt **Certificate-Transparency** -Protokolle:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>E-Mail-DMARC-Informationen

Sie können eine Website wie [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) oder ein Tool wie [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) verwenden, um **Domains und Subdomains zu finden, die dieselben DMARC-Informationen verwenden**.\
Ein weiterer nützlicher Dienst ist [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Passive Übernahme**

Ein verwaister A-Record kann wieder erreichbar werden, wenn ein Cloud-Anbieter eine IP-Adresse neu zuweist. Die zitierte Recherche zeigt einen opportunistischen Ablauf, bei dem eine Instanz bereitgestellt und ihre Adresse mit passiven DNS-Daten abgeglichen wird. Testen Sie Übernahmeszenarien nur innerhalb des autorisierten Umfangs.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Weitere Möglichkeiten**

Wiederholen Sie die jeweils passenden Suchschritte, sobald Sie eine neue Domain finden: Jedes Ergebnis kann zusätzliche Zertifikatsnamen, passive-DNS-Beziehungen, Favicon-Übereinstimmungen und Organisationskennungen offenlegen, die anhand des ursprünglichen Ausgangspunkts nicht sichtbar waren.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Da Sie den Namen der Organisation kennen, der der IP-Adressbereich gehört, können Sie in Shodan anhand dieser Daten suchen mit: `org:"Tesla, Inc."` Prüfen Sie die gefundenen Hosts auf neue, unerwartete Domains im TLS-Zertifikat.

Sie können auf das **TLS-Zertifikat** der Hauptwebseite zugreifen, den **Organisationsnamen** ermitteln und dann mit dem Filter in den **TLS-Zertifikaten** aller von **Shodan** bekannten Webseiten nach diesem Namen suchen: `ssl:"Tesla Motors"` oder ein Tool wie [**sslsearch**](https://github.com/HarshVaragiya/sslsearch) verwenden.

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)ist ein Tool, das nach **Domains sucht, die mit einer Hauptdomain zusammenhängen** , sowie nach deren **Subdomains** – ziemlich beeindruckend.

**Passive DNS / historisches DNS**

Passive DNS-Daten eignen sich hervorragend, um **alte und vergessene Einträge** zu finden, die noch aufgelöst werden oder übernommen werden können. Sehen Sie sich Folgendes an:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Nach Schwachstellen suchen**

Prüfen Sie, ob eine [Domain übernommen werden kann](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Vielleicht **nutzt ein Unternehmen eine Domain** , hat aber **die Inhaberschaft verloren**. Registrieren Sie sie einfach (sofern sie günstig genug ist) und informieren Sie das Unternehmen.

Wenn Sie eine **Domain mit einer anderen IP-Adresse** finden als denen, die Sie bei der Asset-Ermittlung bereits gefunden haben, sollten Sie einen **grundlegenden Schwachstellenscan** durchführen (mit Nessus oder OpenVAS) und einen [**Portscan**](../pentesting-network/index.html#discovering-hosts-from-the-outside) mit **nmap/masscan/shodan** ausführen. Je nachdem, welche Dienste laufen, finden Sie in **diesem Buch einige Tricks, um sie „anzugreifen“**.\
_Beachten Sie, dass die Domain manchmal auf einer IP-Adresse gehostet wird, die nicht vom Kunden kontrolliert wird und daher nicht zum autorisierten Umfang gehört. Seien Sie vorsichtig._

## Subdomains

> Wir kennen alle Unternehmen im Prüfungsumfang, sämtliche Assets jedes Unternehmens und alle Domains, die mit den Unternehmen zusammenhängen.

Es ist an der Zeit, alle möglichen Subdomains jeder gefundenen Domain zu ermitteln.

> [!TIP]
> Beachten Sie, dass einige der Tools und Techniken zur Ermittlung von Domains auch dabei helfen können, Subdomains zu finden

### **DNS**

Versuchen wir, aus den **DNS** -Einträgen **Subdomains** zu ermitteln. Wir sollten auch einen **Zonentransfer** versuchen (Falls dieser möglich ist, sollten Sie dies melden).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

APIs und Plattformen für Infrastruktur, Reputation, Daten zu Sicherheitsverletzungen und Anreicherung über die Subdomain-Suche hinaus finden Sie im [Katalog der APIs für Aufklärung und Bedrohungsanalysen](reconnaissance-and-threat-intelligence-apis.md).

Am schnellsten erhält man zahlreiche Subdomains durch die Suche in externen Quellen. Die am häufigsten verwendeten **Tools** sind die folgenden (für bessere Ergebnisse sollten Sie die API-Schlüssel konfigurieren):


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

Es gibt **weitere interessante Tools/APIs** , die zwar nicht direkt auf die Suche nach Subdomains spezialisiert sind, aber dennoch dabei helfen können, Subdomains zu finden, zum Beispiel:

- [**IP.THC.ORG**](https://ip.thc.org) kostenlose API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB kostenlose API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) kostenlose API

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau): Ruft für eine angegebene Domain bekannte URLs aus AlienVaults Open Threat Exchange, der Wayback Machine und Common Crawl ab.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Sie durchsuchen das Web nach JS-Dateien und extrahieren daraus Subdomains.

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Censys Subdomain Finder**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) bietet eingeschränkten kostenlosen API-Zugriff auf aktuelle DNS- und Subdomain-Daten; für historische DNS-/IP-Daten ist ein kostenpflichtiger Tarif erforderlich.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Dieses Projekt stellt **alle Subdomains zu Bug-Bounty-Programmen kostenlos** zur Verfügung. Auf diese Daten kannst du auch mit [chaospy](https://github.com/Moaaz-0x/chaospy) zugreifen oder sogar den von diesem Projekt verwendeten Scope abrufen: [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Einen **Vergleich** vieler dieser Tools findest du hier: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### **DNS-Brute-Force**

Versuchen wir, durch Brute-Forcing von DNS-Servern mit möglichen Subdomain-Namen neue **Subdomains** zu finden.

Für diesen Schritt benötigst du einige **gängige Wortlisten mit Subdomains, zum Beispiel**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Außerdem benötigst du IP-Adressen zuverlässiger DNS-Resolver. Um eine Liste vertrauenswürdiger DNS-Resolver zu erstellen, kannst du die Resolver unter [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) herunterladen und mit [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) filtern. Oder du kannst Folgendes verwenden: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Die am häufigsten empfohlenen Tools für DNS-Brute-Force sind:

- [**massdns**](https://github.com/blechschmidt/massdns): Dies war das erste Tool, das effektives DNS-Brute-Force ermöglichte. Es ist sehr schnell, erzeugt jedoch leicht falsch positive Ergebnisse.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Ich glaube, dieses Tool verwendet nur einen Resolver.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) ist ein in Go geschriebener Wrapper für `massdns`, mit dem sich gültige Subdomains per aktivem Brute-Force ermitteln lassen. Außerdem kann es Subdomains unter Berücksichtigung von Wildcards auflösen und unterstützt eine unkomplizierte Ein- und Ausgabe.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Verwendet ebenfalls `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) verwendet asyncio, um Domainnamen asynchron per Brute-Force zu ermitteln.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Zweite DNS-Brute-Force-Runde

Nachdem du mithilfe offener Quellen und durch Brute-Force Subdomains gefunden hast, kannst du daraus Varianten generieren, um noch weitere zu entdecken. Dafür eignen sich mehrere Tools:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen): Erzeugt Permutationen aus den Domains und Subdomains.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Erzeugt Permutationen aus Domains und Subdomains.
  - Die **Wortliste** mit Permutationen von goaltdns findest du [**hier**](https://github.com/subfinder/goaltdns/blob/master/words.txt).

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator): Erzeugt Permutationen aus den Domains und Subdomains. Wenn keine Datei mit Permutationen angegeben ist, verwendet gotator eine eigene.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Neben dem Erzeugen von Subdomain-Permutationen kann das Tool auch versuchen, sie aufzulösen (dafür eignen sich jedoch die zuvor erwähnten Tools besser).
  - Die **Wortliste** mit altdns-Permutationen findest du [**hier**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Ein weiteres Tool zum Erzeugen von Permutationen, Mutationen und Varianten von Subdomains. Das Tool führt für die Ergebnisse Brute-Force-Angriffe aus (DNS-Wildcards werden nicht unterstützt).
  - Die Wortliste mit dmut-Permutationen findest du [**hier**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx): Basierend auf einer Domain **generiert es neue potenzielle Subdomain-Namen** , die den angegebenen Mustern entsprechen, um weitere Subdomains zu entdecken.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Intelligente Generierung von Permutationen

- [**regulator**](https://github.com/cramppet/regulator): Lernt regexartige Muster aus entdeckten Subdomains und generiert Kandidatennamen, die aufgelöst werden können.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf): _subzuf_ ist ein Brute-Force-Fuzzer für Subdomains, der mit einem immens einfachen, aber effektiven, DNS-antwortgesteuerten Algorithmus kombiniert wird. Es nutzt bereitgestellte Eingabedaten, etwa eine eigens zusammengestellte Wortliste oder historische DNS-/TLS-Datensätze, um weitere passende Domainnamen präzise zu generieren und sie anhand der während des DNS-Scans gesammelten Informationen in einer Schleife weiter auszubauen.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Workflow zur Subdomain-Ermittlung**

Beispiel-Workflows von Trickest kombinieren OSINT, DNS-Brute-Force und Permutationsphasen, um Subdomains reproduzierbar aufzuzählen.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / virtuelle Hosts**

Wenn du eine IP-Adresse mit **einer oder mehreren Webseiten** gefunden hast, die zu Subdomains gehören, kannst du versuchen, **weitere Subdomains mit Websites auf dieser IP** zu finden, indem du in **OSINT-Quellen** nach Domains auf einer IP suchst oder **VHost-Domainnamen auf dieser IP per Brute Force ermittelst**.

#### OSINT

Einige **VHosts auf IP-Adressen findest du mit** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **oder anderen APIs**.

**Brute-Force-Angriff**

Wenn du vermutest, dass ein Webserver eine Subdomain verbirgt, kannst du versuchen, sie per Brute Force zu ermitteln:

Bei namensbasierten vHosts fuzzst du den `Host`-Header und verwendest die automatische Kalibrierung von ffuf, um die Standardantwort herauszufiltern.<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> Mit dieser Technik kannst du möglicherweise sogar auf interne oder verborgene Endpunkte zugreifen.

### **CORS-Brute-Force**

Manchmal stößt du auf Seiten, die den Header _**Access-Control-Allow-Origin**_ nur dann zurückgeben, wenn im Header _**Origin**_ eine gültige Domain oder Subdomain angegeben ist. In solchen Fällen kannst du dieses Verhalten ausnutzen, um neue **Subdomains** zu **entdecken**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Bucket-Brute-Force**

Achte bei der Suche nach **Subdomains** darauf, ob sie auf eine Art von **Bucket** **verweisen** , und [**überprüfe in diesem Fall die Berechtigungen**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Da Sie zu diesem Zeitpunkt alle Domains innerhalb des Geltungsbereichs kennen, versuchen Sie, [**mögliche Bucket-Namen per Brute-Force zu ermitteln und die Berechtigungen zu prüfen**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Überwachung**

Sie können mithilfe der von [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)überwachten **Certificate-Transparency** -Logs **überwachen** , ob **neue Subdomains** einer Domain erstellt werden.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Nach Schwachstellen suchen**

Prüfen Sie, ob [**Subdomain-Übernahmen**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover) möglich sind.\
Wenn die **Subdomain** auf einen **S3-Bucket** verweist, [**prüfen Sie die Berechtigungen**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Wenn Sie eine **Subdomain mit einer anderen IP-Adresse** als den bereits bei der Asset-Ermittlung gefundenen entdecken, sollten Sie einen **einfachen Schwachstellenscan** (mit Nessus oder OpenVAS) und einen [**Portscan**](../pentesting-network/index.html#discovering-hosts-from-the-outside) mit **nmap/masscan/shodan** durchführen. Je nachdem, welche Dienste laufen, finden Sie in **diesem Buch einige Tricks, um sie „anzugreifen“**.\
_Beachten Sie, dass die Subdomain manchmal auf einer IP-Adresse gehostet wird, die nicht vom Kunden kontrolliert wird und daher nicht zum Geltungsbereich gehört. Seien Sie vorsichtig._

## <span class="translation-source-anchor" id="ips"></span>IP-Adressen

Bei den ersten Schritten haben Sie möglicherweise **einige IP-Adressbereiche, Domains und Subdomains gefunden**.\
Jetzt ist es an der Zeit, **alle IP-Adressen aus diesen Bereichen** sowie die IP-Adressen der **Domains/Subdomains (DNS-Abfragen)** zusammenzutragen.

Mithilfe der folgenden Dienste können Sie auch **frühere IP-Adressen von Domains und Subdomains** finden. Diese IP-Adressen könnten dem Kunden noch gehören (und Ihnen dabei helfen, [**Cloudflare zu umgehen**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md)).

- [**SecurityTrails**](https://securitytrails.com/) (historische DNS-/IP-Daten erfordern einen kostenpflichtigen Tarif)

Mit dem Tool [**hakip2host**](https://github.com/hakluke/hakip2host) oder einer Online-Rückwärtssuche nach IP-Adressen wie [**NetAPI**](https://netapi.com/lookup-ip/) können Sie auch Domains ermitteln, die auf eine bestimmte IP-Adresse verweisen.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Nach Schwachstellen suchen**

**Führen Sie einen Portscan für alle IP-Adressen durch, die nicht zu CDNs gehören** (da Sie dort mit hoher Wahrscheinlichkeit nichts Interessantes finden werden). Bei den entdeckten laufenden Diensten können Sie möglicherweise **Schwachstellen finden**.

**Hier finden Sie einen** [**Leitfaden**](../pentesting-network/index.html) **zum Scannen von Hosts.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Webserver aufspüren

> Wir haben alle Unternehmen und ihre Assets gefunden und kennen die IP-Adressbereiche, Domains und Subdomains innerhalb des Geltungsbereichs. Jetzt ist es an der Zeit, nach Webservern zu suchen.

Bei den vorherigen Schritten haben Sie wahrscheinlich bereits eine **Aufklärung der entdeckten IP-Adressen und Domains** durchgeführt und möglicherweise **bereits alle möglichen Webserver gefunden**. Falls nicht, zeigen wir Ihnen nun einige **schnelle Tricks, um Webserver** innerhalb des Geltungsbereichs aufzuspüren.

Bitte beachten Sie, dass dies auf die **Suche nach Webanwendungen ausgerichtet** ist. Daher sollten Sie auch **die Schwachstellen** und **offenen Ports** scannen (**sofern der Scope dies erlaubt** ).

Eine **schnelle Methode** , um **offene Ports** von **Web** -Servern zu entdecken, bei der [**masscan** zum Einsatz kommt, finden Sie hier](../pentesting-network/index.html#http-port-discovery).\
Ein weiteres praktisches Tool zum Auffinden von Webservern ist [**httprobe**](https://github.com/tomnomnom/httprobe), [**fprobe**](https://github.com/theblackturtle/fprobe) und [**httpx**](https://github.com/projectdiscovery/httpx). Sie übergeben einfach eine Liste von Domains, und das Tool versucht, eine Verbindung zu Port 80 (HTTP) und 443 (HTTPS) herzustellen. Zusätzlich können Sie weitere Ports angeben, die getestet werden sollen:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Bildschirmfotos**

Nachdem Sie **alle Webserver** im Scope gefunden haben (unter den **IPs** des Unternehmens sowie allen **Domains** und **Subdomains**), wissen Sie wahrscheinlich **nicht, wo Sie anfangen sollen**. Machen wir es also einfach und erstellen zunächst von allen Bildschirmfotos. Schon ein **Blick** auf die **Hauptseite** kann **seltsame** Endpunkte aufdecken, die eher **anfällig** für **Schwachstellen** sind.

Zur Umsetzung der vorgeschlagenen Idee können Sie [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) oder [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Außerdem können Sie anschließend mit [**eyeballer**](https://github.com/BishopFox/eyeballer) alle **Bildschirmfotos** auswerten lassen, um herauszufinden, **welche wahrscheinlich Schwachstellen enthalten** und welche nicht.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Öffentliche Cloud-Assets

Um potenzielle Cloud-Assets eines Unternehmens zu finden, sollten Sie **mit einer Liste von Schlüsselwörtern beginnen, die das Unternehmen kennzeichnen**. Für ein Krypto-Unternehmen könnten Sie beispielsweise Wörter wie diese verwenden: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Sie benötigen außerdem Wortlisten mit **häufig in Buckets verwendeten Wörtern**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Anschließend sollten Sie aus diesen Wörtern **Permutationen** erzeugen (weitere Informationen finden Sie unter [**DNS-Brute-Force in der zweiten Runde**](#second-dns-bruteforce-round)).

Mit den daraus entstandenen Wortlisten können Sie Tools wie [**cloud_enum**](https://github.com/initstring/cloud_enum), [**CloudScraper**](https://github.com/jordanpotti/CloudScraper), [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **oder** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Denken Sie daran: Bei der Suche nach Cloud-Assets sollten Sie **nach mehr als nur Buckets in AWS suchen**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Nach Schwachstellen suchen**

Wenn du Dinge wie **offene Buckets oder offengelegte Cloud-Funktionen** findest, solltest du **auf sie zugreifen** und prüfen, was sie dir bieten und ob du sie missbrauchen kannst.

## <span class="translation-source-anchor" id="emails"></span>E-Mail-Adressen

Mit den **Domains** und **Subdomains** im Scope hast du im Grunde alles, was du **brauchst, um mit der Suche nach E-Mail-Adressen zu beginnen**. Das sind die **APIs** und **Tools** , die sich für mich bei der Suche nach E-Mail-Adressen eines Unternehmens am besten bewährt haben:

- [**theHarvester**](https://github.com/laramies/theHarvester) – mit APIs
- API von [**https://hunter.io/**](https://hunter.io/) (kostenlose Version)
- API von [**https://app.snov.io/**](https://app.snov.io/) (kostenlose Version)
- API von [**https://minelead.io/**](https://minelead.io/) (kostenlose Version)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Nach Schwachstellen suchen**

E-Mail-Adressen sind später nützlich, um **Web-Logins und Authentifizierungsdienste per Brute-Force anzugreifen** (zum Beispiel SSH). Außerdem werden sie für **Phishing-Angriffe** benötigt. Darüber hinaus liefern dir diese APIs noch mehr **Informationen über die Person** hinter der E-Mail-Adresse, was für die Phishing-Kampagne nützlich ist.

## <span class="translation-source-anchor" id="credential-leaks"></span>Offengelegte Zugangsdaten

Mit den **Domains,** **Subdomains** und **E-Mail-Adressen** kannst du nach Zugangsdaten suchen, die in der Vergangenheit offengelegt wurden und zu diesen E-Mail-Adressen gehören:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Nach Schwachstellen suchen**

Wenn du **gültige offengelegte** Zugangsdaten findest, ist das ein sehr einfacher Erfolg.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Offengelegte Geheimnisse

Offengelegte Zugangsdaten gehen auf Hacks von Unternehmen zurück, bei denen **sensible Informationen offengelegt und verkauft wurden**. Unternehmen können jedoch auch von **anderen Datenlecks** betroffen sein, deren Informationen nicht in diesen Datenbanken zu finden sind:

### GitHub-Leaks

Zugangsdaten und APIs können in den **öffentlichen Repositories** des **Unternehmens** oder der **Nutzer** offengelegt werden, die für dieses GitHub-Unternehmen arbeiten.\
Mit dem **Tool** [**Leakos**](https://github.com/carlospolop/Leakos) kannst du alle **öffentlichen Repositories** einer **Organisation** und ihrer **Entwickler** **herunterladen** und [**gitleaks**](https://github.com/gitleaks/gitleaks) automatisch darüber laufen lassen.

**Leakos** lässt sich auch verwenden, um **gitleaks** über alle **Textinhalte** der angegebenen **URLs** laufen zu lassen, da manchmal auch **Webseiten Geheimnisse enthalten**.

#### GitHub-Dorks

Sieh dir die Seite [GitHub-Dorks und -Leaks](github-leaked-secrets.md) an, um nach möglichen **GitHub-Dorks** in der Organisation zu suchen.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Paste-Leaks

Manchmal veröffentlichen Angreifer oder einfach Mitarbeitende **Unternehmensinhalte auf einer Paste-Seite**. Diese können **sensible Informationen** enthalten oder auch nicht, aber es ist sehr interessant, danach zu suchen.\
Mit dem Tool [**Pastos**](https://github.com/carlospolop/Pastos) kannst du gleichzeitig auf mehr als 80 Paste-Seiten suchen.

### Google-Dorks

Die altbewährten Google-Dorks sind immer nützlich, um **offengelegte Informationen zu finden, die dort nicht sein sollten**. Das einzige Problem ist, dass die [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) mehrere **tausend** mögliche Suchanfragen enthält, die du nicht manuell ausführen kannst. Du kannst dir also deine 10 Favoriten heraussuchen oder ein **Tool wie** [**Gorks**](https://github.com/carlospolop/Gorks) **verwenden, um sie alle auszuführen**.

_Beachte, dass Tools, die versuchen, die gesamte Datenbank über den regulären Google-Browser abzufragen, nie fertig werden, da Google dich sehr schnell blockiert._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Nach Schwachstellen suchen**

Wenn du **gültige geleakte** Zugangsdaten oder API-Token findest, ist das ein sehr einfacher Erfolg.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Schwachstellen in öffentlichem Code

Wenn du feststellst, dass das Unternehmen über **Open-Source-Code** verfügt, kannst du ihn **analysieren** und darin nach **Schwachstellen** suchen.

**Je nach Sprache** kannst du unterschiedliche **Tools** verwenden. Siehe die Liste der [Tools zur Überprüfung von Quellcode](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Es gibt auch kostenlose Dienste, mit denen du **öffentliche Repositories scannen** kannst, zum Beispiel:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Web-Penetrationstestmethodik**](../../network-services-pentesting/pentesting-web/index.html)

Die **meisten Schwachstellen** , die von Bug-Huntern gefunden werden, befinden sich in **Webanwendungen**. Deshalb möchte ich an dieser Stelle über eine **Testmethodik für Webanwendungen** sprechen, und du kannst [**hier weitere Informationen finden**](../../network-services-pentesting/pentesting-web/index.html).

Außerdem möchte ich besonders auf den Abschnitt [**Open-Source-Tools für automatisierte Webscanner**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners) hinweisen, denn auch wenn du nicht erwarten solltest, dass sie besonders kritische Schwachstellen finden, lassen sie sich gut in **Workflows integrieren, um erste Informationen zum Webauftritt zu sammeln.**

## <span class="translation-source-anchor" id="recapitulation"></span>Zusammenfassung

> Glückwunsch! Zu diesem Zeitpunkt hast du bereits **die grundlegende Enumeration vollständig durchgeführt**. Ja, sie ist grundlegend, denn es gibt noch viel mehr, was man enumerieren kann (später sehen wir uns weitere Tricks an).

Du hast also bereits:

1. Alle **Unternehmen** innerhalb des Geltungsbereichs gefunden
2. Alle **Assets** der Unternehmen gefunden (und, falls im Umfang enthalten, einen Schwachstellenscan durchgeführt)
3. Alle **Domains** der Unternehmen gefunden
4. Alle **Subdomains** der Domains gefunden (gibt es mögliche Subdomain-Übernahmen?)
5. Alle **IPs** innerhalb des Umfangs gefunden (von und **nicht von CDNs**).
6. Alle **Webserver** gefunden und von ihnen einen **Screenshot** erstellt (etwas Ungewöhnliches, das einen genaueren Blick wert ist?)
7. Alle **potenziellen Public-Cloud-Assets** des Unternehmens gefunden.
8. **E-Mails**, **geleakte Zugangsdaten** und **geleakte Geheimnisse** , die dir ganz leicht einen **großen Erfolg** bescheren könnten.
9. **Alle gefundenen Websites auf Schwachstellen testen**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Vollständige Tools zur automatisierten Aufklärung**

Es gibt verschiedene Tools, die einen Teil der vorgeschlagenen Maßnahmen für einen vorgegebenen Umfang durchführen.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) – Etwas veraltet und nicht mehr aktualisiert



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Jason Haddix – Die Methodik des Bug Hunters v4.0: Recon-Edition](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Wächter](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Über Favicons: Von Browser-Symbolen zu Angriffsinformationen](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – favicon.ico für Bug-Bountys, OSINT und vieles mehr als Waffe einsetzen](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Domains mithilfe eines Zeitkorrelationsangriffs auf Certificate Transparency aufspüren](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Passive Übernahme: Eine aufwendige Kampagne zur Übernahme von Subdomains aufdecken (und nachbilden)](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: Eine einzigartige Methode zur Ermittlung von Subdomains](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Vollständiger Workflow zur Ermittlung von Subdomains, Teil 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Vollständige Brute-Force-Ermittlung von Subdomains mit einem automatisierten Trickest-Workflow, Teil 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – Screenshot der favihash-Ausgabe](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
