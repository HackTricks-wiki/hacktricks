# <span class="translation-source-anchor" id="external-recon-methodology"></span>Eksterne verkenningsmetodologie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Ontdekkings van bates

Vir ’n gekategoriseerde lys van bykomende OSINT- en webontdekkingsprojekte, sien [Derdepartyhulpmiddels en -hulpbronne](../third-party-tools-and-resources.md#osint).

> Daar is vir jou gesê dat alles wat aan ’n maatskappy behoort binne die omvang val, en jy wil uitvind wat hierdie maatskappy eintlik besit.

Die doel van hierdie fase is om al die **maatskappye wat deur die hoofmaatskappy besit word** te identifiseer, en daarna al die **bates** van hierdie maatskappye. Om dit te doen, gaan ons:<sup>[[1]](#references)</sup>

1. Vind die verkrygings van die hoofmaatskappy; dit sal ons die maatskappye binne die omvang oplewer.
2. Vind die ASN (indien enige) van elke maatskappy; dit sal ons die IP-reekse oplewer wat elke maatskappy besit.
3. Gebruik omgekeerde WHOIS-opsoeke om na ander inskrywings (organisasiename, domeine...) te soek wat met die eerste een verband hou (dit kan rekursief gedoen word).
4. Gebruik ander tegnieke soos Shodan se `org`- en `ssl`-filters om na ander bates te soek (die `ssl`-truuk kan rekursief gedoen word).

Vir die gefaseerde oorhandiging van opgeloste subdomeine aan HTTP-deursoeking en poortontdekking, sien die [Penetrasietoetsmetodologie](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Verkrygings**

Eerstens moet ons weet watter **ander maatskappye deur die hoofmaatskappy besit word**.\
Een opsie is om [https://www.crunchbase.com/](https://www.crunchbase.com) te besoek, na die **hoofmaatskappy** te **soek** en op “**verkrygings**” te **klik** . Daar sal jy ander maatskappye sien wat deur die hoofmaatskappy verkry is.\
’n Ander opsie is om die **Wikipedia** -bladsy van die hoofmaatskappy te besoek en na **verkrygings** te soek.\
Gaan vir openbare maatskappye **SEC/EDGAR-indienings**, **beleggersverhoudinge** -bladsye of plaaslike korporatiewe registers na (bv. **Companies House** in die VK).\
Vir wêreldwye korporatiewe strukture en filiale, probeer **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) en die **GLEIF LEI** -databasis ([https://www.gleif.org/](https://www.gleif.org/)).

> Goed, teen hierdie tyd behoort jy al die maatskappye binne die omvang te ken. Kom ons vind uit hoe om hul bates te vind.

### <span class="translation-source-anchor" id="asns"></span>**ASN’e**

’n Outonome stelselnommer (**ASN**) is ’n **unieke nommer** wat deur die **Internet Assigned Numbers Authority (IANA)** aan ’n **outonome stelsel** (AS) toegeken word.\
’n **AS** bestaan uit **blokke** van **IP-adresse** waarvoor ’n duidelik omskrewe beleid vir toegang tot eksterne netwerke geld. Dit word deur ’n enkele organisasie bestuur, maar kan uit verskeie operateurs bestaan.

Dit is nuttig om vas te stel of die **maatskappy ’n ASN toegeken het** , sodat jy sy **IP-reekse** kan vind. Dit sal nuttig wees om ’n **kwesbaarheidstoets** uit te voer teen al die **gashere** binne die **omvang** en **na domeine** binne hierdie IP’s te soek.\
Jy kan volgens maatskappynaam, IP of domein soek in [https://bgp.he.net/](https://bgp.he.net) of [https://ipinfo.io/](https://ipinfo.io/).\
**Afhangend van die streek waarin die maatskappy geleë is, kan hierdie skakels nuttig wees om meer data in te samel:** [**AFRINIC**](https://www.afrinic.net) **(Afrika),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Noord-Amerika),** [**APNIC**](https://www.apnic.net) **(Asië),** [**LACNIC**](https://www.lacnic.net) **(Latyns-Amerika),** [**RIPE NCC**](https://www.ripe.net) **(Europa). In elk geval verskyn waarskynlik al die** nuttige inligting **(IP-reekse en Whois)** reeds in die eerste skakel.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Ook voeg [**BBOT**](https://github.com/blacklanternsecurity/bbot) **se** 
 enumerasie outomaties ASN'e saam en som dit aan die einde van die skandering op.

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

Jy kan ook 'n organisasie se IP-reekse vind met [ASNLookup](https://asnlookup.com/), wat 'n beperkte gratis API-vlak bied.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Soek na kwesbaarhede**

Op hierdie punt ken ons **al die bates binne die omvang**, so as jy toestemming het, kan jy 'n **kwesbaarheidskandeerder** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) op al die gashere laat loop.\
Jy kan ook ’n paar [**poortskanderings**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **of dienste soos** Shodan, Censys, of ZoomEye gebruik **om** oop poorte **te vind. Afhangend van wat jy vind, moet jy** hierdie boek raadpleeg oor hoe om verskeie moontlike dienste wat loop, te pentest.\
**Dit kan ook die moeite werd wees om 'n paar** verstekgebruikersname **en** wagwoord**lyste voor te berei en te probeer om** dienste met [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) brute force aan te val.

## <span class="translation-source-anchor" id="domains"></span>Domeine

> Ons ken al die maatskappye binne die omvang en hul bates; dit is tyd om die domeine binne die omvang te vind.

_Let asseblief daarop dat jy met die voorgestelde tegnieke hieronder ook subdomeine kan vind, en dat hierdie inligting nie onderskat moet word nie._

Eerstens moet jy die **hoofdomein**(e) van elke maatskappy opspoor. Byvoorbeeld, vir _Tesla Inc._ sal dit _tesla.com_ wees.

### <span class="translation-source-anchor" id="reverse-dns"></span>**Omgekeerde DNS**

Nadat jy die IP-reekse van die domeine gevind het, kan jy **omgekeerde DNS-opsoeke** op daardie IP's uitvoer om meer domeine binne die bestek te vind. Gebruik 'n DNS-bediener van die slagoffer of 'n bekende DNS-bediener (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Om dit te laat werk, moet die administrateur PTR handmatig aktiveer.\
Jy kan ook [SecurityTrails](https://securitytrails.com/) vir hierdie inligting gebruik, hoewel historiese DNS-data 'n betaalde plan vereis.\
Vir groot reekse is nutsmiddels soos [**massdns**](https://github.com/blechschmidt/massdns) en [**dnsx**](https://github.com/projectdiscovery/dnsx) nuttig om omgekeerde opsoeke en verryking te outomatiseer.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Omgekeerde Whois (lus)**

In 'n **whois** -opsoek kan jy baie interessante **inligting** vind, soos **organisasienaam**, **adres**, **e-posadresse**, telefoonnommers... Maar wat nog interessanter is, is dat jy **meer bates wat met die maatskappy verband hou** kan vind as jy **omgekeerde WHOIS-opsoeke met enige van daardie velde uitvoer** (byvoorbeeld ander WHOIS-registers waar dieselfde e-posadres voorkom).\
Jy kan aanlyn nutsmiddels soos dié gebruik:

- [https://ip.thc.org/](https://ip.thc.org/) - **Gratis** (web en API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Gratis**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Gratis**
- [https://www.whoxy.com/](https://www.whoxy.com) - **Gratis** webkoppelvlak; betaalde API.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Betaald
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Nie gratis nie (slegs **100 gratis** soektogte)
- [https://www.domainiq.com/](https://www.domainiq.com) - Nie gratis nie
- [https://securitytrails.com/](https://securitytrails.com/) - Beperkte gratis API-toegang vir huidige DNS/subdomeine; historiese en omgekeerde opsoeke vereis ’n betaalde plan.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 500 gratis API-krediete wanneer jy inteken; daarna betaal jy.

Jy kan hierdie taak outomatiseer met [**DomLink** ](https://github.com/vysecurity/DomLink)(vereis ’n whoxy-API-sleutel).\
Jy kan ook ’n mate van outomatiese omgekeerde WHOIS-ontdekking met [amass](https://github.com/owasp-amass/amass) doen: `amass intel -d tesla.com -whois`

**Let daarop dat jy hierdie tegniek kan gebruik om meer domeinname te ontdek elke keer wanneer jy ’n nuwe domein vind.**

### <span class="translation-source-anchor" id="trackers"></span>**Naspoorders**

As jy **dieselfde ID van dieselfde naspoorder** op 2 verskillende bladsye vind, kan jy aanneem dat **albei bladsye** **deur dieselfde span bestuur word**.\
Byvoorbeeld, as jy dieselfde **Google Analytics-ID** of dieselfde **AdSense-ID** op verskeie bladsye sien.

Daar is ’n paar bladsye en nutsmiddels waarmee jy volgens hierdie naspoorders en meer kan soek:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **Betaalde** web- en API-diens ([pryse](https://www.stackscan.com/pricing)); daar word tans geen gratis plan geadverteer nie. Gebruik enige bediende bate as ’n aanknopingspunt, nie net naspoorder-ID’s nie: ’n skrippad, ’n selfgehoste bondelnaam of die gasheer waarvan ’n bate gelaai word, om elke webwerf te vind waarop dit voorkom

Die API gee die tegnologiestapel vir ’n enkele domein terug, wat nuttig is om te bevestig dat ’n kandidaatbate deel van dieselfde geheel is:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Gee elke bespeurde tegnologie saam met sy kategorie terug. Aanknopingspunte op grond van bates is tans slegs op die web beskikbaar; die API dek opsoeke per domein.

### **Favicon**

Het jy geweet dat ons verwante domeine en subdomeine van ons teiken kan vind deur na dieselfde favicon-ikoonhash te soek? Dit is presies wat die [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py)-nutsding, gemaak deur [@m4ll0k2](https://twitter.com/m4ll0k2), doen. Só gebruik jy dit:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Favihash-resultate wat gebruik is om domeine te ontdek wat ’n favicon-hash deel](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Eenvoudig gestel, favihash stel ons in staat om domeine te ontdek wat dieselfde favicon-ikoonhash as ons teiken het.

![favihash-uitset wat gebruik is om domeine met dieselfde favicon-hash te ontdek](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Gebruik ’n bekende favicon-hash as ’n Shodan- of FOFA-draaipunt om ander blootgestelde gevalle van dieselfde tegnologie te vind.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Só kan jy die **favicon-hash bereken** van ’n webwerf (MMH3 oor die **base64-geënkodeerde** favicon-grepe):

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

Jy kan ook favicon-hashes op groot skaal met [**httpx**](https://github.com/projectdiscovery/httpx) verkry (`httpx -l targets.txt -favicon`) en dan as draaipunt in Shodan/Censys gebruik.

Beskou favicon-vingerafdrukke as leidrade en bekragtig dit met omliggende seine.<sup>[[3]](#references)[[4]](#references)</sup>

- **Beskou die hash as ’n aanduiding, nie as bewys nie**: MMH3 is kompak; botsings, hergebruikte ikone en doelbewuste nabootsing is moontlik.
- **Ondersoek meer as net** `/favicon.ico`: ondersoek raamwerk-/boupaadjies, manifeslêers, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, ingebedde data-URL’s en HTML-`<link rel="icon">`-merkers.
- **Statiese bates kan steeds bereikbaar wees agter WAF-/SSO-/IdP-beheermaatreëls**: versoek die ikoon direk en ondersoek `ETag`, `Last-Modified`, herleidings en kasopskrifte.
- **Bevestig passings met omliggende seine**: vergelyk die titel, HTML-/liggaamhash, opskrifte, TLS-sertifikaatonderwerpe/SAN’s, produkkomponente en blootgestelde poorte.
- **Groepeer volgens HTML-/liggaamhash**: ’n konsekwente sjabloon versterk die vingerafdruk; gemengde sjablone dui op ’n generiese of gedeelde ikoon.
- **Beskou ’n hash wat oor onverwante handtekeninge, poorte en produkte voorkom as ’n moontlike heuningpot of plekhouer.**
- **Vergelyk by dubbelsinnige teikens ’n werklike bladsy met ’n niebestaande pad** soos `/_favicon_probe_<8-hex>`; ooreenstemmende gasheer- of domeinparkeerantwoorde kan die gedeelde ikoon verklaar.
- **Begin die triage met Nuclei-opsporingsreëls of openbare datastelle** wat favicon-hashes aan produkte en CPE’s koppel.
- **Onthou die leemte in IP-gesentreerde dekking**: CDN-voorgeplaaste, SNI-gerouteerde, anycast- en slegs-domein-oppervlakke ontbreek moontlik in Shodan-agtige datastelle.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Kopiereg-/unieke string**

Soek binne webblaaie na **stringe wat op verskillende webwerwe in dieselfde organisasie gedeel kan word**. Die **kopieregstring** kan ’n goeie voorbeeld wees. Soek dan na daardie string in **Google**, in ander **blaaiers** of selfs in **Shodan**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**CRT-tyd**

Dit is algemeen om ’n cron-taak soos hierdie te hê:

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

om alle sertifikate op ’n bediener terselfdertyd te hernu. Deur sertifikaattydstempels of posisies in sertifikaatdeursigtigheidslogboeke te korreleer, kan verwante domeine aan die lig kom.<sup>[[6]](#references)</sup>

Gebruik ook **sertifikaatdeursigtigheids** -logboeke direk:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>DMARC-inligting per e-pos

Jy kan ’n webwerf soos [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) of ’n hulpmiddel soos [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) gebruik om **domeine en subdomeine te vind wat dieselfde DMARC-inligting deel**.\
Nog ’n nuttige diens is [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Passiewe oorname**

’n Verlate A-rekord kan bereikbaar word wanneer ’n wolkdiensverskaffer ’n IP-adres hertoewys. Die navorsing waarna verwys word, demonstreer ’n opportunistiese werksvloei wat ’n instansie voorsien en sy adres met passiewe DNS-data korreleer; toets oorname-scenario’s slegs binne die gemagtigde omvang.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Ander maniere**

Herhaal die toepaslike ontdekkingssoektogte elke keer wanneer jy ’n nuwe domein vind: elke resultaat kan bykomende sertifikaatname, passiewe DNS-verhoudings, favicon-ooreenkomste en organisasie-identifiseerders blootlê wat nie vanaf die oorspronklike beginpunt sigbaar was nie.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Aangesien jy reeds weet wat die naam is van die organisasie wat die IP-adresruimte besit, kan jy in Shodan met daardie data soek deur: `org:"Tesla, Inc."` Gaan die gevonde gashere na vir nuwe, onverwagte domeine in die TLS-sertifikaat.

Jy kan toegang kry tot die **TLS-sertifikaat** van die hoofwebblad, die **organisasienaam** verkry en dan na daardie naam soek binne die **TLS-sertifikate** van al die webblaaie wat aan **Shodan** bekend is met die filter: `ssl:"Tesla Motors"` of ’n hulpmiddel soos [**sslsearch**](https://github.com/HarshVaragiya/sslsearch) gebruik.

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)is ’n hulpmiddel wat **domeine verwant** aan ’n hoofdomein en **subdomeine** daarvan opspoor; nogal indrukwekkend.

**Passiewe DNS / Historiese DNS**

Passiewe DNS-data is uitstekend om **ou en vergete rekords** te vind wat steeds resolveer of oorgeneem kan word. Kyk na:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Soek na kwesbaarhede**

Kyk vir ’n moontlike [domeinoorname](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Miskien **gebruik ’n maatskappy ’n domein** maar het hulle **eienaarskap verloor**. Registreer dit net (as dit goedkoop genoeg is) en stel die maatskappy in kennis.

As jy enige **domein met ’n ander IP-adres** vind as dié wat jy reeds tydens die batesontdekking gevind het, moet jy ’n **basiese kwesbaarheidskandering** (met Nessus of OpenVAS) en ’n [**poortskandering**](../pentesting-network/index.html#discovering-hosts-from-the-outside) met **nmap/masscan/shodan** uitvoer. Afhangend van watter dienste loop, kan jy in **hierdie boek truuks vind om hulle te “aanval”**.\
_Let daarop dat die domein soms op ’n IP-adres gehuisves word wat nie deur die kliënt beheer word nie en dus buite die omvang val; wees versigtig._

## <span class="translation-source-anchor" id="subdomains"></span>Subdomeine

> Ons ken al die maatskappye binne die omvang, al die bates van elke maatskappy en al die domeine wat met die maatskappye verband hou.

Dit is tyd om al die moontlike subdomeine van elke gevonde domein te vind.

> [!TIP]
> Let daarop dat sommige van die hulpmiddels en tegnieke om domeine te vind ook kan help om subdomeine te vind

### **DNS**

Kom ons probeer om **subdomeine** uit die **DNS** -rekords te kry. Ons moet ook **soneoordrag** probeer (indien dit kwesbaar is, moet jy dit rapporteer).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Vir API’s en platforms wat infrastruktuur, reputasie, rekordbreuke en verryking buite subdomeinontdekking dek, sien die [Katalogus van verkennings- en bedreigingsintelligensie-API’s](reconnaissance-and-threat-intelligence-apis.md).

Die vinnigste manier om baie subdomeine te kry, is om in eksterne bronne te soek. Die mees gebruikte **hulpmiddels** is die volgende (stel die API-sleutels op vir beter resultate):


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

Daar is **ander interessante hulpmiddels/API’s** wat nuttig kan wees om subdomeine te vind, selfs al is hulle nie direk op die vind van subdomeine toegespits nie, soos:

- [**IP.THC.ORG**](https://ip.thc.org) gratis API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB gratis API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) gratis API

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

- [**gau**](https://github.com/lc/gau)**:** haal bekende URL’s vir enige gegewe domein uit AlienVault se Open Threat Exchange, die Wayback Machine en Common Crawl.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Hulle skraap die web op soek na JS-lêers en onttrek subdomeine daaruit.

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

- [**Censys-subdomeinsoeker**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) bied beperkte gratis API-toegang vir huidige DNS- en subdomeindata; historiese DNS-/IP-data vereis ’n betaalde plan.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Hierdie projek bied **gratis alle subdomeine wat met foutbeloningsprogramme verband hou**. Jy kan ook toegang tot hierdie data kry met [chaospy](https://github.com/Moaaz-0x/chaospy), of selfs toegang kry tot die bestek wat hierdie projek gebruik [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Jy kan **vergelykings** van baie van hierdie nutsgoed hier vind: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS-bruteforseer**

Kom ons probeer om nuwe **subdomeine** te vind deur DNS-bedieners met moontlike subdomeinname te bruteforseer.

Vir hierdie handeling het jy ’n paar **algemene woordelyste met subdomeine nodig, soos**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

En ook IP-adresse van goeie DNS-resolvers. Om ’n lys van betroubare DNS-resolvers te genereer, kan jy die resolvers aflaai vanaf [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) en [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) gebruik om hulle te filter. Of jy kan die volgende gebruik: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Die nutsgoed wat die meeste aanbeveel word vir DNS-bruteforsering is:

- [**massdns**](https://github.com/blechschmidt/massdns): Dit was die eerste nutsding wat doeltreffende DNS-bruteforsering uitgevoer het. Dit is baie vinnig, maar is geneig tot vals positiewe resultate.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Hierdie een gebruik, dink ek, net 1 resolver

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) is ’n omhulsel om `massdns`, geskryf in go, waarmee jy geldige subdomeine kan opspoor deur aktiewe bruteforsering, asook subdomeine kan resolve met hantering van jokertekens en maklike invoer-/uitvoerondersteuning.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Dit gebruik ook `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) gebruik asyncio om domeinname asinchroon te bruteforseer.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Tweede DNS-bruteforseerronde

Nadat jy subdomeine met behulp van oop bronne en bruteforsering gevind het, kan jy variasies van die gevonde subdomeine genereer om nog meer te probeer vind. Verskeie nutsgoed is hiervoor nuttig:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** Genereer permutasies op grond van die domeine en subdomeine.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Genereer permutasies op grond van die domeine en subdomeine.
  - Jy kan die goaltdns-permutasies se **woordelys** [**hier**](https://github.com/subfinder/goaltdns/blob/master/words.txt) kry.

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Genereer permutasies gegewe die domeine en subdomeine. As geen permutasielêer aangedui word nie, sal gotator sy eie een gebruik.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Behalwe dat dit permutasies van subdomeine genereer, kan dit ook probeer om hulle op te los (maar dit is beter om die voorheen genoemde nutsprogramme te gebruik).
  - Jy kan altdns se permutasie-**woordelys** [**hier**](https://github.com/infosec-au/altdns/blob/master/words.txt) kry.

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Nog ’n hulpmiddel om permutasies, mutasies en veranderings van subdomeine uit te voer. Hierdie hulpmiddel sal die resultaat brute-force (dit ondersteun nie DNS-wildcards nie).
  - Jy kan dmut se permutasie-woordelys [**hier**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt) kry.

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** Op grond van ’n domein **genereer dit moontlike nuwe subdomeinname** volgens aangeduide patrone om meer subdomeine te probeer ontdek.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Slim generering van permutasies

- [**regulator**](https://github.com/cramppet/regulator): Leer regex-agtige patrone uit ontdekte subdomeine en genereer kandidaatname om op te los.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ is ’n subdomein-bruteforce-fuzzer wat gekoppel is aan ’n geweldig eenvoudige, maar doeltreffende DNS-reaksiegeleide algoritme. Dit gebruik ’n verskafte stel invoerdata, soos ’n pasgemaakte woordelys of historiese DNS/TLS-rekords, om akkuraat meer ooreenstemmende domeinname saam te stel en dit verder uit te brei in ’n lus, gebaseer op inligting wat tydens die DNS-skandering versamel is.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Werkvloei vir subdomeinontdekking**

Trickest-werkvloeivoorbeelde kombineer OSINT, DNS-bruteforce en permutasiestappe vir herhaalbare subdomein-ensumerasie.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / Virtuele gashere**

As jy ’n IP-adres gevind het wat **een of meer webblaaie** bevat wat aan subdomeine behoort, kan jy probeer om **ander subdomeine met webwerwe op daardie IP te vind** deur in **OSINT-bronne** na domeine op ’n IP te soek, of deur **VHost-domeinname op daardie IP met brute force te toets**.

#### OSINT

Jy kan sommige **VHosts op IP’s vind deur** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **of ander API’s** te gebruik.

**Brute force**

As jy vermoed dat ’n subdomein op ’n webbediener versteek kan wees, kan jy probeer om dit met brute force te ontdek:

Vir naamgebaseerde vhosts, fuzz die `Host`-kopskrif en gebruik ffuf se outokalibrasie om die verstekantwoord uit te filter.<sup>[[2]](#references)</sup>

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
> Met hierdie tegniek kan jy selfs toegang tot interne/versteekte eindpunte kry.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**CORS-bruteforce**

Soms sal jy bladsye teëkom wat slegs die kopskrif _**Access-Control-Allow-Origin**_ teruggee wanneer ’n geldige domein/subdomein in die _**Origin**_ -kopskrif gestel is. In hierdie scenario’s kan jy hierdie gedrag misbruik om nuwe **subdomeine** te **ontdek** .

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Brute force van buckets**

Terwyl jy na **subdomeine** soek, hou dop of dit na enige soort **emmer** **verwys**, en in daardie geval [**gaan die toestemmings na**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Aangesien jy teen hierdie tyd al die domeine binne die bestek sal ken, probeer om [**moontlike emmername met brute force te probeer en die toestemmings na te gaan**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Monitering**

Jy kan **monitor** of **nuwe subdomeine** van ’n domein geskep word deur die **Certificate Transparency** -logboeke te monitor, soos [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)doen.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Soek na kwesbaarhede**

Kyk vir moontlike [**subdomeinoorname**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
As die **subdomein** na ’n **S3-emmer** verwys, [**gaan die toestemmings na**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

As jy enige **subdomein met ’n ander IP-adres** vind as dié wat jy reeds tydens die bate-ontdekking gevind het, moet jy ’n **basiese kwesbaarheidskandering** (met Nessus of OpenVAS) uitvoer en ook ’n [**poortskandering**](../pentesting-network/index.html#discovering-hosts-from-the-outside) met **nmap/masscan/shodan**. Afhangend van watter dienste loop, kan jy in **hierdie boek truuks vind om hulle te “aanval”**.\
_Let daarop dat die subdomein soms op ’n IP-adres gehuisves word wat nie deur die kliënt beheer word nie en dus buite die bestek val; wees versigtig._

## <span class="translation-source-anchor" id="ips"></span>IP-adresse

In die aanvanklike stappe het jy dalk **’n paar IP-adresreekse, domeine en subdomeine gevind**.\
Dis tyd om **al die IP-adresse uit daardie reekse bymekaar te maak** en dit ook vir die **domeine/subdomeine (DNS-navrae)** te doen.

Deur dienste soos die volgende te gebruik, kan jy ook **vorige IP-adresse vind wat deur domeine en subdomeine gebruik is**. Hierdie IP-adresse behoort dalk steeds aan die kliënt (en kan jou dalk help om [**CloudFlare-omseilings**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md) te vind).

- [**SecurityTrails**](https://securitytrails.com/) (historiese DNS-/IP-data vereis ’n betaalde plan)

Jy kan ook met die hulpmiddel [**hakip2host**](https://github.com/hakluke/hakip2host) nagaan watter domeine na ’n spesifieke IP-adres verwys, of ’n aanlyn omgekeerde IP-soektog soos [**NetAPI**](https://netapi.com/lookup-ip/) gebruik.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Soek na kwesbaarhede**

**Skandeer al die IP-adresse wat nie aan CDN’s behoort nie vir poorte** (aangesien jy waarskynlik niks interessants daar sal vind nie). In die dienste wat loop en ontdek is, sal jy dalk **kwesbaarhede kan vind**.

**Vind ’n** [**gids**](../pentesting-network/index.html) **oor hoe om gashere te skandeer.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Soektog na webbedieners

> Ons het al die maatskappye en hul bates gevind, en ons ken die IP-adresreekse, domeine en subdomeine binne die bestek. Dit is tyd om na webbedieners te soek.

In die vorige stappe het jy waarskynlik reeds ’n bietjie **verkenning van die ontdekte IP-adresse en domeine gedoen**, en dalk **alreeds al die moontlike webbedieners gevind**. Indien nie, gaan ons nou ’n paar **vinnige truuks sien om binne die bestek na webbedieners te soek** .

Let asseblief daarop dat dit **gerig sal wees op die ontdekking van webtoepassings**, dus moet jy ook **kwesbaarhede** en **poorte skandeer** (**indien die omvang dit toelaat** ).

’n **vinnige metode** om **oop poorte** op **web** bedieners te ontdek deur [**masscan** te gebruik, kan hier gevind word](../pentesting-network/index.html#http-port-discovery).\
Nog ’n handige hulpmiddel om na webbedieners te soek, is [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) en [**httpx**](https://github.com/projectdiscovery/httpx). Jy hoef net ’n lys domeine deur te gee, en dit sal probeer om aan poort 80 (http) en 443 (https) te koppel. Daarbenewens kan jy aandui dat dit ander poorte moet probeer:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Skermskote**

Noudat jy **al die webbedieners** binne die omvang ontdek het (onder die maatskappy se **IP’s** en al die **domeine** en **subdomeine**), weet jy waarskynlik **nie waar om te begin nie**. Kom ons maak dit dus eenvoudig en begin deur net skermskote van almal te neem. Deur net **'n blik te werp** op die **hoofbladsy** kan jy **vreemde** eindpunte vind wat meer **geneig** is om **kwesbaar** te wees.

Om die voorgestelde idee uit te voer, kan jy [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) of [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Daarna kan jy ook [**eyeballer**](https://github.com/BishopFox/eyeballer) gebruik om deur al die **skermskote** te gaan en aan te dui **wat waarskynlik kwesbaarhede bevat** en wat nie.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Bates in die openbare wolk

Om moontlike wolkbates te vind wat aan ’n maatskappy behoort, moet jy **begin met ’n lys sleutelwoorde wat die maatskappy identifiseer**. Byvoorbeeld, vir ’n kriptomaatskappy kan jy woorde soos die volgende gebruik: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Jy sal ook woordlyste nodig hê met **algemene woorde wat in buckets gebruik word**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Genereer dan **permutasies** met daardie woorde (sien [**DNS-bruteforsering in die tweede rondte**](#second-dns-bruteforce-round) vir meer inligting).

Met die gevolglike woordlyste kan jy hulpmiddels soos [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **of** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Onthou dat wanneer jy na wolkbates soek, jy **na meer as net buckets in AWS moet soek**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Soek na kwesbaarhede**

As jy dinge soos **oop buckets of blootgestelde wolkfunksies** vind, moet jy **toegang daartoe kry** en probeer vasstel wat hulle jou bied en of jy dit kan misbruik.

## <span class="translation-source-anchor" id="emails"></span>E-posse

Met die **domeine** en **subdomeine** binne die omvang het jy basies alles wat jy **nodig het om na e-posadresse te begin soek**. Dit is die **API's** en **nutsmiddels** wat vir my die beste gewerk het om 'n maatskappy se e-posadresse te vind:

- [**theHarvester**](https://github.com/laramies/theHarvester) - met API's
- API van [**https://hunter.io/**](https://hunter.io/) (gratis weergawe)
- API van [**https://app.snov.io/**](https://app.snov.io/) (gratis weergawe)
- API van [**https://minelead.io/**](https://minelead.io/) (gratis weergawe)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Soek na kwesbaarhede**

E-posadresse sal later handig te pas kom om **webaanmeldings en verifikasiedienste met brute force aan te val** (soos SSH). Dit is ook nodig vir **uitvissing**. Boonop gee hierdie API's jou nog meer **inligting oor die persoon** agter die e-posadres, wat nuttig is vir die uitvissingsveldtog.

## <span class="translation-source-anchor" id="credential-leaks"></span>Lekke van aanmeldbewyse

Met die **domeine,** **subdomeine** en **e-posadresse** kan jy begin soek na aanmeldbewyse wat in die verlede uitgelek het en aan daardie e-posadresse behoort:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Soek na kwesbaarhede**

As jy **geldige, uitgelekte** aanmeldbewyse vind, is dit 'n baie maklike oorwinning.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Geheime wat uitlek

Lekke van aanmeldbewyse hou verband met inbrake by maatskappye waar **sensitiewe inligting uitgelek en verkoop is**. Maatskappye kan egter ook deur **ander lekke** geraak word waarvan die inligting nie in daardie databasisse voorkom nie:

### <span class="translation-source-anchor" id="github-leaks"></span>GitHub-lekke

Aanmeldbewyse en API's kan uitlek in die **openbare bewaarplekke** van die **maatskappy** of van die **gebruikers** wat by daardie GitHub-maatskappy werk.\
Jy kan die **nutsmiddel** [**Leakos**](https://github.com/carlospolop/Leakos) gebruik om al die **openbare bewaarplekke** van 'n **organisasie** en sy **ontwikkelaars** af te **laai** en [**gitleaks**](https://github.com/gitleaks/gitleaks) outomaties daarop uit te voer.

**Leakos** kan ook gebruik word om **gitleaks** uit te voer op al die **teks** van die **URL's wat daaraan deurgegee word** , aangesien **webbladsye ook soms geheime bevat**.

#### GitHub-dorks

Besoek die [GitHub-dorks- en lekke-bladsy](github-leaked-secrets.md) vir moontlike **GitHub-dorks** om in die organisasie na te soek.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Paste-lekke

Soms sal aanvallers of bloot werknemers maatskappyinhoud op ’n **plakwerf publiseer**. Dit bevat dalk **sensitiewe inligting** of dalk nie, maar dit is baie interessant om daarna te soek.\
Jy kan die nutsding [**Pastos**](https://github.com/carlospolop/Pastos) gebruik om gelyktydig op meer as 80 plakwerwe te soek.

### <span class="translation-source-anchor" id="google-dorks"></span>Google-soektogte

Ou maar beproefde Google-dorks is altyd nuttig om **blootgestelde inligting te vind wat nie daar behoort te wees nie**. Die enigste probleem is dat die [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) verskeie **duisende** moontlike navrae bevat wat jy nie handmatig kan uitvoer nie. Jy kan dus jou 10 gunstelinge kies, of ’n **nutsding soos** [**Gorks**](https://github.com/carlospolop/Gorks) **gebruik om hulle almal uit te voer**.

_Let daarop dat nutsgoed wat verwag om die hele databasis met die gewone Google-blaaier uit te voer, nooit klaar sal wees nie, aangesien Google jou baie, baie gou sal blokkeer._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Soek na kwesbaarhede**

As jy **geldige uitgelekte** geloofsbriewe of API-tokens vind, is dit ’n baie maklike oorwinning.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Kwesbaarhede in publieke kode

As jy ontdek het dat die maatskappy **oopbronkode** het, kan jy dit **ontleed** en daarin na **kwesbaarhede** soek.

**Afhangend van die taal** is daar verskillende **nutsgoed** wat jy kan gebruik; sien die lys [nutsgoed vir bronkode-oorsig](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Daar is ook gratis dienste waarmee jy publieke bewaarplekke kan **skandeer**, soos:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Metodologie vir webpenetrasietoetsing**](../../network-services-pentesting/pentesting-web/index.html)

Die **meerderheid van die kwesbaarhede** wat foutjagters vind, is in **webtoepassings** geleë, so op hierdie punt wil ek graag praat oor ’n **toetsmetodologie vir webtoepassings**, en jy kan [**hierdie inligting hier vind**](../../network-services-pentesting/pentesting-web/index.html).

Ek wil ook spesiale vermelding maak van die afdeling [**Oopbron-nutsgoed vir outomatiese webskandeerders**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), want, hoewel jy nie moet verwag dat hulle baie sensitiewe kwesbaarhede sal vind nie, is dit handig om hulle in **werkvloeie te gebruik om aanvanklike webinligting te kry.**

## <span class="translation-source-anchor" id="recapitulation"></span>Samevatting

> Baie geluk! Op hierdie punt het jy reeds **al die basiese verkenning** gedoen. Ja, dit is basies, want daar is nog baie meer verkenning wat gedoen kan word (ons sal later nog truuks sien).

Jy het dus reeds:

1. Al die **maatskappye** binne die omvang gevind
2. Al die **bates** gevind wat aan die maatskappye behoort (en voer ’n kwesbaarheidskandering uit indien dit binne die omvang val)
3. Al die **domeine** gevind wat aan die maatskappye behoort
4. Al die **subdomeine** van die domeine gevind (is daar enige subdomeinoorname?)
5. Al die **IP’s** gevind (van en **nie van CDN’s nie**) binne die omvang.
6. Al die **webbedieners** gevind en ’n **skermskoot** daarvan geneem (is daar iets vreemds wat die moeite werd is om van nader te ondersoek?)
7. Al die **moontlike publieke wolkbates** gevind wat aan die maatskappy behoort.
8. **E-posse**, **lekke van aanmeldbewyse** en **lekke van geheime** wat jou **baie maklik ’n groot oorwinning kan besorg**.
9. **Penetrasietoetsing van al die webwerwe wat jy gevind het**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Volledige outomatiese verkenningsnutsmiddels**

Daar is verskeie nutsmiddels beskikbaar wat sommige van die voorgestelde aksies op ’n gegewe omvang kan uitvoer.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - ’n Bietjie verouderd en nie opgedateer nie



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Jason Haddix – Die foutjagter se metodologie v4.0: Verkenningsuitgawe](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Bewaker](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Oor gunstelingikone: Van blaaierikone tot aanvalsvlakinligting](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Wapenmaak van favicon.ico vir foutbelonings, OSINT en dies meer](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Ontdekking van domeine deur ’n tydskorrelasie-aanval op sertifikaatdeursigtigheid](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Passiewe oorname: Onthulling (en nabootsing) van ’n duur subdomeinoornameveldtog](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: ’n Unieke metode vir subdomein-opsomming](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Volledige werkvloei vir subdomeinontdekking, Deel 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Volledige brute-krag-ontdekking van subdomeine met ’n geoutomatiseerde Trickest-werkvloei, Deel 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – skermskoot van favihash-uitvoer](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
