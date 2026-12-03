# <span class="translation-source-anchor" id="external-recon-methodology"></span>Metodologia di ricognizione esterna

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Scoperta degli asset

Per un elenco categorizzato di altri progetti OSINT e di individuazione sul web, consulta [Strumenti e risorse di terze parti](../third-party-tools-and-resources.md#osint).

> Ti hanno detto che tutto ciò che appartiene a una determinata azienda rientra nell'ambito e vuoi scoprire cosa possiede effettivamente questa azienda.

L'obiettivo di questa fase è ottenere tutte le **aziende possedute dalla società principale** e poi tutti gli **asset** di queste aziende. Per farlo, procederemo così:<sup>[[1]](#references)</sup>

1. Individuare le acquisizioni della società principale: questo ci permetterà di identificare le aziende incluse nell'ambito.
2. Individuare l'ASN (se presente) di ciascuna azienda: in questo modo otterremo gli intervalli IP posseduti da ciascuna.
3. Usare ricerche WHOIS inverse per cercare altre voci (nomi di organizzazioni, domini...) correlate alla prima; è possibile ripetere questa operazione ricorsivamente.
4. Usare altre tecniche, come i filtri `org` e `ssl` di Shodan, per cercare altri asset (il trucco di `ssl` può essere applicato ricorsivamente).

Per il passaggio graduale dai sottodomini risolti alla scansione HTTP e all'individuazione delle porte, consulta la [Metodologia di penetration testing](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Acquisizioni**

Per prima cosa, dobbiamo sapere quali **altre aziende sono possedute dalla società principale**.\
Un'opzione è visitare [https://www.crunchbase.com/](https://www.crunchbase.com), **cercare** la **società principale** e **fare clic** su «**acquisizioni**». Lì vedrai le altre aziende acquisite dalla società principale.\
Un'altra opzione è visitare la pagina **Wikipedia** della società principale e cercare **acquisizioni**.\
Per le società quotate, consulta i **documenti SEC/EDGAR**, le pagine dedicate alle **relazioni con gli investitori** o i registri delle imprese locali (ad esempio **Companies House** nel Regno Unito).\
Per consultare gli alberi societari globali e le filiali, prova **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) e il database **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> Bene, a questo punto dovresti conoscere tutte le aziende incluse nell'ambito. Vediamo come trovare i loro asset.

### <span class="translation-source-anchor" id="asns"></span>**ASN**

Un numero di sistema autonomo (**ASN**) è un **numero univoco** assegnato a un **sistema autonomo** (AS) dalla **Internet Assigned Numbers Authority (IANA)**.\
Un **AS** è costituito da **blocchi** di **indirizzi IP** che hanno una politica chiaramente definita per l'accesso alle reti esterne e sono amministrati da un'unica organizzazione, ma possono essere composti da diversi operatori.

È utile verificare se alla **società è stato assegnato un ASN** per individuare i suoi **intervalli IP** . È consigliabile eseguire un **test di vulnerabilità** su tutti gli **host** inclusi nell'ambito e **ambito** e **cercare domini** all'interno di questi IP.\
Puoi cercare per nome dell’azienda, IP o dominio in [https://bgp.he.net/](https://bgp.he.net) o [https://ipinfo.io/](https://ipinfo.io/).\
**A seconda dell’area geografica dell’azienda, questi link potrebbero essere utili per raccogliere altri dati:** [**AFRINIC**](https://www.afrinic.net) **(Africa),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Nord America),** [**APNIC**](https://www.apnic.net) **(Asia),** [**LACNIC**](https://www.lacnic.net) **(America Latina),** [**RIPE NCC**](https://www.ripe.net) **(Europa). In ogni caso, probabilmente tutte le** informazioni utili **(intervalli IP e Whois)** sono già presenti nel primo link.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Inoltre, l’enumerazione **di** [**BBOT**](https://github.com/blacklanternsecurity/bbot) 
  aggrega e riepiloga automaticamente gli ASN al termine della scansione.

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

Puoi anche trovare gli intervalli IP di un’organizzazione usando [ASNLookup](https://asnlookup.com/), che offre un livello API gratuito con funzionalità limitate.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Ricerca delle vulnerabilità**

A questo punto conosciamo **tutti gli asset inclusi nell’ambito**, quindi, se hai l’autorizzazione, puoi avviare uno **scanner di vulnerabilità** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) su tutti gli host.\
Inoltre, puoi avviare alcune [**scansioni delle porte**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **oppure usare servizi come** Shodan, Censys, o ZoomEye **per individuare** le porte aperte; **in base a ciò che trovi, dovresti** consultare questo libro per sapere come eseguire test di penetrazione sui vari servizi che potrebbero essere in esecuzione.\
**Inoltre, vale la pena ricordare che puoi anche preparare alcuni elenchi di** nomi utente predefiniti **e** password **e provare a** forzare i servizi con [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Domini

> Conosciamo tutte le aziende incluse nell’ambito e i relativi asset; è il momento di individuare i domini inclusi nell’ambito.

_Nota che con le tecniche descritte di seguito puoi trovare anche sottodomini e che queste informazioni non vanno sottovalutate._

Per prima cosa, dovresti cercare il **dominio principale** di ciascuna azienda. Per esempio, per _Tesla Inc._ sarà _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**DNS inverso**

Dopo aver individuato gli intervalli IP dei domini, puoi eseguire **ricerche DNS inverse** su quegli IP per trovare altri domini nell’ambito dell’analisi. Usa un server DNS della vittima o un server DNS noto (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Perché funzioni, l’amministratore deve abilitare manualmente il record PTR.\
Puoi anche usare [SecurityTrails](https://securitytrails.com/) per ottenere queste informazioni, anche se i dati DNS storici richiedono un piano a pagamento.\
Per gli intervalli di grandi dimensioni, strumenti come [**massdns**](https://github.com/blechschmidt/massdns) e [**dnsx**](https://github.com/projectdiscovery/dnsx) sono utili per automatizzare le ricerche inverse e arricchire i dati.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Whois inverso (iterativo)**

In un **whois** puoi trovare molte **informazioni** interessanti, come il **nome dell’organizzazione**, l’**indirizzo**, gli **indirizzi email**, i numeri di telefono... Ma ciò che è ancora più interessante è che puoi trovare **altri asset collegati all’azienda** eseguendo **ricerche WHOIS inverse usando uno qualsiasi di quei campi** (ad esempio altri registri WHOIS in cui compare la stessa email).\
Puoi usare strumenti online come:

- [https://ip.thc.org/](https://ip.thc.org/) - **Gratuito** (Web e API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Gratuito**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Gratuito**
- [https://www.whoxy.com/](https://www.whoxy.com) - Interfaccia web **gratuita** ; API a pagamento.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - A pagamento
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Non gratuito (solo **100 ricerche gratuite** )
- [https://www.domainiq.com/](https://www.domainiq.com) - Non gratuito
- [https://securitytrails.com/](https://securitytrails.com/) - Accesso API gratuito limitato per DNS e sottodomini attuali; le ricerche storiche e inverse richiedono un piano a pagamento.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 500 crediti API gratuiti al momento dell’iscrizione; poi a pagamento.

Puoi automatizzare questa attività usando [**DomLink** ](https://github.com/vysecurity/DomLink)(è richiesta una chiave API di Whoxy).\
Puoi anche eseguire alcune ricerche WHOIS inverse automatiche con [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Nota che puoi usare questa tecnica per scoprire altri nomi di dominio ogni volta che ne trovi uno nuovo.**

### <span class="translation-source-anchor" id="trackers"></span>**Tracker**

Se trovi lo **stesso ID dello stesso tracker** in 2 pagine diverse, puoi supporre che **entrambe le pagine** siano **gestite dallo stesso team**.\
Ad esempio, se vedi lo stesso **ID di Google Analytics** o lo stesso **ID di AdSense** su diverse pagine.

Esistono alcune pagine e strumenti che permettono di cercare usando questi tracker e altro ancora:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - Servizio web e API **a pagamento** ([prezzi](https://www.stackscan.com/pricing)); al momento non è pubblicizzato alcun piano gratuito. Usa come punto di partenza qualsiasi risorsa fornita, non solo gli ID dei tracker: un percorso di script, il nome di un bundle ospitato internamente o l’host da cui viene caricata una risorsa; il servizio restituisce tutti i siti che la includono

L’API restituisce lo stack di un singolo dominio, utile per confermare che una risorsa candidata appartenga allo stesso insieme di domini:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Restituisce ogni tecnologia rilevata insieme alla relativa categoria. La ricerca a partire dalle risorse è attualmente disponibile solo sul web; l’API consente la ricerca per singolo dominio.

### **Favicon**

Lo sapevi che possiamo trovare domini e sottodomini correlati al nostro obiettivo cercando lo stesso hash dell’icona favicon? È proprio ciò che fa lo strumento [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) creato da [@m4ll0k2](https://twitter.com/m4ll0k2). Ecco come usarlo:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Risultati di Favihash usati per individuare domini che condividono un hash favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

In poche parole, favihash ci consente di individuare i domini che hanno lo stesso hash dell’icona favicon del nostro obiettivo.

![Output di favihash usato per individuare domini con lo stesso hash favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Usa un hash favicon noto come punto di pivot in Shodan o FOFA per trovare altre istanze esposte della stessa tecnologia.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Ecco come puoi **calcolare l’hash della favicon** di un sito web (MMH3 sui byte della favicon **codificati in base64** ):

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

Puoi anche ottenere hash favicon su larga scala con [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`) e poi usare i risultati come punto di pivot in Shodan/Censys.

Considera le impronte favicon come indizi e convalidale con i segnali circostanti.<sup>[[3]](#references)[[4]](#references)</sup>

- **Considera l’hash un indicatore, non una prova**: MMH3 è compatto; sono possibili collisioni, riutilizzo delle icone e falsificazioni intenzionali.
- **Esamina anche altri percorsi oltre a** `/favicon.ico`: controlla i percorsi di framework/build, i file manifest, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, gli URL di dati inline e i tag HTML `<link rel="icon">`.
- **Le risorse statiche potrebbero restare raggiungibili anche dietro i controlli WAF/SSO/IdP**: richiedi direttamente l’icona e controlla `ETag`, `Last-Modified`, i reindirizzamenti e le intestazioni della cache.
- **Convalida le corrispondenze con i segnali circostanti**: confronta il titolo, l’hash dell’HTML/corpo, le intestazioni, i soggetti/SAN dei certificati TLS, i componenti dei prodotti e le porte esposte.
- **Raggruppa in base all’hash dell’HTML/corpo**: un modello coerente rafforza l’impronta; modelli diversi suggeriscono un’icona generica o condivisa.
- **Considera un hash presente in firme, porte e prodotti non correlati come un possibile honeypot o segnaposto.**
- **Per gli obiettivi ambigui, confronta una pagina reale con un percorso inesistente** come `/_favicon_probe_<8-hex>`; risposte identiche di hosting o di parcheggio del dominio potrebbero spiegare l’icona condivisa.
- **Avvia l’analisi iniziale con le regole di rilevamento di Nuclei o con dataset pubblici** che associano gli hash favicon a prodotti e CPE.
- **Ricorda la lacuna nella copertura incentrata sugli IP**: le superfici dietro CDN, instradate tramite SNI, anycast e accessibili solo tramite dominio potrebbero non essere presenti nei dataset simili a Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Copyright / stringa univoca**

Cerca nelle pagine web **stringhe che potrebbero essere condivise da diversi siti web della stessa organizzazione**. La **stringa di copyright** può essere un buon esempio. Poi cerca quella stringa su **Google**, in altri **browser** o persino su **Shodan**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Orario dei certificati**

È comune avere un processo cron simile a questo:

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

per rinnovare contemporaneamente tutti i certificati di un server. Correlare le date e gli orari dei certificati o le posizioni nei registri di trasparenza dei certificati può rivelare domini correlati.<sup>[[6]](#references)</sup>

Usa anche direttamente i registri di **trasparenza dei certificati** :

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Informazioni DMARC della posta

Puoi usare un sito web come [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) o uno strumento come [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) per trovare **domini e sottodomini che condividono le stesse informazioni DMARC**.\
Un altro servizio utile è [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Acquisizione passiva**

Un record A abbandonato può diventare raggiungibile quando un provider cloud riassegna un indirizzo IP. La ricerca citata illustra un flusso di lavoro opportunistico che crea un'istanza e correla il suo indirizzo con i dati DNS passivi; verifica gli scenari di acquisizione solo nell'ambito autorizzato.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Altri metodi**

Ripeti le procedure di ricerca pertinenti ogni volta che trovi un nuovo dominio: ogni risultato può rivelare altri nomi nei certificati, relazioni DNS passive, corrispondenze di favicon e identificativi dell'organizzazione che non erano visibili partendo dal dominio iniziale.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Conosci già il nome dell'organizzazione proprietaria dello spazio IP. Puoi cercare su Shodan usando questi dati: `org:"Tesla, Inc."` Controlla se tra gli host trovati ci sono nuovi domini inattesi nel certificato TLS.

Puoi consultare il **certificato TLS** della pagina web principale, ottenere il **nome dell'organizzazione** e poi cercare quel nome all'interno dei **certificati TLS** di tutte le pagine web note a **Shodan** usando il filtro: `ssl:"Tesla Motors"` oppure usare uno strumento come [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)è uno strumento che cerca **domini correlati** a un dominio principale e i relativi **sottodomini** : davvero notevole.

**DNS passivo / DNS storico**

I dati DNS passivi sono ottimi per trovare **record vecchi e dimenticati** che continuano a risolvere o che possono essere acquisiti. Dai un'occhiata a:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Ricerca delle vulnerabilità**

Verifica la presenza di eventuali [acquisizioni di domini](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). È possibile che un'azienda **utilizzi un dominio** ma ne abbia **perso la proprietà**. Registralo (se il costo è abbastanza basso) e avvisa l'azienda.

Se trovi un **dominio con un indirizzo IP diverso** da quelli già individuati durante la ricognizione degli asset, dovresti eseguire una **scansione di base delle vulnerabilità** (con Nessus o OpenVAS) e alcune [**scansioni delle porte**](../pentesting-network/index.html#discovering-hosts-from-the-outside) con **nmap/masscan/shodan**. A seconda dei servizi in esecuzione, in **questo libro puoi trovare alcuni trucchi per "attaccarli"**.\
_Nota che a volte il dominio è ospitato su un indirizzo IP non controllato dal cliente, quindi non rientra nell'ambito autorizzato: fai attenzione._

## <span class="translation-source-anchor" id="subdomains"></span>Sottodomini

> Conosciamo tutte le aziende incluse nell'ambito autorizzato, tutti gli asset di ciascuna azienda e tutti i domini a esse correlati.

È il momento di trovare tutti i possibili sottodomini di ogni dominio individuato.

> [!TIP]
> Nota che alcuni strumenti e tecniche usati per trovare i domini possono essere utili anche per individuare i sottodomini

### **DNS**

Proviamo a ottenere **sottodomini** dai record **DNS** . Dovremmo anche tentare un **trasferimento di zona** (se la zona è vulnerabile, segnalalo).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Per API e piattaforme che coprono infrastrutture, reputazione, registri di violazioni e arricchimento dei dati oltre all'individuazione dei sottodomini, consulta il [catalogo di API per ricognizione e threat intelligence](reconnaissance-and-threat-intelligence-apis.md).

Il modo più rapido per ottenere molti sottodomini è cercarli in fonti esterne. Gli **strumenti** più usati sono i seguenti (per risultati migliori, configura le chiavi API):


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

Ci sono **altri strumenti/API interessanti** che, anche se non sono specializzati direttamente nella ricerca di sottodomini, possono essere utili per trovarli, ad esempio:

- [**IP.THC.ORG**](https://ip.thc.org), API gratuita

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB, API gratuita**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io), API gratuita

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

- [**gau**](https://github.com/lc/gau)**:** recupera gli URL noti da AlienVault Open Threat Exchange, Wayback Machine e Common Crawl per un dominio qualsiasi.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **e** [**subscraper**](https://github.com/Cillian-Collins/subscraper): analizzano il web alla ricerca di file JS e ne estraggono i sottodomini.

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

- [**Strumento di ricerca dei sottodomini Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) offre un accesso API gratuito limitato ai dati DNS e ai sottodomini attuali; per i dati DNS/IP storici è necessario un piano a pagamento.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Questo progetto offre **gratuitamente tutti i sottodomini relativi ai programmi di bug bounty**. Puoi accedere a questi dati anche usando [chaospy](https://github.com/Moaaz-0x/chaospy) o persino consultare l'ambito utilizzato da questo progetto [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Qui puoi trovare un **confronto** tra molti di questi strumenti: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Forza bruta DNS**

Proviamo a trovare nuovi **sottodomini** effettuando la forza bruta sui server DNS con possibili nomi di sottodominio.

Per questa operazione ti serviranno alcune **liste di parole con sottodomini comuni, come**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

E anche gli IP di buoni resolver DNS. Per generare un elenco di resolver DNS affidabili, puoi scaricare i resolver da [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) e usare [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) per filtrarli. Oppure puoi usare: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Gli strumenti più consigliati per la forza bruta DNS sono:

- [**massdns**](https://github.com/blechschmidt/massdns): è stato il primo strumento a eseguire efficacemente la forza bruta DNS. È molto veloce, ma tende a generare falsi positivi.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): credo che questo utilizzi un solo resolver.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) è un wrapper per `massdns`, scritto in Go, che consente di enumerare i sottodomini validi tramite forza bruta attiva e di risolvere i sottodomini gestendo i wildcard, con un supporto semplice per input e output.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): utilizza anch'esso `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) usa asyncio per eseguire la forza bruta sui nomi di dominio in modo asincrono.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Secondo round di forza bruta DNS

Dopo aver trovato sottodomini tramite fonti aperte e forza bruta, puoi generare varianti dei sottodomini trovati per provare a individuarne altri. A questo scopo sono utili diversi strumenti:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** genera permutazioni a partire dai domini e dai sottodomini.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): genera permutazioni a partire dai domini e dai sottodomini.
  - Puoi trovare [**qui**](https://github.com/subfinder/goaltdns/blob/master/words.txt) la **lista di parole** delle permutazioni di goaltdns.

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Dati i domini e i sottodomini, genera permutazioni. Se non viene indicato un file di permutazioni, gotator ne utilizzerà uno proprio.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Oltre a generare permutazioni di sottodomini, può anche provare a risolverli (ma è meglio usare gli strumenti precedenti menzionati nei commenti).
  - Puoi scaricare **qui** la [**wordlist**](https://github.com/infosec-au/altdns/blob/master/words.txt) di permutazioni di altdns.

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Un altro strumento per eseguire permutazioni, mutazioni e modifiche dei sottodomini. Questo strumento forza il risultato (non supporta i wildcard DNS).
  - Puoi scaricare [**qui**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt) la wordlist di permutazioni di dmut.

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** A partire da un dominio, **genera nuovi potenziali nomi di sottodominio** in base a modelli specificati, per tentare di scoprirne altri.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Generazione intelligente di permutazioni

- [**regulator**](https://github.com/cramppet/regulator): Apprende modelli simili a espressioni regolari dai sottodomini individuati e genera nomi candidati da risolvere.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ è un fuzzer per il brute force dei sottodomini, combinato con un algoritmo guidato dalle risposte DNS, incredibilmente semplice ma efficace. Utilizza un insieme di dati di input fornito, come una wordlist personalizzata o record DNS/TLS storici, per sintetizzare con precisione altri nomi di dominio corrispondenti e ampliarli ulteriormente in un ciclo, in base alle informazioni raccolte durante la scansione DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Flusso di lavoro per la scoperta dei sottodomini**

Gli esempi di flussi di lavoro di Trickest combinano OSINT, brute force DNS e fasi di permutazione per enumerare i sottodomini in modo ripetibile.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / host virtuali**

Se hai trovato un indirizzo IP che ospita **una o più pagine web** appartenenti a sottodomini, puoi provare a **trovare altri sottodomini con siti web su quell'IP** , cercando **nelle fonti OSINT** i domini associati a un IP oppure eseguendo il **brute force dei nomi di dominio VHost su quell'IP**.

#### OSINT

Puoi trovare alcuni **VHost associati agli IP usando** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **o altre API**.

**Brute force**

Se sospetti che un sottodominio sia nascosto in un server web, puoi provare a individuarlo con il brute force:

Per i vhost basati sul nome, esegui il fuzzing dell'header `Host` e usa l'autocalibrazione di ffuf per filtrare la risposta predefinita.<sup>[[2]](#references)</sup>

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
> Con questa tecnica potresti riuscire ad accedere persino a endpoint interni o nascosti.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Brute force CORS**

A volte troverai pagine che restituiscono l'header _**Access-Control-Allow-Origin**_ solo quando nell'header _**Origin**_ è impostato un dominio o sottodominio valido. In questi casi, puoi sfruttare questo comportamento per **scoprire** nuovi **sottodomini**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Brute force dei bucket**

Mentre cerchi i **sottodomini** , verifica se **puntano** a qualche tipo di **bucket**, e in tal caso [**controlla le autorizzazioni**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Inoltre, dato che a questo punto conoscerai tutti i domini inclusi nell'ambito, prova a [**indovinare con la forza bruta i possibili nomi dei bucket e a controllarne le autorizzazioni**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Monitoraggio**

Puoi **monitorare** la creazione di **nuovi sottodomini** di un dominio seguendo i log di **Certificate Transparency** tramite [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Ricerca delle vulnerabilità**

Verifica la presenza di possibili [**subdomain takeover**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Se il **sottodominio** punta a un **bucket S3**, [**controlla le autorizzazioni**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Se trovi un **sottodominio con un IP diverso** da quelli già individuati durante la ricognizione degli asset, dovresti eseguire una **scansione di base delle vulnerabilità** (usando Nessus o OpenVAS) e una [**scansione delle porte**](../pentesting-network/index.html#discovering-hosts-from-the-outside) con **nmap/masscan/shodan**. A seconda dei servizi in esecuzione, in **questo libro puoi trovare alcuni trucchi per "attaccarli"**.\
_Nota che talvolta il sottodominio è ospitato su un IP non controllato dal cliente, quindi fuori dall'ambito: fai attenzione._

## <span class="translation-source-anchor" id="ips"></span>IP

Nei passaggi iniziali potresti aver **individuato alcuni intervalli IP, domini e sottodomini**.\
È il momento di **raccogliere tutti gli IP di quegli intervalli** e quelli dei **domini/sottodomini (tramite query DNS).**

Usando servizi come quelli seguenti, puoi anche trovare **IP precedentemente usati da domini e sottodomini**. Questi IP potrebbero essere ancora di proprietà del cliente (e potrebbero consentirti di individuare [**metodi per aggirare CloudFlare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md))

- [**SecurityTrails**](https://securitytrails.com/) (i dati storici DNS/IP richiedono un piano a pagamento)

Puoi anche cercare i domini che puntano a un determinato indirizzo IP usando lo strumento [**hakip2host**](https://github.com/hakluke/hakip2host) oppure un servizio online di ricerca inversa degli IP come [**NetAPI**](https://netapi.com/lookup-ip/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Ricerca delle vulnerabilità**

**Esegui una scansione delle porte su tutti gli IP che non appartengono a CDN** (dato che probabilmente non troverai nulla di interessante). Tra i servizi in esecuzione individuati potresti **riuscire a trovare delle vulnerabilità**.

**Trova una** [**guida**](../pentesting-network/index.html) **su come eseguire la scansione degli host.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Ricerca di server web

> Abbiamo individuato tutte le aziende e i relativi asset, e conosciamo gli intervalli IP, i domini e i sottodomini inclusi nell'ambito. È il momento di cercare i server web.

Nei passaggi precedenti probabilmente hai già eseguito una **ricognizione degli IP e dei domini individuati**, quindi potresti aver **già trovato tutti i possibili server web**. Tuttavia, se non l'hai fatto, vedremo ora alcuni **metodi rapidi per cercare server web** nell'ambito.

Tieni presente che l'attività sarà **orientata alla scoperta di applicazioni web**, quindi dovresti eseguire anche la **ricerca di vulnerabilità** e la **scansione delle porte** (**se consentito** dall'ambito).

Un **metodo rapido** per individuare le **porte aperte** associate ai server **web** usando [**masscan** è descritto qui](../pentesting-network/index.html#http-port-discovery).\
Un altro strumento pratico per cercare server web è [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) e [**httpx**](https://github.com/projectdiscovery/httpx). Basta passargli un elenco di domini e proverà a connettersi alle porte 80 (http) e 443 (https). Inoltre, puoi indicare di provare altre porte:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Screenshot**

Ora che hai individuato **tutti i server web** presenti nell'ambito (tra gli **IP** dell'azienda e tutti i **domini** e **sottodomini**), probabilmente **non sai da dove cominciare**. Quindi, semplifichiamo e iniziamo semplicemente a fare screenshot di tutti. Basta **dare un'occhiata** alla **pagina principale** per trovare endpoint **insoliti** , più **inclini** a essere **vulnerabili**.

Per mettere in pratica l'idea proposta puoi usare [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) oppure [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Inoltre, puoi poi usare [**eyeballer**](https://github.com/BishopFox/eyeballer) per analizzare tutti gli **screenshot** e indicarti **quali probabilmente contengono vulnerabilità** e quali no.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Risorse del cloud pubblico

Per individuare potenziali risorse cloud appartenenti a un'azienda, dovresti **iniziare con un elenco di parole chiave che la identificano**. Per esempio, per un'azienda di criptovalute potresti usare parole come: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Ti serviranno anche liste di parole con **parole comuni usate nei bucket**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Poi, con queste parole dovresti generare **permutazioni** (per maggiori informazioni, consulta [**Second Round DNS Brute-Force**](#second-dns-bruteforce-round)).

Con le liste di parole ottenute puoi usare strumenti come [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **oppure** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Ricorda che, quando cerchi risorse cloud, dovresti c**ercare più che semplici bucket AWS**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Ricerca delle vulnerabilità**

Se trovi elementi come **bucket aperti o funzioni cloud esposte** , dovresti **accedervi** e provare a vedere cosa offrono e se puoi sfruttarli.

## <span class="translation-source-anchor" id="emails"></span>Email

Con i **domini** e i **sottodomini** inclusi nell'ambito, hai praticamente tutto ciò di cui **hai bisogno per iniziare a cercare email**. Queste sono le **API** e gli **strumenti** che per me hanno funzionato meglio per trovare gli indirizzi email di un'azienda:

- [**theHarvester**](https://github.com/laramies/theHarvester) - con API
- API di [**https://hunter.io/**](https://hunter.io/) (versione gratuita)
- API di [**https://app.snov.io/**](https://app.snov.io/) (versione gratuita)
- API di [**https://minelead.io/**](https://minelead.io/) (versione gratuita)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Ricerca delle vulnerabilità**

Le email torneranno utili in seguito per **forzare con attacchi brute-force gli accessi web e i servizi di autenticazione** (come SSH). Servono anche per le **campagne di phishing**. Inoltre, queste API ti forniranno ancora più **informazioni sulla persona** associata all'indirizzo email, utili per la campagna di phishing.

## <span class="translation-source-anchor" id="credential-leaks"></span>Credenziali trapelate

Con i **domini,** i **sottodomini** e le **email** puoi iniziare a cercare credenziali trapelate in passato associate a quegli indirizzi email:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Ricerca delle vulnerabilità**

Se trovi credenziali **valide e trapelate** , è un risultato molto facile da ottenere.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Segreti trapelati

Le fughe di credenziali sono legate agli attacchi alle aziende, in cui **informazioni sensibili sono state divulgate e vendute**. Tuttavia, le aziende potrebbero essere coinvolte in **altre fughe di dati** le cui informazioni non sono presenti in quei database:

### <span class="translation-source-anchor" id="github-leaks"></span>Fughe di dati da GitHub

Credenziali e API potrebbero essere trapelate nei **repository pubblici** dell'**azienda** o degli **utenti** che lavorano presso quell'azienda su GitHub.\
Puoi usare lo **strumento** [**Leakos**](https://github.com/carlospolop/Leakos) per **scaricare** tutti i **repository pubblici** di un'**organizzazione** e dei suoi **sviluppatori** ed eseguire [**gitleaks**](https://github.com/gitleaks/gitleaks) su di essi automaticamente.

**Leakos** può essere usato anche per eseguire **gitleaks** su tutto il **testo** fornito tramite gli **URL passati** allo strumento, perché a volte anche le **pagine web contengono segreti**.

#### <span class="translation-source-anchor" id="github-dorks"></span>Dork di GitHub

Consulta la [pagina sui dork e sulle fughe di dati di GitHub](github-leaked-secrets.md) per trovare potenziali **dork di GitHub** da usare nelle ricerche nell'organizzazione.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Fughe di dati nei paste

A volte gli aggressori, o semplicemente i dipendenti, **pubblicano contenuti aziendali su un sito di paste**. Potrebbero contenere o meno **informazioni sensibili**, ma è molto interessante cercarle.\
Puoi usare lo strumento [**Pastos**](https://github.com/carlospolop/Pastos) per cercare contemporaneamente in più di 80 siti di paste.

### <span class="translation-source-anchor" id="google-dorks"></span>Dork di Google

I vecchi ma intramontabili Google dork sono sempre utili per trovare **informazioni esposte che non dovrebbero essere disponibili**. L'unico problema è che il [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) contiene **migliaia** di query possibili che non puoi eseguire manualmente. Quindi puoi scegliere le tue 10 preferite oppure usare uno **strumento come** [**Gorks**](https://github.com/carlospolop/Gorks) **per eseguirle tutte**.

_Nota che gli strumenti che tentano di eseguire tutte le query del database tramite il normale browser di Google non finiranno mai, perché Google ti bloccherà molto, molto presto._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Ricerca delle vulnerabilità**

Se trovi credenziali o token API **validi e trapelati** , è un risultato facile da ottenere.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Vulnerabilità nel codice pubblico

Se hai scoperto che l'azienda dispone di **codice open source** , puoi **analizzarlo** e cercarvi **vulnerabilità** .

**A seconda del linguaggio** , puoi usare diversi **strumenti** ; consulta l'elenco degli [strumenti per la revisione del codice sorgente](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Esistono anche servizi gratuiti che consentono di **analizzare i repository pubblici**, ad esempio:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Metodologia di pentesting web**](../../network-services-pentesting/pentesting-web/index.html)

La **maggior parte delle vulnerabilità** scoperte dai bug hunter si trova nelle **applicazioni web**, quindi a questo punto vorrei parlare di una **metodologia di test delle applicazioni web**, e puoi [**trovare queste informazioni qui**](../../network-services-pentesting/pentesting-web/index.html).

Vorrei anche fare una menzione speciale alla sezione [**Strumenti open source per scanner web automatizzati**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), poiché, anche se non dovresti aspettarti che trovino vulnerabilità molto sensibili, sono utili da integrare nei **flussi di lavoro per ottenere alcune informazioni iniziali sul web.**

## <span class="translation-source-anchor" id="recapitulation"></span>Riepilogo

> Congratulazioni! A questo punto hai già eseguito **tutta la ricognizione di base**. Sì, è di base perché si possono fare molte altre attività di ricognizione (vedremo altri trucchi più avanti).

A questo punto hai già:

1. Individuato tutte le **aziende** incluse nell'ambito
2. Trovate tutte le **risorse** appartenenti alle aziende (ed eseguite una scansione delle vulnerabilità, se rientra nell'ambito)
3. Trovati tutti i **domini** appartenenti alle aziende
4. Trovati tutti i **sottodomini** dei domini (ci sono sottodomini vulnerabili a takeover?)
5. Trovati tutti gli **IP** (provenienti e **non provenienti da CDN**) inclusi nell'ambito.
6. Trovati tutti i **server web** e ne è stato acquisito uno **screenshot** (c'è qualcosa di strano che merita un'analisi più approfondita?)
7. Trovate tutte le **potenziali risorse di cloud pubblico** appartenenti all'azienda.
8. **Email**, **credenziali trapelate** e **segreti trapelati** che potrebbero garantirvi una **grande vittoria con estrema facilità**.
9. **Test di penetrazione su tutti i siti web trovati**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Strumenti automatici per la ricognizione completa**

Esistono diversi strumenti che eseguono parte delle azioni proposte su un ambito specifico.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Un po' datato e non aggiornato



## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Jason Haddix – La metodologia del cacciatore di bug v4.0: edizione ricognizione](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Custode](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Sulle favicon: dalle icone del browser all'intelligence sulla superficie di attacco](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Come trasformare favicon.ico in un'arma per i bug bounty, OSINT e molto altro](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Scoprire domini tramite un attacco di correlazione temporale alla Certificate Transparency](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Takeover passivo: alla scoperta (e all'emulazione) di una costosa campagna di takeover di sottodomini](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: un metodo unico per enumerare i sottodomini](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Flusso di lavoro completo per la scoperta dei sottodomini, parte 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Ricerca completa dei sottodomini tramite forza bruta con il flusso di lavoro automatizzato di Trickest, parte 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – screenshot dell'output di favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
