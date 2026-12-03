# <span class="translation-source-anchor" id="external-recon-methodology"></span>Méthodologie de reconnaissance externe

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Découverte des actifs

Pour obtenir une liste classée d’autres projets OSINT et de découverte Web, consultez [Outils et ressources tiers](../third-party-tools-and-resources.md#osint).

> On vous a donc dit que tout ce qui appartient à une entreprise est dans le périmètre, et vous voulez déterminer ce que cette entreprise possède réellement.

L’objectif de cette phase est d’identifier toutes les **entreprises détenues par l’entreprise principale** , puis tous les **actifs** de ces entreprises. Pour ce faire, nous allons :<sup>[[1]](#references)</sup>

1. Rechercher les acquisitions de l’entreprise principale, afin d’identifier les entreprises comprises dans le périmètre.
2. Trouver le numéro ASN (le cas échéant) de chaque entreprise, afin d’identifier les plages d’adresses IP détenues par chacune.
3. Utiliser des recherches inversées WHOIS pour trouver d’autres entrées (noms d’organisations, domaines…) associées à la première (cette recherche peut être effectuée récursivement).
4. Utiliser d’autres techniques, comme les filtres `org` et `ssl` de Shodan, pour rechercher d’autres actifs (l’astuce `ssl` peut être utilisée récursivement).

Pour le transfert progressif des sous-domaines résolus vers l’exploration HTTP et la découverte de ports, consultez la [Méthodologie de test d’intrusion](../pentesting-methodology.md#11-modern-recon-pipeline).

### **Acquisitions**

Tout d’abord, nous devons savoir quelles **autres entreprises appartiennent à l’entreprise principale**.\
Une possibilité consiste à consulter [https://www.crunchbase.com/](https://www.crunchbase.com), à **rechercher** l’**entreprise principale**, puis à **cliquer** sur « **acquisitions** ». Vous y verrez d’autres entreprises acquises par l’entreprise principale.\
Autre possibilité : consulter la page **Wikipédia** de l’entreprise principale et rechercher les **acquisitions**.\
Pour les entreprises cotées en bourse, consultez les **déclarations SEC/EDGAR**, les pages des **relations avec les investisseurs** ou les registres des sociétés locaux (par exemple, **Companies House** au Royaume-Uni).\
Pour connaître les structures mondiales des entreprises et leurs filiales, essayez **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) et la base de données **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> D’accord, à ce stade, vous devriez connaître toutes les entreprises comprises dans le périmètre. Voyons comment trouver leurs actifs.

### <span class="translation-source-anchor" id="asns"></span>**ASN**

Un numéro de système autonome (**ASN**) est un **numéro unique** attribué à un **système autonome** (AS) par l’**Internet Assigned Numbers Authority (IANA)**.\
Un **AS** est constitué de **blocs** d’**adresses IP** ayant une politique clairement définie d’accès aux réseaux externes. Il est administré par une seule organisation, mais peut être composé de plusieurs opérateurs.

Il est intéressant de vérifier si l’**entreprise s’est vu attribuer un ASN** afin de trouver ses **plages d’adresses IP.** Il peut être utile d’effectuer un **test de vulnérabilité** sur tous les **hôtes** compris dans le **périmètre** et de **rechercher des domaines** dans ces plages d’adresses IP.\
Vous pouvez effectuer une recherche par nom d’entreprise, adresse IP ou domaine dans [https://bgp.he.net/](https://bgp.he.net) ou [https://ipinfo.io/](https://ipinfo.io/).\
**Selon la région où se trouve l’entreprise, ces liens peuvent être utiles pour recueillir davantage de données :** [**AFRINIC**](https://www.afrinic.net) **(Afrique),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Amérique du Nord),** [**APNIC**](https://www.apnic.net) **(Asie),** [**LACNIC**](https://www.lacnic.net) **(Amérique latine),** [**RIPE NCC**](https://www.ripe.net) **(Europe). Quoi qu’il en soit, toutes les** informations utiles **(plages d’adresses IP et Whois)** figurent déjà probablement dans le premier lien.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

De plus, l’énumération **de** [**BBOT**](https://github.com/blacklanternsecurity/bbot) 
 agrège et récapitule automatiquement les ASN à la fin de l’analyse.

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

Vous pouvez également trouver les plages d’IP d’une organisation à l’aide de [ASNLookup](https://asnlookup.com/), qui propose une API gratuite avec un quota limité.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Recherche de vulnérabilités**

À ce stade, nous connaissons **tous les actifs inclus dans le périmètre** ; si vous y êtes autorisé, vous pouvez donc lancer un **scanner de vulnérabilités** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) sur tous les hôtes.\
Vous pouvez également lancer des [**analyses de ports**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **ou utiliser des services tels que** Shodan, Censys, ou ZoomEye **pour trouver** les ports ouverts ; **selon ce que vous trouvez, vous devriez** consulter ce livre pour savoir comment tester l’intrusion de différents services susceptibles de fonctionner.\
**Il peut également être utile de préparer des listes de noms d’utilisateur** par défaut **et de** mots de passe **et de tenter de** forcer les services avec [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Domaines

> Nous connaissons toutes les entreprises incluses dans le périmètre et leurs actifs ; il est temps de trouver les domaines inclus dans le périmètre.

_Veuillez noter que les techniques proposées ci-dessous peuvent également permettre de trouver des sous-domaines, et que ces informations ne doivent pas être sous-estimées._

Tout d’abord, vous devriez rechercher le ou les **domaines principaux** de chaque entreprise. Par exemple, pour _Tesla Inc._ , il s’agira de _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**DNS inversé**

Après avoir trouvé les plages d’adresses IP des domaines, vous pouvez effectuer des **recherches DNS inversées** sur ces adresses IP pour trouver d’autres domaines dans le périmètre. Utilisez un serveur DNS de la cible ou un serveur DNS connu (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Pour que cela fonctionne, l’administrateur doit activer manuellement le PTR.\
Vous pouvez également utiliser [SecurityTrails](https://securitytrails.com/) pour obtenir ces informations, bien que l’accès aux données DNS historiques nécessite un abonnement payant.\
Pour les plages étendues, des outils comme [**massdns**](https://github.com/blechschmidt/massdns) et [**dnsx**](https://github.com/projectdiscovery/dnsx) sont utiles pour automatiser les recherches inversées et l’enrichissement des données.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Whois inversé (boucle)**

Dans un **whois** , vous pouvez trouver de nombreuses **informations** intéressantes, comme le **nom de l’organisation**, l’**adresse**, les **adresses e-mail**, les numéros de téléphone… Mais ce qui est encore plus intéressant, c’est que vous pouvez trouver **davantage d’actifs liés à l’entreprise** en effectuant des **recherches WHOIS inversées à partir de l’un de ces champs** (par exemple, dans d’autres registres WHOIS où apparaît la même adresse e-mail).\
Vous pouvez utiliser des outils en ligne comme :

- [https://ip.thc.org/](https://ip.thc.org/) - **Gratuit** (Web et API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Gratuit**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Gratuit**
- [https://www.whoxy.com/](https://www.whoxy.com) - Interface Web **gratuite** ; API payante.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Payant
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Non gratuit (seules **100 recherches sont gratuites** )
- [https://www.domainiq.com/](https://www.domainiq.com) - Non gratuit
- [https://securitytrails.com/](https://securitytrails.com/) - Accès limité et gratuit à l’API pour les DNS/sous-domaines actuels ; les recherches historiques et inversées nécessitent un forfait payant.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 500 crédits API gratuits à l’inscription ; payant ensuite.

Vous pouvez automatiser cette tâche avec [**DomLink** ](https://github.com/vysecurity/DomLink)(une clé API Whoxy est requise).\
Vous pouvez également effectuer automatiquement certaines recherches WHOIS inversées avec [amass](https://github.com/owasp-amass/amass) : `amass intel -d tesla.com -whois`

**Notez que vous pouvez utiliser cette technique pour découvrir d’autres noms de domaine chaque fois que vous en trouvez un nouveau.**

### <span class="translation-source-anchor" id="trackers"></span>**Traceurs**

Si vous trouvez le **même identifiant pour le même traceur** sur deux pages différentes, vous pouvez supposer que **les deux pages** sont **gérées par la même équipe**.\
Par exemple, si vous voyez le même **identifiant Google Analytics** ou le même **identifiant AdSense** sur plusieurs pages.

Il existe des pages et des outils qui permettent d’effectuer des recherches à partir de ces traceurs et d’autres éléments :

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - Service Web et API **payant** ([tarifs](https://www.stackscan.com/pricing)) ; aucun forfait gratuit n’est actuellement proposé. Effectuez des recherches croisées à partir de n’importe quelle ressource diffusée, et pas seulement des identifiants de traceur : chemin d’un script, nom d’un bundle auto-hébergé ou hôte depuis lequel une ressource est chargée, pour retrouver tous les sites qui l’utilisent.

L’API renvoie les technologies utilisées par un domaine donné, ce qui permet de vérifier qu’une ressource candidate appartient au même ensemble :

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Renvoie chaque technologie détectée avec sa catégorie. La recherche croisée à partir des ressources est actuellement réservée au Web ; l’API permet les recherches par domaine.

### **Favicon**

Saviez-vous que nous pouvons trouver des domaines et sous-domaines liés à notre cible en recherchant des icônes de favicon ayant le même hachage ? C’est exactement ce que fait l’outil [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py), créé par [@m4ll0k2](https://twitter.com/m4ll0k2). Voici comment l’utiliser :

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Résultats de Favihash utilisés pour découvrir des domaines partageant le même hachage de favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

En bref, favihash nous permet de découvrir des domaines dont l’icône favicon a le même hachage que celle de notre cible.

![Sortie de favihash utilisée pour découvrir des domaines ayant le même hachage de favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Utilisez un hachage de favicon connu comme pivot dans Shodan ou FOFA pour trouver d’autres instances exposées de la même technologie.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Voici comment **calculer le hachage du favicon** d’un site web (MMH3 calculé sur les octets du favicon **encodés en base64** ) :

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

Vous pouvez également récupérer des hachages de favicon à grande échelle avec [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`), puis effectuer une recherche pivot dans Shodan/Censys.

Considérez les empreintes de favicon comme des pistes et validez-les à l’aide de signaux contextuels.<sup>[[3]](#references)[[4]](#references)</sup>

- **Considérez le hachage comme un indicateur, pas comme une preuve** : MMH3 est compact ; des collisions, la réutilisation d’icônes et l’usurpation délibérée sont possibles.
- **Ne vous limitez pas à** `/favicon.ico` : inspectez les chemins des frameworks et des builds, les fichiers manifest, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, les URL de données intégrées et les balises HTML `<link rel="icon">`.
- **Les ressources statiques peuvent rester accessibles malgré les contrôles WAF/SSO/IdP** : demandez directement l’icône et examinez `ETag`, `Last-Modified`, les redirections et les en-têtes de cache.
- **Validez les correspondances à l’aide de signaux contextuels** : comparez le titre, le hachage HTML/du corps, les en-têtes, les sujets/SAN des certificats TLS, les composants du produit et les ports exposés.
- **Regroupez par hachage HTML/du corps** : un modèle cohérent renforce l’empreinte ; des modèles différents suggèrent une icône générique ou partagée.
- **Considérez un hachage présent dans des signatures, ports et produits sans lien entre eux comme un leurre potentiel ou une valeur par défaut.**
- **Pour les cibles ambiguës, comparez une page réelle à un chemin inexistant** , par exemple `/_favicon_probe_<8-hex>` ; des réponses identiques provenant de l’hébergement ou d’une page de parking peuvent expliquer l’icône partagée.
- **Commencez le triage à l’aide des règles de détection de Nuclei ou de jeux de données publics** qui associent les hachages de favicon à des produits et à des CPE.
- **N’oubliez pas la lacune de couverture centrée sur les adresses IP** : les surfaces desservies par un CDN, routées par SNI, anycast et accessibles uniquement par nom de domaine peuvent être absentes des jeux de données de type Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Copyright / chaîne unique**

Recherchez dans les pages web des **chaînes susceptibles d’être partagées par différents sites d’une même organisation**. La **chaîne de copyright** peut en être un bon exemple. Recherchez ensuite cette chaîne dans **Google**, dans d’autres **navigateurs** ou même dans **Shodan** : `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Heure des certificats**

Il est courant d’avoir une tâche cron telle que

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

pour renouveler tous les certificats d’un serveur en même temps. La corrélation des horodatages des certificats ou de leur position dans les journaux de transparence des certificats peut révéler des domaines liés.<sup>[[6]](#references)</sup>

Utilisez également directement les journaux de **transparence des certificats** :

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Informations DMARC du courrier électronique

Vous pouvez utiliser un site Web comme [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) ou un outil comme [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) pour trouver les **domaines et sous-domaines partageant les mêmes informations DMARC**.\
Un autre service utile est [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Prise de contrôle passive**

Un enregistrement A abandonné peut devenir accessible lorsqu’un fournisseur de cloud réattribue une adresse IP. La recherche citée présente un processus opportuniste qui provisionne une instance et corrèle son adresse avec des données DNS passives ; ne testez des scénarios de prise de contrôle que dans le périmètre autorisé.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Autres méthodes**

Répétez les pivots de découverte pertinents chaque fois que vous trouvez un nouveau domaine : chaque résultat peut révéler des noms de certificats supplémentaires, des relations DNS passives, des correspondances de favicon et des identifiants d’organisation qui n’étaient pas visibles à partir de la cible initiale.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Comme vous connaissez déjà le nom de l’organisation qui possède l’espace d’adresses IP, vous pouvez effectuer une recherche dans Shodan à l’aide de ces données : `org:"Tesla, Inc."` Vérifiez si les hôtes trouvés révèlent de nouveaux domaines inattendus dans le certificat TLS.

Vous pourriez accéder au **certificat TLS** de la page Web principale, obtenir le **nom de l’organisation** , puis rechercher ce nom dans les **certificats TLS** de toutes les pages Web connues de **Shodan** avec le filtre : `ssl:"Tesla Motors"` ou utiliser un outil comme [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)est un outil qui recherche les **domaines associés** à un domaine principal et leurs **sous-domaines** , c’est assez remarquable.

**DNS passif / DNS historique**

Les données DNS passives sont très utiles pour trouver d’**anciens enregistrements oubliés** qui se résolvent encore ou qui peuvent être récupérés. Consultez :

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Recherche de vulnérabilités**

Vérifiez s’il existe une [prise de contrôle de domaine](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Il se peut qu’une entreprise **utilise un domaine** sans en **être propriétaire**. Il suffit de l’enregistrer (si son prix est suffisamment bas) et d’en informer l’entreprise.

Si vous trouvez un **domaine dont l’adresse IP est différente** de celles déjà découvertes lors de l’inventaire des actifs, vous devriez effectuer une **analyse de vulnérabilités de base** (avec Nessus ou OpenVAS) et un [**scan de ports**](../pentesting-network/index.html#discovering-hosts-from-the-outside) avec **nmap/masscan/shodan**. Selon les services en cours d’exécution, vous trouverez dans **ce livre quelques astuces pour les « attaquer »**.\
_Notez que parfois, le domaine est hébergé sur une adresse IP qui n’est pas contrôlée par le client et ne fait donc pas partie du périmètre. Soyez prudent._

## <span class="translation-source-anchor" id="subdomains"></span>Sous-domaines

> Nous connaissons toutes les entreprises incluses dans le périmètre, tous les actifs de chaque entreprise et tous les domaines associés à ces entreprises.

Il est temps de trouver tous les sous-domaines possibles de chaque domaine découvert.

> [!TIP]
> Notez que certains outils et techniques permettant de trouver des domaines peuvent également aider à trouver des sous-domaines

### **DNS**

Essayons d’obtenir des **sous-domaines** à partir des enregistrements **DNS** . Essayons également un **transfert de zone** (si la zone est vulnérable, vous devez le signaler).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Pour les API et les plateformes couvrant l’infrastructure, la réputation, les données de fuites et l’enrichissement au-delà de la découverte de sous-domaines, consultez le [catalogue des API de reconnaissance et de renseignement sur les menaces](reconnaissance-and-threat-intelligence-apis.md).

Le moyen le plus rapide d’obtenir un grand nombre de sous-domaines consiste à effectuer des recherches dans des sources externes. Les **outils** les plus utilisés sont les suivants (pour obtenir de meilleurs résultats, configurez les clés API) :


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

Il existe **d’autres outils/API intéressants** qui, même s’ils ne sont pas directement spécialisés dans la recherche de sous-domaines, peuvent s’avérer utiles, par exemple :

- [**IP.THC.ORG**](https://ip.thc.org), API gratuite

```bash
curl https://ip.thc.org/tesla.com
```

- [**API gratuite AnubisDB**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io), API gratuite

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

- [**gau**](https://github.com/lc/gau) **:** récupère les URL connues d’un domaine donné depuis AlienVault Open Threat Exchange, la Wayback Machine et Common Crawl.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper) : ils parcourent le Web à la recherche de fichiers JS et en extraient les sous-domaines.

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

- [**outil de recherche de sous-domaines de Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) propose un accès gratuit limité à l’API pour les données DNS et de sous-domaines actuelles ; les données DNS/IP historiques nécessitent un abonnement payant.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Ce projet propose **gratuitement tous les sous-domaines liés aux programmes de primes aux bogues**. Vous pouvez également accéder à ces données avec [chaospy](https://github.com/Moaaz-0x/chaospy), ou même consulter le périmètre utilisé par ce projet [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Vous trouverez ici une **comparaison** de nombreux outils de ce type : [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Force brute DNS**

Essayons de trouver de nouveaux **sous-domaines** en effectuant une force brute sur les serveurs DNS à l’aide de noms de sous-domaines possibles.

Pour cette opération, vous aurez besoin de quelques **listes de mots de sous-domaines courants, comme** :

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Ainsi que des adresses IP de bons résolveurs DNS. Pour générer une liste de résolveurs DNS fiables, vous pouvez télécharger les résolveurs depuis [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) et utiliser [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) pour les filtrer. Vous pouvez aussi utiliser : [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Les outils les plus recommandés pour la force brute DNS sont :

- [**massdns**](https://github.com/blechschmidt/massdns) : c’était le premier outil à effectuer une force brute DNS efficace. Il est très rapide, mais sujet aux faux positifs.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster) : je crois que celui-ci n’utilise qu’un seul résolveur.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) est un wrapper autour de `massdns`, écrit en Go, qui permet d’énumérer les sous-domaines valides par force brute active, ainsi que de résoudre les sous-domaines en gérant les jokers et en facilitant la prise en charge des entrées et sorties.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns) : il utilise également `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) utilise asyncio pour effectuer une force brute asynchrone sur les noms de domaine.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Deuxième phase de force brute DNS

Après avoir trouvé des sous-domaines à l’aide de sources ouvertes et de la force brute, vous pouvez générer des variantes des sous-domaines trouvés afin d’en découvrir davantage. Plusieurs outils sont utiles à cette fin :

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen) **:** génère des permutations à partir des domaines et sous-domaines fournis.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns) : génère des permutations à partir des domaines et sous-domaines fournis.
  - Vous trouverez [**ici**](https://github.com/subfinder/goaltdns/blob/master/words.txt) la **liste de mots** des permutations de goaltdns.

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator) **:** À partir des domaines et sous-domaines, génère des permutations. Si aucun fichier de permutations n’est indiqué, gotator utilisera le sien.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns) : En plus de générer des permutations de sous-domaines, cet outil peut aussi essayer de les résoudre (mais il vaut mieux utiliser les outils précédents mentionnés).
  - Vous pouvez obtenir une **liste de mots** de permutations pour altdns [**ici**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut) : Un autre outil pour effectuer des permutations, des mutations et des altérations de sous-domaines. Cet outil teste les résultats par force brute (il ne prend pas en charge les jokers DNS).
  - Vous pouvez obtenir une liste de mots de permutations pour dmut [**ici**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx) **:** À partir d’un domaine, il **génère de nouveaux noms de sous-domaines potentiels** selon les modèles indiqués afin d’essayer d’en découvrir davantage.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Génération intelligente de permutations

- [**regulator**](https://github.com/cramppet/regulator) : Apprend des modèles de type regex à partir des sous-domaines découverts et génère des noms candidats à résoudre.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf) **:** _subzuf_ est un outil de fuzzing de sous-domaines par force brute, associé à un algorithme d’une simplicité remarquable, mais efficace, guidé par les réponses DNS. Il utilise un ensemble de données fourni en entrée, comme une liste de mots adaptée ou des enregistrements DNS/TLS historiques, pour générer avec précision d’autres noms de domaine correspondants et les développer encore davantage en boucle, à partir des informations recueillies lors de l’analyse DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Flux de travail de découverte de sous-domaines**

Les exemples de flux de travail Trickest combinent OSINT, force brute DNS et étapes de permutation pour effectuer une énumération reproductible des sous-domaines.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / hôtes virtuels**

Si vous avez trouvé une adresse IP contenant **une ou plusieurs pages web** appartenant à des sous-domaines, vous pouvez essayer de **trouver d’autres sous-domaines hébergés sur cette IP** en recherchant des domaines associés à une IP dans des **sources OSINT** ou en **testant par force brute les noms de domaines VHost sur cette IP**.

#### OSINT

Vous pouvez trouver des **VHosts sur des adresses IP avec** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **ou d’autres API**.

**Force brute**

Si vous pensez qu’un sous-domaine est masqué sur un serveur web, vous pouvez essayer de le découvrir par force brute :

Pour les hôtes virtuels basés sur le nom, faites varier l’en-tête `Host` et utilisez l’auto-étalonnage de ffuf pour filtrer la réponse par défaut.<sup>[[2]](#references)</sup>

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
> Avec cette technique, vous pourriez même accéder à des points de terminaison internes ou masqués.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Force brute CORS**

Parfois, vous trouverez des pages qui ne renvoient l’en-tête _**Access-Control-Allow-Origin**_ que lorsqu’un domaine ou sous-domaine valide est défini dans l’en-tête _**Origin**_ . Dans ces situations, vous pouvez exploiter ce comportement pour **découvrir** de nouveaux **sous-domaines**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Force brute des buckets**

Lors de la recherche de **sous-domaines** , vérifiez s’ils **pointent** vers un **bucket** quelconque, et, le cas échéant, [**vérifiez les autorisations**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
De plus, à ce stade, puisque vous connaîtrez tous les domaines inclus dans le périmètre, essayez de [**deviner par force brute les noms de buckets possibles et d’en vérifier les autorisations**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Surveillance**

Vous pouvez **surveiller** la création de **nouveaux sous-domaines** d’un domaine en suivant les journaux de **Certificate Transparency** avec [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Recherche de vulnérabilités**

Recherchez d’éventuelles [**prises de contrôle de sous-domaines**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Si le **sous-domaine** pointe vers un **bucket S3**, [**vérifiez les autorisations**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Si vous trouvez un **sous-domaine dont l’adresse IP est différente** de celles déjà découvertes lors de l’inventaire des actifs, vous devriez effectuer une **analyse de vulnérabilités de base** (avec Nessus ou OpenVAS) ainsi qu’un [**scan de ports**](../pentesting-network/index.html#discovering-hosts-from-the-outside) avec **nmap/masscan/shodan**. Selon les services en cours d’exécution, vous trouverez dans **ce livre quelques astuces pour les « attaquer »**.\
_Notez que le sous-domaine est parfois hébergé sur une adresse IP qui n’est pas contrôlée par le client et ne fait donc pas partie du périmètre. Soyez prudent._

## <span class="translation-source-anchor" id="ips"></span>Adresses IP

Lors des premières étapes, vous avez peut-être **trouvé des plages d’adresses IP, des domaines et des sous-domaines**.\
Il est temps de **recenser toutes les adresses IP de ces plages** , ainsi que celles des **domaines/sous-domaines (requêtes DNS).**

À l’aide de services comme ceux ci-dessous, vous pouvez également trouver **les anciennes adresses IP utilisées par les domaines et sous-domaines**. Ces adresses IP appartiennent peut-être encore au client (et peuvent vous permettre de trouver des [**moyens de contourner Cloudflare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md)).

- [**SecurityTrails**](https://securitytrails.com/) (les données historiques DNS/IP nécessitent un forfait payant)

Vous pouvez également rechercher les domaines qui pointent vers une adresse IP donnée à l’aide de l’outil [**hakip2host**](https://github.com/hakluke/hakip2host) ou d’un service de recherche inversée d’adresses IP en ligne comme [**NetAPI**](https://netapi.com/lookup-ip/).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Recherche de vulnérabilités**

**Scannez les ports de toutes les adresses IP qui n’appartiennent pas à des CDN** (car vous n’y trouverez très probablement rien d’intéressant). Les services détectés en cours d’exécution pourraient **présenter des vulnérabilités**.

**Trouvez un** [**guide**](../pentesting-network/index.html) **expliquant comment scanner des hôtes.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Recherche de serveurs Web

> Nous avons identifié toutes les entreprises et leurs actifs, et nous connaissons les plages d’adresses IP, les domaines et les sous-domaines inclus dans le périmètre. Il est temps de rechercher les serveurs Web.

Lors des étapes précédentes, vous avez probablement déjà effectué une **reconnaissance des adresses IP et des domaines découverts** ; vous avez donc peut-être **déjà trouvé tous les serveurs Web possibles**. Toutefois, si ce n’est pas le cas, nous allons voir quelques **astuces rapides pour rechercher des serveurs Web** dans le périmètre.

Veuillez noter que cette recherche sera **orientée vers la découverte d’applications web** ; vous devez donc également **rechercher les vulnérabilités** et effectuer un **scan des ports** (**si le périmètre l’autorise** ).

Une **méthode rapide** pour découvrir les **ports ouverts** associés aux serveurs **web** avec [**masscan** est présentée ici](../pentesting-network/index.html#http-port-discovery).\
Un autre outil pratique pour rechercher des serveurs web est [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) et [**httpx**](https://github.com/projectdiscovery/httpx). Il suffit de lui transmettre une liste de domaines ; il essaiera de se connecter aux ports 80 (http) et 443 (https). Vous pouvez également lui demander d’essayer d’autres ports :

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Captures d’écran**

Maintenant que vous avez découvert **tous les serveurs web** présents dans le périmètre (parmi les **adresses IP** de l’entreprise et tous ses **domaines** et **sous-domaines**), vous ne savez probablement **pas par où commencer**. Alors, faisons simple et commençons par prendre des captures d’écran de tous ces serveurs. En **jetant simplement un œil** à la **page principale** , vous pouvez repérer des points de terminaison **étranges** qui sont plus **susceptibles** d’être **vulnérables**.

Pour mettre en œuvre cette idée, vous pouvez utiliser [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) ou [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Vous pouvez également utiliser [**eyeballer**](https://github.com/BishopFox/eyeballer) pour analyser toutes les **captures d’écran** et déterminer **lesquelles sont susceptibles de présenter des vulnérabilités**.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Ressources du cloud public

Pour trouver des ressources cloud potentiellement associées à une entreprise, vous devriez **commencer par dresser une liste de mots-clés permettant de l’identifier**. Par exemple, pour une entreprise de cryptomonnaie, vous pourriez utiliser des mots tels que : `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Vous aurez également besoin de listes de mots contenant des **termes couramment utilisés dans les buckets** :

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Ensuite, avec ces mots, vous devriez générer des **permutations** (consultez la section [**Deuxième passe de brute force DNS**](#second-dns-bruteforce-round) pour plus d’informations).

Avec les listes de mots obtenues, vous pouvez utiliser des outils tels que [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **ou** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

N’oubliez pas que, lors de la recherche de ressources cloud, vous devez **chercher ailleurs que dans les seuls buckets AWS**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Recherche de vulnérabilités**

Si vous trouvez des éléments tels que des **buckets ouverts ou des fonctions cloud exposées** , vous devriez **y accéder** et essayer de voir ce qu’ils proposent et si vous pouvez en abuser.

## <span class="translation-source-anchor" id="emails"></span>E-mails

Avec les **domaines** et les **sous-domaines** inclus dans le périmètre, vous avez essentiellement tout ce dont vous **avez besoin pour commencer à rechercher des e-mails**. Voici les **API** et les **outils** qui m’ont été les plus utiles pour trouver les e-mails d’une entreprise :

- [**theHarvester**](https://github.com/laramies/theHarvester) - avec des API
- API de [**https://hunter.io/**](https://hunter.io/) (version gratuite)
- API de [**https://app.snov.io/**](https://app.snov.io/) (version gratuite)
- API de [**https://minelead.io/**](https://minelead.io/) (version gratuite)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Recherche de vulnérabilités**

Les e-mails seront utiles plus tard pour **forcer les identifiants de connexion aux sites web et aux services d’authentification** (comme SSH). Ils sont également nécessaires pour les **campagnes d’hameçonnage**. De plus, ces API vous fourniront encore davantage **d’informations sur la personne** associée à l’adresse e-mail, ce qui est utile pour la campagne d’hameçonnage.

## <span class="translation-source-anchor" id="credential-leaks"></span>Fuites d’identifiants

Avec les **domaines,** les **sous-domaines** et les **e-mails** , vous pouvez commencer à rechercher d’anciens identifiants divulgués associés à ces adresses e-mail :

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Recherche de vulnérabilités**

Si vous trouvez des identifiants **valides ayant été divulgués** , c’est une victoire facile.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Fuites de secrets

Les fuites d’identifiants sont liées aux piratages d’entreprises lors desquels des **informations sensibles ont été divulguées et vendues**. Toutefois, les entreprises peuvent être touchées par **d’autres fuites** dont les informations ne figurent pas dans ces bases de données :

### <span class="translation-source-anchor" id="github-leaks"></span>Fuites sur GitHub

Des identifiants et des API peuvent avoir été divulgués dans les **dépôts publics** de l’**entreprise** ou des **utilisateurs** qui travaillent dans cette entreprise sur GitHub.\
Vous pouvez utiliser l’**outil** [**Leakos**](https://github.com/carlospolop/Leakos) pour **télécharger** tous les **dépôts publics** d’une **organisation** et de ses **développeurs** , puis exécuter [**gitleaks**](https://github.com/gitleaks/gitleaks) automatiquement sur ces dépôts.

**Leakos** peut également servir à exécuter **gitleaks** sur tout le **texte** fourni par les **URL transmises** , car les **pages web contiennent parfois aussi des secrets**.

#### <span class="translation-source-anchor" id="github-dorks"></span>Dorks GitHub

Consultez la [page consacrée aux dorks et aux fuites GitHub](github-leaked-secrets.md) pour trouver d’éventuels **dorks GitHub** à rechercher dans l’organisation.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Fuites dans les pastebins

Parfois, des attaquants ou simplement des employés **publient du contenu de l’entreprise sur un site de partage de texte**. Celui-ci peut contenir ou non des **informations sensibles**, mais il est très intéressant de faire des recherches à ce sujet.\
Vous pouvez utiliser l’outil [**Pastos**](https://github.com/carlospolop/Pastos) pour effectuer des recherches simultanément sur plus de 80 sites de partage de texte.

### <span class="translation-source-anchor" id="google-dorks"></span>Requêtes Google avancées

Les vieux Google Dorks, toujours aussi efficaces, sont utiles pour trouver des **informations exposées qui ne devraient pas l’être**. Le seul problème, c’est que la [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) contient plusieurs **milliers** de requêtes possibles que vous ne pouvez pas exécuter manuellement. Vous pouvez donc choisir vos 10 préférées ou utiliser un **outil comme** [**Gorks**](https://github.com/carlospolop/Gorks) **pour les exécuter toutes**.

_Notez que les outils qui tentent d’interroger toute la base de données à l’aide du navigateur Google classique ne finiront jamais, car Google vous bloquera très rapidement._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Recherche de vulnérabilités**

Si vous trouvez des identifiants ou des jetons d’API **valides et divulgués** , c’est une victoire facile.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Vulnérabilités dans le code public

Si vous avez découvert que l’entreprise dispose de **code open source** , vous pouvez l’**analyser** et y rechercher des **vulnérabilités** .

**Selon le langage** , vous pouvez utiliser différents **outils** ; consultez la liste des [outils d’audit de code source](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Il existe également des services gratuits qui vous permettent d’**analyser les dépôts publics**, tels que :

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Méthodologie de test d’intrusion web**](../../network-services-pentesting/pentesting-web/index.html)

La **majorité des vulnérabilités** découvertes par les chasseurs de bogues se trouvent dans les **applications web**. À ce stade, j’aimerais donc parler d’une **méthodologie de test des applications web**, et vous pouvez [**trouver ces informations ici**](../../network-services-pentesting/pentesting-web/index.html).

Je tiens également à mentionner la section [**Outils open source d’analyse automatisée des applications web**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), car, même s’il ne faut pas s’attendre à ce qu’ils détectent des vulnérabilités très sensibles, ils sont pratiques à intégrer dans des **flux de travail permettant de recueillir quelques informations initiales sur le web.**

## <span class="translation-source-anchor" id="recapitulation"></span>Récapitulation

> Félicitations! À ce stade, vous avez déjà effectué **toute l’énumération de base**. Oui, c’est basique, car on peut faire beaucoup plus d’énumération (nous verrons d’autres astuces plus tard).

Vous avez donc déjà :

1. Trouvé toutes les **entreprises** dans le périmètre
2. Trouver tous les **actifs** appartenant aux entreprises (et effectuer une analyse des vulnérabilités si cela entre dans le périmètre)
3. Trouver tous les **domaines** appartenant aux entreprises
4. Trouver tous les **sous-domaines** des domaines (y a-t-il une prise de contrôle possible d’un sous-domaine ?)
5. Trouver toutes les **adresses IP** (provenant de **CDN ou non**) comprises dans le périmètre.
6. Trouver tous les **serveurs web** et en prendre une **capture d’écran** (y a-t-il quelque chose d’étrange qui mérite d’être examiné de plus près ?)
7. Trouver tous les **actifs potentiels dans le cloud public** appartenant à l’entreprise.
8. **Adresses e-mail**, **fuites d’identifiants** et **fuites de secrets** susceptibles de vous apporter une **grande victoire très facilement**.
9. **Tester l’intrusion de tous les sites web trouvés**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Outils automatisés de reconnaissance complète**

Il existe plusieurs outils qui exécutent une partie des actions proposées sur un périmètre donné.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Un peu ancien et plus mis à jour



## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Jason Haddix – La méthodologie du chasseur de bugs v4.0 : édition reconnaissance](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB : Guardian](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – À propos des favicons : des icônes de navigateur à la veille sur la surface d’attaque](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Exploiter favicon.ico pour les programmes de bug bounty, l’OSINT et bien plus encore](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Découvrir des domaines grâce à une attaque par corrélation temporelle sur la transparence des certificats](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Prise de contrôle passive : révéler (et reproduire) une campagne coûteuse de prise de contrôle de sous-domaines](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator : une méthode unique d’énumération de sous-domaines](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Flux de travail complet de découverte de sous-domaines, partie 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Découverte complète de sous-domaines par force brute à l’aide du flux de travail automatisé Trickest, partie 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – Capture d’écran du résultat de favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
