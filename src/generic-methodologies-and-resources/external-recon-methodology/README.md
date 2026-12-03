# <span class="translation-source-anchor" id="metodologija-eksternog-izviđanja"></span><span class="translation-source-anchor" id="external-recon-methodology"></span>Metodologija spoljnog izviđanja

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="otkrivanje-imovine"></span><span class="translation-source-anchor" id="assets-discoveries"></span>Otkrivanje sredstava

Kategorizovan spisak dodatnih OSINT projekata i projekata za otkrivanje veb-sadržaja potražite u odeljku [Alati i resursi trećih strana](../third-party-tools-and-resources.md#osint).

> Rečeno vam je da je sve što pripada nekoj kompaniji u okviru opsega i želite da utvrdite šta ta kompanija zapravo poseduje.

Cilj ove faze je da pribavimo sve **kompanije koje su u vlasništvu matične kompanije** , a zatim i svu **imovinu** tih kompanija. Da bismo to uradili, potrebno je da:<sup>[[1]](#references)</sup>

1. Pronađemo akvizicije matične kompanije; tako ćemo utvrditi koje su kompanije u opsegu.
2. Pronađemo ASN svake kompanije (ako ga ima); tako ćemo dobiti IP opsege koje poseduje svaka kompanija.
3. Koristimo obrnute WHOIS pretrage da bismo pronašli druge unose (nazive organizacija, domene...) povezane sa prvim (ovo se može raditi rekurzivno).
4. Koristimo druge tehnike, kao što su shodan `org` i `ssl` filteri, da bismo pronašli dodatnu imovinu (trik sa `ssl` može se primeniti rekurzivno).

Za predaju od razrešenih poddomena ka HTTP pretraživanju i otkrivanju portova pogledajte [Metodologiju testiranja penetracije](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Akvizicije**

Pre svega, treba da utvrdimo koje su **druge kompanije u vlasništvu matične kompanije**.\
Jedna mogućnost je da posetite [https://www.crunchbase.com/](https://www.crunchbase.com), **potražite** **matičnu kompaniju** i **kliknite** na „**akvizicije**“. Tamo ćete videti druge kompanije koje je matična kompanija preuzela.\
Druga mogućnost je da posetite stranicu matične kompanije na **Vikipediji** i potražite **akvizicije**.\
Za javna preduzeća proverite **podneske SEC/EDGAR**, stranice **za odnose s investitorima** ili lokalne registre privrednih društava (npr. **Companies House** u Ujedinjenom Kraljevstvu).\
Za globalne korporativne strukture i podružnice pogledajte **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) i bazu podataka **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> U redu, u ovom trenutku trebalo bi da znate sve kompanije u opsegu. Hajde da utvrdimo kako da pronađemo njihovu imovinu.

### <span class="translation-source-anchor" id="asns"></span>**ASN-ovi**

Broj autonomnog sistema (**ASN**) je **jedinstveni broj** koji **Internet Assigned Numbers Authority (IANA)** dodeljuje **autonomnom sistemu** (AS).\
**AS** se sastoji od **blokova** **IP adresa** sa jasno definisanom politikom pristupa spoljnim mrežama; njima upravlja jedna organizacija, ali mogu obuhvatati više operatera.

Važno je utvrditi da li je **kompaniji dodeljen neki ASN** kako bismo pronašli njene **IP opsege.** Bilo bi korisno sprovesti **testiranje ranjivosti** svih **hostova** unutar **opsega** i **potražiti domene** unutar tih IP adresa.\
Можете **претраживати** по **називу** компаније, по **IP** адреси или по **домену** на [**https://bgp.he.net/**](https://bgp.he.net) **или** [**https://ipinfo.io/**](https://ipinfo.io/).\
**У зависности од региона у ком се компанија налази, ови линкови могу бити корисни за прикупљање додатних података:** [**AFRINIC**](https://www.afrinic.net) **(Африка),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Северна Америка),** [**APNIC**](https://www.apnic.net) **(Азија),** [**LACNIC**](https://www.lacnic.net) **(Латинска Америка),** [**RIPE NCC**](https://www.ripe.net) **(Европа). У сваком случају, вероватно се све** корисне информације **(IP опсези и Whois)** већ налазе на првом линку.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Такође, [**BBOT**](https://github.com/blacklanternsecurity/bbot)**ово** 
 скенирање аутоматски обједињује и сажима ASN-ове на крају скенирања.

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

Опсеге IP адреса организације можете пронаћи и помоћу алатке [ASNLookup](https://asnlookup.com/), која нуди ограничен бесплатни API пакет.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Тражење рањивости**

У овом тренутку знамо **сву имовину у оквиру опсега**, па ако имате дозволу, можете покренути **скенер рањивости** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) над свим хостовима.\
Такође можете покренути [**скенирање портова**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **или користити услуге као што су** Shodan, Censys, или ZoomEye **да бисте пронашли** отворене портове; **у зависности од тога шта пронађете, требало би да** погледате у овој књизи како тестирати различите услуге које су можда покренуте.\
**Такође, вреди напоменути да можете припремити и** листе подразумеваних корисничких имена **и** лозинки **и покушати да** извршите brute-force напад на услуге помоћу [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domeni"></span><span class="translation-source-anchor" id="domains"></span>Домени

> Знамо све компаније у оквиру опсега и њихову имовину; време је да пронађемо домене у оквиру опсега.

_Имајте у виду да помоћу техника предложених у наставку можете пронаћи и поддомене и да те информације не треба потцењивати._

Пре свега, требало би да потражите **главни домен** сваке компаније. На пример, за _Tesla Inc._ то ће бити _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**Обрнути DNS**

Пошто сте пронашли све IP опсеге домена, можете покушати да извршите **обрнуте DNS претраге** над тим **IP адресама како бисте пронашли додатне домене у оквиру опсега**. Покушајте да користите DNS сервер жртве или неки добро познати DNS сервер (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Да би ово функционисало, администратор мора ручно да омогући PTR.\
За ове информације можете користити и услугу [SecurityTrails](https://securitytrails.com/), мада је за приступ историјским DNS подацима потребан плаћени пакет.\
За велике опсеге, алатке као што су [**massdns**](https://github.com/blechschmidt/massdns) и [**dnsx**](https://github.com/projectdiscovery/dnsx) корисне су за аутоматизацију обрнутих претрага и обогаћивање података.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Обрнути Whois (петља)**

У **whois** запису можете пронаћи много занимљивих **информација** , као што су **назив организације**, **адреса**, **имејл адресе**, бројеви телефона... Ali još je zanimljivije to što možete pronaći **više resursa povezanih sa kompanijom** ako obavite **obrnute WHOIS pretrage koristeći bilo koje od tih polja** (na primer, druge WHOIS registre u kojima se pojavljuje ista imejl adresa).\
Možete koristiti onlajn alate kao što su:

- [https://ip.thc.org/](https://ip.thc.org/) - **Besplatno** (veb i API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Besplatno**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Besplatno**
- [https://www.whoxy.com/](https://www.whoxy.com) - **Besplatan** veb-interfejs; API se plaća.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Plaća se
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Nije besplatno (samo **100 besplatnih** pretraga)
- [https://www.domainiq.com/](https://www.domainiq.com) - Nije besplatno
- [https://securitytrails.com/](https://securitytrails.com/) - Ograničen besplatan pristup API-ju za aktuelne DNS zapise/poddomene; za istorijske i obrnute pretrage potreban je plaćeni paket.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 500 besplatnih API kredita pri registraciji; nakon toga se plaća.

Ovaj zadatak možete automatizovati pomoću alata [**DomLink** ](https://github.com/vysecurity/DomLink)(potreban je API ključ za Whoxy).\
Možete obaviti i neke automatske obrnute WHOIS pretrage pomoću alata [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Imajte na umu da ovom tehnikom možete otkriti dodatna imena domena svaki put kada pronađete novi domen.**

### <span class="translation-source-anchor" id="trackers"></span>**Praćenje**

Ako pronađete **isti ID istog alata za praćenje** na 2 različite stranice, možete pretpostaviti da **obe stranice** **vodi isti tim**.\
Na primer, ako na nekoliko stranica vidite isti **ID usluge Google Analytics** ili isti **ID usluge AdSense** .

Postoje stranice i alati koji omogućavaju pretragu pomoću ovih i drugih alata za praćenje:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **Plaćena** veb i API usluga ([cene](https://www.stackscan.com/pricing)); trenutno se ne nudi besplatan paket. Pretražujte na osnovu bilo kog resursa koji se isporučuje, ne samo ID-jeva alata za praćenje: putanje skripte, naziva paketa koji se sam hostuje ili hosta sa kog se učitava resurs; alat vraća sve sajtove na kojima se taj resurs nalazi.

API vraća tehnološki skup za jedan domen, što je korisno za potvrdu da potencijalni resurs pripada istoj infrastrukturi:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Vraća svaku otkrivenu tehnologiju i njenu kategoriju. Pretraga na osnovu resursa trenutno je dostupna samo na vebu, dok API omogućava pretragu pojedinačnog domena.

### <span class="translation-source-anchor" id="favicon"></span>**Икона омиљене странице**

Da li ste znali da možemo pronaći povezane domene i poddomene našeg cilja tako što ćemo potražiti isti heš ikonice favicon? Upravo to radi alat [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) koji je napravio [@m4ll0k2](https://twitter.com/m4ll0k2). Evo kako se koristi:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Rezultati alata Favihash korišćeni za otkrivanje domena sa istim hešom ikonice favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Jednostavno rečeno, favihash nam omogućava da otkrijemo domene koji imaju isti heš ikonice favicon kao naš cilj.

![Izlaz alata favihash korišćen za otkrivanje domena sa istim hešom ikonice favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Koristite poznati heš ikonice favicon kao polaznu tačku za pretragu u Shodan-u ili FOFA-i kako biste pronašli druge izložene instance iste tehnologije.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Evo kako možete da **izračunate heš ikonice favicon** veb-sajta (MMH3 nad bajtovima ikonice favicon kodiranim u **base64** ):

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

Heševe ikonica favicon možete dobiti i u velikom obimu pomoću alata [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`), a zatim ih koristiti kao polaznu tačku za pretragu u Shodan-u/Censys-u.

Posmatrajte otiske ikonica favicon kao tragove i proverite ih pomoću okolnih signala.<sup>[[3]](#references)[[4]](#references)</sup>

- **Posmatrajte heš kao indikator, a ne kao dokaz**: MMH3 je kompaktan; mogući su sudari, ponovna upotreba ikonica i namerno lažiranje.
- **Proverite više od** `/favicon.ico`: pregledajte putanje okvira i izgradnje, datoteke manifesta, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, URL-ove sa ugrađenim podacima i HTML oznake `<link rel="icon">`.
- **Statički resursi mogu ostati dostupni iza kontrola WAF/SSO/IdP**: zatražite ikonicu direktno i proverite zaglavlja `ETag`, `Last-Modified`, preusmeravanja i keširanja.
- **Proverite podudaranja pomoću okolnih signala**: uporedite naslov, heš HTML-a/tela, zaglavlja, nazive subjekata/SAN-ove TLS sertifikata, komponente proizvoda i izložene portove.
- **Grupišite prema hešu HTML-a/tela**: dosledan predložak pojačava otisak; različiti predlošci ukazuju na generičku ili deljenu ikonicu.
- **Heš koji se pojavljuje u različitim, nepovezanim potpisima, portovima i proizvodima smatrajte mogućim mamcem ili rezervnom ikonicom.**
- **Kod nejasnih ciljeva uporedite stvarnu stranicu sa nepostojećom putanjom** , kao što je `/_favicon_probe_<8-hex>`; podudarni odgovori hostinga ili stranice za parkiranje domena mogu objasniti zajedničku ikonicu.
- **Započnite trijažu pomoću pravila za detekciju Nuclei ili javnih skupova podataka** koji povezuju heševe ikonica favicon sa proizvodima i CPE-ovima.
- **Imajte na umu nedostatak pokrivenosti usmerene na IP adrese**: površine iza CDN-a, usmeravane putem SNI-ja, anycast i samo preko domena možda nedostaju u skupovima podataka nalik Shodan-u.

### <span class="translation-source-anchor" id="copyright--jedinstveni-string"></span><span class="translation-source-anchor" id="copyright--uniq-string"></span>**Autorska prava / jedinstveni niz**

Pretražite veb-stranice u potrazi za **nizovima koji mogu biti zajednički različitim veb-sajtovima iste organizacije**. **Niz o autorskim pravima** može biti dobar primer. Zatim potražite taj niz u **Google-u**, u drugim **pregledačima** ili čak u **Shodan-u**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="vreme-crt-a"></span><span class="translation-source-anchor" id="crt-time"></span>**Vreme izdavanja CRT-a**

Uobičajeno je imati cron zadatak, poput ovog,

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

za istovremeno obnavljanje svih sertifikata na serveru. Povezivanje vremenskih oznaka sertifikata ili pozicija u evidencijama transparentnosti sertifikata može otkriti povezane domene.<sup>[[6]](#references)</sup>

Koristite i evidencije **transparentnosti sertifikata** direktno:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="informacije-o-mail-dmarc-u"></span><span class="translation-source-anchor" id="mail-dmarc-information"></span>DMARC информације о имејлу

Можете да користите веб-сајт као што је [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) или алатку као што је [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) да бисте пронашли **домене и поддомене који деле исте DMARC информације**.\
Још једна корисна услуга је [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Преузимање напуштеног ресурса**

Напуштени A запис може поново постати доступан када добављач услуга у облаку додели IP адресу другом кориснику. Истраживање на које се упућује описује опортунистички поступак који поставља инстанцу и упоређује њену адресу са подацима пасивног DNS-а; сценарије преузимања тестирајте само у оквиру одобреног опсега.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="drugi-načini"></span><span class="translation-source-anchor" id="other-ways"></span>**Други начини**

Понављајте одговарајуће кораке откривања сваки пут када пронађете нови домен: сваки резултат може открити додатна имена у сертификатима, везе у пасивном DNS-у, подударања фавикона и идентификаторе организација који нису били видљиви на основу почетног домена.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Пошто већ знате назив организације којој припада IP простор, можете претраживати Shodan по том податку користећи: `org:"Tesla, Inc."` Проверите да ли се међу пронађеним хостовима у TLS сертификату налазе неочекивани нови домени.

Можете да погледате **TLS сертификат** главне веб-странице, сазнате **назив организације** , а затим тај назив потражите унутар **TLS сертификата** свих веб-страница које познаје **Shodan** помоћу филтера: `ssl:"Tesla Motors"` или употребите алатку попут [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)је алатка која тражи **домене повезане** са главним доменом и његове **поддомене** ; веома је корисна.

**Пасивни DNS / историјски DNS**

Подаци пасивног DNS-а су одлични за проналажење **старих и заборављених записа** који се и даље разрешавају или могу бити преузети. Погледајте:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Тражење рањивости**

Проверите да ли је могуће [преузимање домена](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Можда нека компанија **користи неки домен** , али је **изгубила власништво над њим**. Само га региструјте (ако је довољно јефтин) и обавестите компанију.

Ако пронађете **домен са IP адресом која се разликује** од оних које сте већ пронашли током откривања средстава, требало би да обавите **основно скенирање рањивости** (помоћу алатки Nessus или OpenVAS) и [**скенирање портова**](../pentesting-network/index.html#discovering-hosts-from-the-outside) помоћу **nmap/masscan/shodan**. У зависности од покренутих услуга, у **овој књизи можете пронаћи неке трикове за њихов „напад“**.\
_Имајте на уму да се понекад домен хостује на IP адреси коју клијент не контролише, па није у опсегу ангажмана. Будите опрезни._

## <span class="translation-source-anchor" id="poddomeni"></span><span class="translation-source-anchor" id="subdomains"></span>Поддомени

> Знамо све компаније у оквиру опсега, сва средства сваке компаније и све домене повезане са тим компанијама.

Vreme je da pronađemo sve moguće poddomene svakog pronađenog domena.

> [!TIP]
> Imajte na umu da neki alati i tehnike za pronalaženje domena mogu pomoći i u pronalaženju poddomena

### **DNS**

Hajde da pokušamo da pronađemo **poddomene** u **DNS** zapisima. Trebalo bi da pokušamo i sa **prenosom zone** (ako je ranjiv, trebalo bi da to prijavite).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Za API-je i platforme koje obuhvataju infrastrukturu, reputaciju, evidenciju o kompromitacijama i obogaćivanje podataka izvan otkrivanja poddomena, pogledajte [katalog API-ja za izviđanje i obaveštajne podatke o pretnjama](reconnaissance-and-threat-intelligence-apis.md).

Najbrži način da dođete do velikog broja poddomena jeste pretraga eksternih izvora. Najčešće korišćeni **alati** su sledeći (za bolje rezultate podesite API ključeve):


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

Postoje **i drugi zanimljivi alati/API-ji** koji, iako nisu specijalizovani za pronalaženje poddomena, mogu biti korisni u tu svrhu, kao što su:

- [**IP.THC.ORG**](https://ip.thc.org) besplatni API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB besplatni API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) besplatni API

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

- [**gau**](https://github.com/lc/gau)**:** preuzima poznate URL-ove za bilo koji domen sa servisa AlienVault Open Threat Exchange, Wayback Machine i Common Crawl.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Pretražuju veb u potrazi za JS datotekama i iz njih izdvajaju poddomene.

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

- [**Censys alat za pronalaženje poddomena**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) нуди ограничен бесплатан приступ API-ју за актуелне DNS податке и податке о поддоменима; за историјске DNS/IP податке потребан је плаћени пакет.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Овај пројекат бесплатно нуди **све поддомене повезане са програмима за проналажење безбедносних пропуста**. Овим подацима можете приступити и помоћу алатке [chaospy](https://github.com/Moaaz-0x/chaospy), или чак приступити опсегу који користи овај пројекат [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

**Поређење** многих ових алатки можете пронаћи овде: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS претрага грубом силом**

Покушајмо да пронађемо нове **поддомене** претрагом DNS сервера грубом силом, користећи могуће називе поддомена.

За ову радњу биће вам потребне неке **уобичајене листе речи са поддоменима, као што су**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Такође су вам потребне IP адресе добрих DNS разрешивача. Да бисте направили листу поузданих DNS разрешивача, можете преузети разрешиваче са [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) и користити [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) за њихово филтрирање. Или можете користити: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Најпрепоручљивије алатке за DNS претрагу грубом силом су:

- [**massdns**](https://github.com/blechschmidt/massdns): Ово је била прва алатка која је ефикасно претраживала DNS грубом силом. Веома је брза, али је склона лажно позитивним резултатима.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Мислим да ова алатка користи само један разрешивач.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) је омотач за `massdns`, написан у језику Go, који вам омогућава да активном претрагом грубом силом откривате важеће поддомене, као и да разрешавате поддомене уз обраду џокер-записа и једноставну подршку за улаз и излаз.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): И ова алатка користи `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) користи asyncio за асинхрону претрагу назива домена грубом силом.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="drugi-dns-brute-force-krug"></span><span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Други круг DNS претраге грубом силом

Након што пронађете поддомене помоћу отворених извора и претраге грубом силом, можете генерисати варијанте пронађених поддомена и покушати да пронађете још њих. У ту сврху је корисно неколико алатки:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** На основу домена и поддомена генерише пермутације.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): На основу домена и поддомена генерише пермутације.
  - **Листу речи** са пермутацијама алатке goaltdns можете пронаћи [**овде**](https://github.com/subfinder/goaltdns/blob/master/words.txt).

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Генерише пермутације на основу домена и поддомена. Ако није наведена датотека са пермутацијама, gotator ће користити сопствену.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Поред генерисања пермутација поддомена, може и да покуша да их разреши (али је боље користити претходно поменуте алате).
  - **Листу речи** за генерисање пермутација помоћу алата altdns можете пронаћи [**овде**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Још један алат за генерисање пермутација, мутација и измена поддомена. Овај алат ће методом грубе силе проверити резултате (не подржава DNS џокер-записе).
  - Листу речи за генерисање пермутација помоћу алата dmut можете пронаћи [**овде**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** На основу домена **генерише потенцијалне називе нових поддомена** према наведеним обрасцима, како би покушао да открије још поддомена.

#### <span class="translation-source-anchor" id="generisanje-pametnih-permutacija"></span><span class="translation-source-anchor" id="smart-permutations-generation"></span>Паметно генерисање пермутација

- [**regulator**](https://github.com/cramppet/regulator): Учи обрасце сличне регуларним изразима из откривених поддомена и генерише кандидатске називе за разрешавање.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ је алат за фузинг поддомена методом грубе силе, удружен са изузетно једноставним, али ефикасним алгоритмом вођеним DNS одговорима. Користи задати скуп улазних података, попут прилагођене листе речи или историјских DNS/TLS записа, да прецизно синтетизује додатне сродне називе домена и затим их даље проширује у петљи, на основу информација прикупљених током DNS скенирања.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="tok-rada-za-otkrivanje-poddomena"></span><span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Ток рада за откривање поддомена**

Примери токова рада Trickest комбинују OSINT, DNS претрагу методом грубе силе и фазе генерисања пермутација ради поновљивог пописивања поддомена.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / виртуелни хостови**

Ако сте пронашли IP адресу која садржи **једну или више веб-страница** које припадају поддоменима, можете покушати да **пронађете друге поддомене са веб-сајтовима на тој IP адреси** тако што ћете потражити домене везане за IP адресу у **OSINT изворима** или **методом грубе силе испробати називе VHost домена на тој IP адреси**.

#### OSINT

Неке **VHost-ове на IP адресама можете пронаћи помоћу алата** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **или других API-ја**.

**Претрага методом грубе силе**

Ако сумњате да је неки поддомен сакривен на веб-серверу, можете покушати да га пронађете методом грубе силе:

За виртуелне хостове засноване на називу, фузујте заглавље `Host` и користите ffuf-ову аутоматску калибрацију да бисте филтрирали подразумевани одговор.<sup>[[2]](#references)</sup>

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
> Овом техником можда ћете чак моћи да приступите интерним/скривеним крајњим тачкама.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Претрага методом грубе силе за CORS**

Понекад ћете наићи на странице које враћају заглавље _**Access-Control-Allow-Origin**_ само када је у заглављу _**Origin**_ наведен важећи домен/поддомен. У таквим случајевима можете злоупотребити ово понашање да бисте **открили** нове **поддомене**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Претрага сегмената за складиштење методом грубе силе**

Док тражите **поддомене** , обратите пажњу да ли **упућују** на неку врсту **буцкета**, и у том случају [**проверите дозволе**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Такође, пошто ћете у овом тренутку знати све домене у оквиру обухвата, покушајте да [**бруталном силом погодите могуће називе буцкета и проверите дозволе**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Надгледање**

Можете да **надгледате** да ли се појављују **нови поддомени** неког домена тако што пратите евиденције **Certificate Transparency** , као што то ради [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Тражење рањивости**

Проверите могуће случајеве [**преузимања поддомена**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Ако **поддомен** упућује на неки **S3 bucket**, [**проверите дозволе**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Ако пронађете неки **поддомен са IP адресом која се разликује** од оних које сте већ открили током проналажења средстава, требало би да обавите **основно скенирање рањивости** (помоћу алатки Nessus или OpenVAS) и [**скенирање портова**](../pentesting-network/index.html#discovering-hosts-from-the-outside) помоћу алатки **nmap/masscan/shodan**. У зависности од покренутих сервиса, у **овој књизи можете пронаћи неке трикове за њихов „напад“**.\
_Имајте у виду да је поддомен понекад смештен на IP адреси коју не контролише клијент, па није у обухвату тестирања. Будите опрезни._

## <span class="translation-source-anchor" id="ips"></span>IP адресе

У почетним корацима сте можда **пронашли неке IP опсеге, домене и поддомене**.\
Време је да **прикупите све IP адресе из тих опсега** , као и IP адресе за **домене/поддомене (DNS упити).**

Помоћу услуга као што су наведене у наставку можете пронаћи и **раније IP адресе које су користили домени и поддомени**. Клијент можда и даље поседује те IP адресе (а оне вам могу помоћи да пронађете [**начине за заобилажење CloudFlare-а**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md))

- [**SecurityTrails**](https://securitytrails.com/) (за историјске DNS/IP податке потребан је плаћени план)

Можете и да потражите домене који упућују на одређену IP адресу помоћу алатке [**hakip2host**](https://github.com/hakluke/hakip2host) или онлајн алатке за обрнуту претрагу IP адреса, као што је [**NetAPI**](https://netapi.com/lookup-ip/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Тражење рањивости**

**Скенирајте портове на свим IP адресама које не припадају CDN мрежама** (јер је мало вероватно да ћете тамо пронаћи нешто занимљиво). На откривеним покренутим сервисима можда ћете **моћи да пронађете рањивости**.

**Пронађите** [**водич**](../pentesting-network/index.html) **о томе како да скенирате хостове.**

## <span class="translation-source-anchor" id="potraga-za-web-serverima"></span><span class="translation-source-anchor" id="web-servers-hunting"></span>Потрага за веб серверима

> Пронашли смо све компаније и њихова средства и познати су нам IP опсези, домени и поддомени у оквиру обухвата. Време је да потражимо веб сервере.

У претходним корацима сте вероватно већ обавили **извиђање откривених IP адреса и домена**, па сте можда **већ пронашли све могуће веб сервере**. Међутим, ако нисте, сада ћемо погледати неке **брзе трикове за проналажење веб сервера** у оквиру обухвата.

Imajte na umu da će ovo biti **usmereno na otkrivanje veb-aplikacija**, zato bi trebalo da obavite i **proveru ranjivosti** i **skeniranje portova** (**ako je dozvoljeno** opsegom).

**Brz način** za otkrivanje **otvorenih portova** povezanih sa **veb** serverima pomoću [**masscan** možete pronaći ovde](../pentesting-network/index.html#http-port-discovery).\
Još jedan praktičan alat za pronalaženje veb servera je [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) i [**httpx**](https://github.com/projectdiscovery/httpx). Samo prosledite listu domena i alat će pokušati da se poveže na portove 80 (http) i 443 (https). Pored toga, možete navesti da se provere i drugi portovi:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Snimci ekrana**

Sada kada ste otkrili **sve veb servere** u opsegu (među **IP adresama** kompanije i svim **domenima** i **poddomenima**), verovatno **ne znate odakle da počnete**. Zato pojednostavimo stvar i počnimo tako što ćemo napraviti snimke ekrana svih njih. Samo **bacivši pogled** na **glavnu stranicu** , možete pronaći **neobične** krajnje tačke koje su **podložnije** tome da budu **ranjive**.

Za sprovođenje predložene ideje možete koristiti [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) ili [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Osim toga, zatim možete upotrebiti [**eyeballer**](https://github.com/BishopFox/eyeballer) da pregleda sve **snimke ekrana** i utvrdi **koji verovatno sadrže ranjivosti**, a koji ne.

## <span class="translation-source-anchor" id="javni-cloud-resursi"></span><span class="translation-source-anchor" id="public-cloud-assets"></span>Javna sredstva u oblaku

Da biste pronašli potencijalna sredstva u oblaku koja pripadaju nekoj kompaniji, trebalo bi da **počnete od liste ključnih reči koje identifikuju tu kompaniju**. Na primer, za kriptografsku kompaniju mogli biste da koristite reči kao što su: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Biće vam potrebne i liste reči sa **uobičajenim rečima koje se koriste u nazivima skladišta**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Zatim, pomoću tih reči treba da generišete **permutacije** (za više informacija pogledajte [**Drugi krug DNS brute-force napada**](#second-dns-bruteforce-round)).

Sa dobijenim listama reči možete koristiti alate kao što su [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **ili** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Imajte na umu da prilikom traženja sredstava u oblaku treba **tražiti i više od samih skladišta u AWS-u**.

### <span class="translation-source-anchor" id="traženje-ranjivosti-4"></span><span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Traženje ranjivosti**

Ako pronađete stvari poput **otvorenih skladišta podataka ili izloženih cloud funkcija** , trebalo bi da im **pristupite** i pokušate da vidite šta nude i da li možete da ih zloupotrebite.

## <span class="translation-source-anchor" id="email-adrese"></span><span class="translation-source-anchor" id="emails"></span>Imejlovi

Uz **domene** i **poddomene** koji su u opsegu, praktično imate sve što vam je **potrebno da počnete da tražite imejl adrese**. Ovo su **API-ji** i **alati** koji su meni najbolje poslužili za pronalaženje imejl adresa neke kompanije:

- [**theHarvester**](https://github.com/laramies/theHarvester) - uz API-je
- API za [**https://hunter.io/**](https://hunter.io/) (besplatna verzija)
- API za [**https://app.snov.io/**](https://app.snov.io/) (besplatna verzija)
- API za [**https://minelead.io/**](https://minelead.io/) (besplatna verzija)

### <span class="translation-source-anchor" id="traženje-ranjivosti-5"></span><span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Traženje ranjivosti**

Imejl adrese će kasnije dobro doći za **napade grubom silom na veb prijave i servise za autentifikaciju** (kao što je SSH). Takođe su potrebne za **fišing**. Pored toga, ovi API-ji će vam pružiti još više **informacija o osobi** koja stoji iza imejl adrese, što je korisno za fišing kampanju.

## <span class="translation-source-anchor" id="curenje-kredencijala"></span><span class="translation-source-anchor" id="credential-leaks"></span>Procureli akreditivi

Pomoću **domena,** **poddomena** i **imejl adresa** možete početi da tražite akreditive koji su ranije procureli, a pripadaju tim imejl adresama:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="traženje-ranjivosti-6"></span><span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Traženje ranjivosti**

Ako pronađete **važeće procurele** akreditive, to je veoma lak uspeh.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Curenje tajni

Curenje akreditiva povezano je sa hakovanjem kompanija, pri čemu su **poverljive informacije procurile i bile prodate**. Međutim, kompanije mogu biti pogođene i **drugim curenjima** čiji podaci nisu u tim bazama:

### <span class="translation-source-anchor" id="curenja-sa-github-a"></span><span class="translation-source-anchor" id="github-leaks"></span>Curenje na GitHub-u

Akreditivi i API-ji mogu da procure u **javnim repozitorijumima** **kompanije** ili **korisnika** koji rade za tu kompaniju na GitHub-u.\
Možete koristiti **alat** [**Leakos**](https://github.com/carlospolop/Leakos) da **preuzmete** sve **javne repozitorijume** neke **organizacije** i njenih **programera** i pokrenete [**gitleaks**](https://github.com/gitleaks/gitleaks) nad njima automatski.

**Leakos** se može koristiti i za pokretanje alata **gitleaks** nad svim **tekstualnim** **URL-ovima prosleđenim** alatu, jer ponekad i **veb-stranice sadrže tajne**.

#### <span class="translation-source-anchor" id="github-dorks"></span>GitHub dorkovi

Pogledajte stranicu [GitHub dorkovi i curenja](github-leaked-secrets.md) da biste pronašli potencijalne **GitHub dorkove** za pretragu organizacije.

### <span class="translation-source-anchor" id="curenja-sa-paste-sajtova"></span><span class="translation-source-anchor" id="pastes-leaks"></span>Curenja na Pastebin-u

Ponekad napadači, ili jednostavno zaposleni, **objave sadržaj kompanije na sajtu za postavljanje tekstova**. To može, ali i ne mora, da sadrži **osetljive informacije**, ali je veoma zanimljivo pretraživati takve sajtove.\
Možete koristiti alat [**Pastos**](https://github.com/carlospolop/Pastos) da biste istovremeno pretraživali više od 80 sajtova za postavljanje tekstova.

### <span class="translation-source-anchor" id="google-dorks"></span>Google dorkovi

Stari, ali zlatni Google dorkovi uvek su korisni za pronalaženje **otkrivenih informacija koje ne bi trebalo da budu dostupne**. Jedini problem je što [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) sadrži nekoliko **hiljada** mogućih upita koje ne možete ručno da pokrenete. Dakle, možete izabrati svojih omiljenih 10 ili upotrebiti **alat kao što je** [**Gorks**](https://github.com/carlospolop/Gorks) **da biste ih pokrenuli sve**.

_Imajte na umu da se alati koji pokušavaju da pretraže celu bazu podataka pomoću uobičajenog Google pregledača neće zaustaviti, jer će vas Google vrlo brzo blokirati._

### <span class="translation-source-anchor" id="traženje-ranjivosti-7"></span><span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Traženje ranjivosti**

Ako pronađete **važeće procurele** akreditive ili API tokene, to je veoma lako ostvariv uspeh.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Ranjivosti u javnom kodu

Ako ste utvrdili da kompanija ima **kod otvorenog koda** , možete da ga **analizirate** i potražite **ranjivosti** .

**U zavisnosti od jezika** , možete koristiti različite **alate** ; pogledajte spisak [alata za pregled izvornog koda](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Postoje i besplatni servisi koji vam omogućavaju da **skenirate javna spremišta**, kao što su:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="metodologija-pentestiranja-web-aplikacija"></span><span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Metodologija za testiranje veb-aplikacija**](../../network-services-pentesting/pentesting-web/index.html)

**Većina ranjivosti** koje otkriju lovci na bagove nalazi se u **veb-aplikacijama**, pa bih sada želeo da govorim o **metodologiji testiranja veb-aplikacija**, i možete [**pronaći ove informacije ovde**](../../network-services-pentesting/pentesting-web/index.html).

Takođe želim posebno da pomenem odeljak [**Alati otvorenog koda za automatizovano skeniranje veb-aplikacija**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), jer, iako ne treba očekivati da će otkriti veoma ozbiljne ranjivosti, korisni su za uključivanje u **radne tokove koji pružaju neke početne informacije o vebu.**

## <span class="translation-source-anchor" id="recapitulation"></span>Rekapitulacija

> Čestitamo! U ovom trenutku ste već obavili **sve osnovno prikupljanje podataka**. Da, osnovno je, jer se može prikupiti još mnogo podataka (kasnije ćemo videti još trikova).

Dakle, već ste:

1. Pronašli sve **kompanije** u okviru obuhvata
2. Pronađite svu **imovinu** koja pripada kompanijama (i izvršite skeniranje ranjivosti ako je u opsegu)
3. Pronađite sve **domene** koji pripadaju kompanijama
4. Pronađite sve **poddome­ne** domena (ima li preuzimanja poddomena?)
5. Pronađite sve **IP adrese** (i one koje pripadaju **CDN-ovima i one koje im ne pripadaju**) unutar opsega.
6. Pronađite sve **veb servere** i napravite njihov **snimak ekrana** (ima li nečeg neobičnog što vredi detaljnije istražiti?)
7. Pronađite svu **potencijalnu imovinu u javnom klaudu** koja pripada kompaniji.
8. **Imejlovi**, **curenje akreditiva** i **curenje tajni** koji bi vam mogli doneti **veliki uspeh uz malo truda**.
9. **Testiranje penetracije svih pronađenih veb-sajtova**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Alati za potpuno automatizovano izviđanje**

Postoji nekoliko alata koji će izvršiti deo predloženih radnji nad zadatim opsegom.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) – Pomalo zastareo i nije ažuriran



## <span class="translation-source-anchor" id="литература"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Jason Haddix – Metodologija lovca na bagove v4.0: izdanje za izviđanje](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Čuvar](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – O faviconima: od ikonica pregledača do obaveštajnih podataka o površini za napad](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Pretvaranje favicon.ico datoteke u oružje za BugBounties, OSINT i još mnogo toga](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Otkrivanje domena pomoću napada korelacijom vremena na transparentnost sertifikata](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Pasivno preuzimanje: otkrivanje (i oponašanje) skupe kampanje za preuzimanje poddomena](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: jedinstvena metoda enumeracije poddomena](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Potpun tok rada za otkrivanje poddomena, 1. deo](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Potpuno automatizovano otkrivanje poddomena metodom grube sile pomoću Trickest toka rada, 2. deo](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – snimak ekrana izlaza alata favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
