# <span class="translation-source-anchor" id="external-recon-methodology"></span>Metodologia rekonesansu zewnętrznego

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Odkrywanie zasobów

Listę dodatkowych projektów OSINT i narzędzi do odkrywania zasobów w sieci według kategorii znajdziesz w sekcji [Narzędzia i zasoby innych firm](../third-party-tools-and-resources.md#osint).

> Powiedziano ci więc, że wszystko, co należy do jakiejś firmy, jest objęte zakresem, i chcesz ustalić, co ta firma faktycznie posiada.

Celem tej fazy jest ustalenie wszystkich **spółek należących do głównej firmy** , a następnie wszystkich **zasobów** tych spółek. W tym celu:<sup>[[1]](#references)</sup>

1. Znajdź przejęcia dokonane przez główną firmę — dzięki temu poznasz spółki objęte zakresem.
2. Ustal ASN każdej firmy (jeśli go posiada), aby poznać należące do niej zakresy adresów IP.
3. Użyj wyszukiwania wstecznego WHOIS, aby znaleźć inne wpisy (nazwy organizacji, domeny...) powiązane z pierwszym wpisem (można powtarzać ten proces rekurencyjnie).
4. Użyj innych technik, takich jak filtry Shodan `org` i `ssl`, aby wyszukać pozostałe zasoby (sztuczkę z filtrem `ssl` można stosować rekurencyjnie).

Informacje o przekazaniu z etapu rozpoznanych subdomen do skanowania HTTP i wykrywania portów znajdziesz w [metodologii testów penetracyjnych](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Przejęcia**

Najpierw musimy ustalić, które **inne firmy należą do głównej firmy**.\
Jedną z możliwości jest odwiedzenie [https://www.crunchbase.com/](https://www.crunchbase.com), **wyszukanie** **głównej firmy** i **kliknięcie** „**przejęcia**”. Zobaczysz tam inne firmy przejęte przez tę główną.\
Inną możliwością jest odwiedzenie strony głównej firmy w **Wikipedii** i wyszukanie informacji o **przejęciach**.\
W przypadku spółek publicznych sprawdź **dokumenty SEC/EDGAR**, strony **relacji inwestorskich** lub lokalne rejestry przedsiębiorstw (np. **Companies House** w Wielkiej Brytanii).\
Aby sprawdzić globalne struktury korporacyjne i spółki zależne, skorzystaj z **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) oraz bazy danych **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> Dobrze, na tym etapie powinieneś znać wszystkie firmy objęte zakresem. Zobaczmy, jak znaleźć ich zasoby.

### <span class="translation-source-anchor" id="asns"></span>**ASN-y**

Numer systemu autonomicznego (**ASN**) to **unikatowy numer** przypisywany **systemowi autonomicznemu** (AS) przez **Internet Assigned Numbers Authority (IANA)**.\
**AS** składa się z **bloków** **adresów IP** , które mają jasno określoną politykę dostępu do sieci zewnętrznych i są zarządzane przez jedną organizację, choć mogą obejmować kilku operatorów.

Warto sprawdzić, czy **firmie przypisano ASN** , aby ustalić jej **zakresy adresów IP.** Warto przeprowadzić **test podatności** wszystkich **hostów** należących do **zakresu** i **wyszukać domeny** w obrębie tych adresów IP.\
Możesz wyszukiwać według nazwy firmy, adresu IP lub domeny w [https://bgp.he.net/](https://bgp.he.net) lub [https://ipinfo.io/](https://ipinfo.io/).\
**W zależności od regionu, w którym znajduje się firma, te linki mogą być przydatne do zebrania większej ilości danych:** [**AFRINIC**](https://www.afrinic.net) **(Afryka),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Ameryka Północna),** [**APNIC**](https://www.apnic.net) **(Azja),** [**LACNIC**](https://www.lacnic.net) **(Ameryka Łacińska),** [**RIPE NCC**](https://www.ripe.net) **(Europa). Tak czy inaczej, prawdopodobnie wszystkie** przydatne informacje **(zakresy adresów IP i Whois)** są już dostępne w pierwszym linku.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Ponadto enumeracja [**BBOT**](https://github.com/blacklanternsecurity/bbot)**-a** 
 automatycznie agreguje i podsumowuje numery ASN na końcu skanowania.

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

Zakresy adresów IP organizacji można również znaleźć za pomocą [ASNLookup](https://asnlookup.com/), który oferuje ograniczony bezpłatny dostęp do API.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Wyszukiwanie podatności**

Na tym etapie znamy **wszystkie zasoby objęte zakresem**, więc jeśli masz na to zgodę, możesz uruchomić skaner **podatności** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) na wszystkich hostach.\
Możesz też przeprowadzić [**skanowanie portów**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **lub skorzystać z usług takich jak** Shodan, Censys, lub ZoomEye **, aby znaleźć** otwarte porty. **W zależności od tego, co znajdziesz, warto** zajrzeć do tej książki, aby dowiedzieć się, jak testować penetracyjnie różne potencjalne uruchomione usługi.\
**Warto też wspomnieć, że możesz przygotować** listy domyślnych nazw użytkowników **i** haseł **i spróbować przeprowadzić** atak siłowy na usługi za pomocą [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Domeny

> Znamy już wszystkie firmy objęte zakresem i ich zasoby; czas znaleźć domeny wchodzące w jego zakres.

_Pamiętaj, że opisane poniżej techniki mogą również pozwolić znaleźć subdomeny, a tych informacji nie należy lekceważyć._

Najpierw należy znaleźć **główną domenę** każdej firmy. Na przykład główną domeną _Tesla Inc._ będzie _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**Odwrotne wyszukiwanie DNS**

Po znalezieniu zakresów adresów IP domen możesz przeprowadzić **wyszukiwanie odwrotne DNS** dla tych adresów IP, aby znaleźć więcej domen w zakresie. Użyj serwera DNS ofiary lub dobrze znanego serwera DNS (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Aby to zadziałało, administrator musi ręcznie włączyć rekord PTR.\
Możesz też skorzystać z [SecurityTrails](https://securitytrails.com/), aby uzyskać te informacje, choć dostęp do historycznych danych DNS wymaga płatnego planu.\
W przypadku dużych zakresów przydatne są narzędzia takie jak [**massdns**](https://github.com/blechschmidt/massdns) i [**dnsx**](https://github.com/projectdiscovery/dnsx), które automatyzują odwrotne wyszukiwanie i wzbogacanie danych.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Odwrotne wyszukiwanie Whois (pętla)**

W rekordzie **whois** można znaleźć wiele interesujących **informacji** , takich jak **nazwa organizacji**, **adres**, **adresy e-mail**, numery telefonów... Jeszcze ciekawsze jest to, że możesz znaleźć **więcej zasobów powiązanych z firmą** , wykonując **wyszukiwanie odwrotne WHOIS na podstawie dowolnego z tych pól** (na przykład w innych rejestrach WHOIS, w których pojawia się ten sam adres e-mail).\
Możesz skorzystać z narzędzi online, takich jak:

- [https://ip.thc.org/](https://ip.thc.org/) – **Bezpłatne** (strona internetowa i API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) – **Bezpłatne**
- [https://www.reversewhois.io/](https://www.reversewhois.io) – **Bezpłatne**
- [https://www.whoxy.com/](https://www.whoxy.com) – **Bezpłatny** interfejs internetowy; API płatne.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) – Płatne
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) – Nie są bezpłatne (tylko **100 bezpłatnych** wyszukiwań)
- [https://www.domainiq.com/](https://www.domainiq.com) – Nie są bezpłatne
- [https://securitytrails.com/](https://securitytrails.com/) – Ograniczony bezpłatny dostęp do API dla bieżących rekordów DNS i subdomen; dane historyczne i wyszukiwanie odwrotne wymagają płatnego planu.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) – 500 bezpłatnych kredytów API po rejestracji; później usługa jest płatna.

Możesz zautomatyzować to zadanie za pomocą [**DomLink** ](https://github.com/vysecurity/DomLink)(wymaga klucza API WhoXY).\
Możesz także przeprowadzić automatyczne wyszukiwanie odwrotne WHOIS za pomocą [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Pamiętaj, że tej techniki możesz używać do odkrywania kolejnych nazw domen za każdym razem, gdy znajdziesz nową domenę.**

### <span class="translation-source-anchor" id="trackers"></span>**Trackery**

Jeśli znajdziesz **ten sam identyfikator tego samego trackera** na 2 różnych stronach, możesz założyć, że **obie strony** są **zarządzane przez ten sam zespół**.\
Na przykład, jeśli na kilku stronach widzisz ten sam **identyfikator Google Analytics** lub ten sam **identyfikator AdSense** .

Istnieją strony i narzędzia, które pozwalają wyszukiwać takie trackery i nie tylko:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) – **Płatna** usługa internetowa i API ([cennik](https://www.stackscan.com/pricing)); obecnie nie jest oferowany bezpłatny plan. Wyszukuj powiązania na podstawie dowolnego udostępnianego zasobu, nie tylko identyfikatorów trackerów: ścieżki skryptu, nazwy własnego pakietu lub hosta, z którego ładowany jest zasób, aby znaleźć każdą stronę, na której on występuje.

API zwraca stos technologiczny dla pojedynczej domeny, co pomaga potwierdzić, że znaleziony zasób należy do tej samej infrastruktury:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Zwraca każdą wykrytą technologię wraz z jej kategorią. Wyszukiwanie powiązań na podstawie zasobów jest obecnie dostępne tylko w wersji internetowej; API obsługuje wyszukiwanie dla poszczególnych domen.

### <span class="translation-source-anchor" id="favicon"></span>**Ikona witryny**

Czy wiesz, że możemy znaleźć powiązane domeny i subdomeny naszego celu, wyszukując tę samą wartość skrótu ikony favicon? Właśnie to robi narzędzie [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) stworzone przez [@m4ll0k2](https://twitter.com/m4ll0k2). Oto jak go używać:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Wyniki Favihash użyte do wykrycia domen mających ten sam skrót ikony favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Mówiąc prościej, favihash pozwala wykrywać domeny, których ikona favicon ma taki sam skrót jak ikona naszego celu.

![Wynik działania favihash użyty do wykrycia domen z tym samym skrótem ikony favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Użyj znanej wartości skrótu favicon jako punktu odniesienia w Shodan lub FOFA, aby znaleźć inne ujawnione instancje tej samej technologii.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Oto jak możesz **obliczyć skrót ikony favicon** strony WWW (MMH3 na bajtach favicon zakodowanych w **base64** ):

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

Możesz też zbierać skróty favicon na dużą skalę za pomocą [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`), a następnie wyszukiwać powiązane wyniki w Shodan/Censys.

Traktuj odciski favicon jako wskazówki i weryfikuj je za pomocą dodatkowych sygnałów.<sup>[[3]](#references)[[4]](#references)</sup>

- **Traktuj skrót jako wskaźnik, a nie dowód**: MMH3 jest zwięzły; możliwe są kolizje, ponowne użycie ikon i celowe podszywanie się.
- **Sprawdzaj więcej niż** `/favicon.ico`: analizuj ścieżki frameworków i kompilacji, pliki manifestu, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, adresy URL danych w kodzie oraz znaczniki HTML `<link rel="icon">`.
- **Zasoby statyczne mogą nadal być dostępne za zabezpieczeniami WAF/SSO/IdP**: pobierz ikonę bezpośrednio i sprawdź nagłówki `ETag`, `Last-Modified`, przekierowania oraz nagłówki pamięci podręcznej.
- **Weryfikuj dopasowania za pomocą dodatkowych sygnałów**: porównaj tytuł, skrót treści HTML/strony, nagłówki, nazwy podmiotów/SAN w certyfikatach TLS, komponenty produktów i ujawnione porty.
- **Grupuj według skrótu HTML/treści**: spójny szablon wzmacnia wiarygodność odcisku; różne szablony sugerują użycie ogólnej lub współdzielonej ikony.
- **Jeśli ten sam skrót występuje w przypadku niepowiązanych sygnatur, portów i produktów, potraktuj go jako potencjalną pułapkę lub symbol zastępczy.**
- **W przypadku niejednoznacznych celów porównaj prawdziwą stronę z nieistniejącą ścieżką** , taką jak `/_favicon_probe_<8-hex>`; zgodne odpowiedzi hostingu lub strony parkingowej mogą wyjaśniać użycie wspólnej ikony.
- **Rozpocznij wstępną analizę od reguł wykrywania Nuclei lub publicznych zbiorów danych** , które mapują skróty favicon na produkty i CPE.
- **Pamiętaj o ograniczeniach pokrycia danych opartych na adresach IP**: powierzchnie za CDN, kierowane przez SNI, anycastowe i dostępne wyłącznie przez domenę mogą nie występować w zbiorach danych podobnych do Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Prawa autorskie / unikatowy ciąg znaków**

Wyszukuj na stronach WWW **ciągi znaków, które mogą być wspólne dla różnych witryn w tej samej organizacji**. Dobrym przykładem może być **ciąg dotyczący praw autorskich** . Następnie wyszukaj ten ciąg w **Google**, w innych **przeglądarkach** lub nawet w **Shodanie**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Czas certyfikatu**

Często spotyka się zadanie cron, takie jak

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

które odnawia wszystkie certyfikaty na serwerze w tym samym czasie. Korelowanie znaczników czasu certyfikatów lub ich pozycji w dziennikach Certificate Transparency może ujawnić powiązane domeny.<sup>[[6]](#references)</sup>

Korzystaj też bezpośrednio z **dzienników Certificate Transparency** :

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Informacje DMARC poczty

Możesz skorzystać ze strony takiej jak [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) lub narzędzia takiego jak [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains), aby znaleźć **domeny i subdomeny współdzielące te same informacje DMARC**.\
Inną przydatną usługą jest [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Pasywne przejęcie**

Porzucony rekord A może stać się osiągalny, gdy dostawca chmury ponownie przydzieli adres IP. Opisane badania przedstawiają oportunistyczny proces, który polega na utworzeniu instancji i skorelowaniu jej adresu z danymi pasywnego DNS; scenariusze przejęcia testuj wyłącznie w ramach autoryzowanego zakresu.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Inne sposoby**

Powtarzaj odpowiednie działania związane z wykrywaniem za każdym razem, gdy znajdziesz nową domenę: każdy wynik może ujawnić dodatkowe nazwy certyfikatów, powiązania pasywnego DNS, dopasowania faviconów i identyfikatory organizacji, które nie były widoczne w przypadku pierwotnego punktu wyjścia.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Znasz już nazwę organizacji, do której należy przestrzeń adresów IP. Możesz wyszukać te dane w Shodanie za pomocą: `org:"Tesla, Inc."` Sprawdź znalezione hosty pod kątem nowych, nieoczekiwanych domen w certyfikacie TLS.

Możesz uzyskać dostęp do **certyfikatu TLS** głównej strony internetowej, odczytać **nazwę organizacji** , a następnie wyszukać tę nazwę w **certyfikatach TLS** wszystkich stron internetowych znanych **Shodanowi** , używając filtra: `ssl:"Tesla Motors"` lub użyć narzędzia takiego jak [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)to narzędzie wyszukujące **domeny powiązane** z domeną główną oraz jej **subdomeny** ; jest naprawdę świetne.

**Pasywny DNS / historyczny DNS**

Dane pasywnego DNS świetnie nadają się do wyszukiwania **starych i zapomnianych rekordów** , które nadal są rozwiązywane lub które można przejąć. Sprawdź:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Wyszukiwanie podatności**

Sprawdź, czy możliwe jest [przejęcie domeny](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Być może jakaś firma **używa domeny** , ale **utraciła do niej prawa własności**. Zarejestruj ją (jeśli jest wystarczająco tania) i poinformuj firmę.

Jeśli znajdziesz **domenę z innym adresem IP** niż te, które zostały już wykryte podczas rozpoznania zasobów, należy przeprowadzić **podstawowe skanowanie podatności** (za pomocą Nessusa lub OpenVAS) oraz [**skanowanie portów**](../pentesting-network/index.html#discovering-hosts-from-the-outside) przy użyciu **nmap/masscan/shodan**. W zależności od uruchomionych usług, w **tej książce znajdziesz wskazówki, jak je „zaatakować”**.\
_Pamiętaj, że czasami domena jest hostowana pod adresem IP, który nie jest kontrolowany przez klienta, a więc nie należy do zakresu testów. Zachowaj ostrożność._

## <span class="translation-source-anchor" id="subdomains"></span>Subdomeny

> Znamy wszystkie firmy objęte zakresem, wszystkie zasoby każdej z nich oraz wszystkie domeny z nimi powiązane.

Czas znaleźć wszystkie możliwe subdomeny każdej znalezionej domeny.

> [!TIP]
> Zwróć uwagę, że niektóre narzędzia i techniki wyszukiwania domen mogą również pomóc w znalezieniu subdomen

### **DNS**

Spróbujmy znaleźć **subdomeny** w rekordach **DNS** . Powinniśmy również sprawdzić możliwość **transferu strefy** (jeśli jest podatny, należy to zgłosić).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Informacje o interfejsach API i platformach obejmujących infrastrukturę, reputację, rejestry naruszeń oraz wzbogacanie danych wykraczające poza wykrywanie subdomen znajdziesz w [katalogu interfejsów API do rozpoznania i analizy zagrożeń](reconnaissance-and-threat-intelligence-apis.md).

Najszybszym sposobem na znalezienie wielu subdomen jest przeszukiwanie źródeł zewnętrznych. Najczęściej używane **narzędzia** to (aby uzyskać lepsze wyniki, skonfiguruj klucze API):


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

Istnieją **inne interesujące narzędzia/interfejsy API** , które, choć nie są bezpośrednio przeznaczone do wyszukiwania subdomen, mogą okazać się przydatne, na przykład:

- [**IP.THC.ORG**](https://ip.thc.org) — bezpłatne API

```bash
curl https://ip.thc.org/tesla.com
```

- [**Bezpłatne API AnubisDB**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) — bezpłatne API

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

- [**gau**](https://github.com/lc/gau)**:** pobiera znane adresy URL dla podanej domeny z AlienVault Open Threat Exchange, Wayback Machine i Common Crawl.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **i** [**subscraper**](https://github.com/Cillian-Collins/subscraper): przeszukują internet w poszukiwaniu plików JS i wyodrębniają z nich subdomeny.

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

- [**Wyszukiwarka subdomen Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) oferuje ograniczony bezpłatny dostęp do API z bieżącymi danymi DNS i subdomen; dostęp do historycznych danych DNS/IP wymaga płatnego planu.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Ten projekt udostępnia **bezpłatnie wszystkie subdomeny powiązane z programami bug bounty**. Dostęp do tych danych można uzyskać również za pomocą [chaospy](https://github.com/Moaaz-0x/chaospy) lub uzyskać zakres wykorzystywany przez ten projekt [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

**Porównanie** wielu z tych narzędzi można znaleźć tutaj: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Brute force DNS**

Spróbujmy znaleźć nowe **subdomeny** , przeprowadzając brute force na serwerach DNS z użyciem możliwych nazw subdomen.

Do tego działania potrzebne będą **listy słów zawierające popularne subdomeny, takie jak**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Potrzebne będą także adresy IP dobrych resolverów DNS. Aby utworzyć listę zaufanych resolverów DNS, możesz pobrać resolvery z [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) i użyć [**dnsvalidator**](https://github.com/vortexau/dnsvalidator), aby je przefiltrować. Możesz też użyć: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Najbardziej polecane narzędzia do brute force DNS to:

- [**massdns**](https://github.com/blechschmidt/massdns): To pierwsze narzędzie umożliwiające skuteczny brute force DNS. Jest bardzo szybkie, ale podatne na fałszywe wyniki.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Wydaje mi się, że używa tylko jednego resolvera.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) to nakładka na `massdns`, napisana w Go, która umożliwia enumerację poprawnych subdomen za pomocą aktywnego brute force, a także rozwiązywanie subdomen z obsługą wildcardów i łatwą obsługą wejścia-wyjścia.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): To narzędzie również korzysta z `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) wykorzystuje asyncio do asynchronicznego przeprowadzania brute force nazw domen.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Druga runda brute force DNS

Po znalezieniu subdomen za pomocą źródeł otwartych i brute force możesz wygenerować warianty znalezionych subdomen, aby spróbować znaleźć ich jeszcze więcej. Przydatnych jest kilka narzędzi:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** Generuje permutacje na podstawie domen i subdomen.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Generuje permutacje na podstawie domen i subdomen.
  - Listę **słów** z permutacjami goaltdns można znaleźć [**tutaj**](https://github.com/subfinder/goaltdns/blob/master/words.txt).

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Generuje permutacje na podstawie domen i subdomen. Jeśli nie wskazano pliku z permutacjami, gotator użyje własnego.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Oprócz generowania permutacji subdomen może też próbować je rozwiązywać (ale lepiej użyć wcześniej omówionych narzędzi).
  - Listę **słów** z permutacjami altdns znajdziesz [**tutaj**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Kolejne narzędzie do tworzenia permutacji, mutacji i modyfikacji subdomen. Narzędzie to przeprowadza atak brute force na wynikach (nie obsługuje wildcardów DNS).
  - Listę słów z permutacjami dmut znajdziesz [**tutaj**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** Na podstawie domeny **generuje nazwy potencjalnych nowych subdomen** według wskazanych wzorców, aby spróbować odkryć kolejne subdomeny.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Inteligentne generowanie permutacji

- [**regulator**](https://github.com/cramppet/regulator): Uczy się wzorców przypominających wyrażenia regularne na podstawie odkrytych subdomen i generuje nazwy kandydatów do rozwiązania.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ to narzędzie fuzzujące do ataków brute force na subdomeny, połączone z niezwykle prostym, ale skutecznym algorytmem kierowanym odpowiedziami DNS. Wykorzystuje dostarczony zestaw danych wejściowych, taki jak dostosowana lista słów lub historyczne rekordy DNS/TLS, aby precyzyjnie tworzyć kolejne pasujące nazwy domen i rozwijać je dalej w pętli na podstawie informacji zebranych podczas skanowania DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Przepływ pracy wykrywania subdomen**

Przykładowe przepływy pracy Trickest łączą OSINT, brute force DNS i etapy permutacji, umożliwiając powtarzalne wyszukiwanie subdomen.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosty / hosty wirtualne**

Jeśli znaleziono adres IP zawierający **jedną lub kilka stron internetowych** należących do subdomen, można spróbować **znaleźć inne subdomeny z witrynami pod tym adresem IP** , wyszukując domeny przypisane do adresu IP w **źródłach OSINT** lub **przeprowadzając brute force nazw domen VHostów pod tym adresem IP**.

#### OSINT

Niektóre **VHosty pod adresami IP można znaleźć za pomocą** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **lub innych interfejsów API**.

**Brute force**

Jeśli podejrzewasz, że na serwerze WWW może być ukryta jakaś subdomena, możesz spróbować przeprowadzić atak brute force:

W przypadku VHostów opartych na nazwach testuj nagłówek `Host` metodą fuzzingu i użyj automatycznej kalibracji ffuf, aby odfiltrować domyślną odpowiedź.<sup>[[2]](#references)</sup>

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
> Dzięki tej technice możesz nawet uzyskać dostęp do wewnętrznych/ukrytych punktów końcowych.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Brute force CORS**

Czasami można znaleźć strony, które zwracają nagłówek _**Access-Control-Allow-Origin**_ tylko wtedy, gdy w nagłówku _**Origin**_ ustawiona jest prawidłowa domena/subdomena. W takich sytuacjach można wykorzystać to zachowanie do **odkrywania** nowych **subdomen**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Brute force zasobników**

Szukając **subdomen** , zwracaj uwagę, czy nie **wskazują** na jakiś rodzaj **zasobnika**, a w takim przypadku [**sprawdź uprawnienia**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Ponadto, skoro na tym etapie znasz już wszystkie domeny objęte zakresem, spróbuj [**odgadnąć nazwy możliwych zasobników metodą brute force i sprawdzić uprawnienia**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Monitorowanie**

Możesz **monitorować** , czy powstają **nowe subdomeny** danej domeny, śledząc rejestry **Certificate Transparency** , co umożliwia [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Wyszukiwanie podatności**

Sprawdź, czy możliwe jest [**przejęcie subdomeny**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Jeśli **subdomena** wskazuje na jakiś **zasobnik S3**, [**sprawdź uprawnienia**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Jeśli znajdziesz **subdomenę z innym adresem IP** niż te wykryte wcześniej podczas identyfikacji zasobów, wykonaj **podstawowe skanowanie podatności** (za pomocą Nessusa lub OpenVAS) oraz [**skanowanie portów**](../pentesting-network/index.html#discovering-hosts-from-the-outside) przy użyciu **nmap/masscan/shodan**. W zależności od uruchomionych usług, w **tej książce znajdziesz wskazówki, jak je „zaatakować”**.\
_Pamiętaj, że czasami subdomena jest hostowana na adresie IP, który nie należy do klienta, a więc nie jest objęty zakresem. Zachowaj ostrożność._

## <span class="translation-source-anchor" id="ips"></span>Adresy IP

Na początkowych etapach mogłeś **znaleźć pewne zakresy adresów IP, domeny i subdomeny**.\
Czas **zebrać wszystkie adresy IP z tych zakresów** oraz **adresy domen/subdomen (z zapytań DNS).**

Korzystając z usług takich jak poniższe, możesz również znaleźć **poprzednie adresy IP używane przez domeny i subdomeny**. Te adresy IP mogą nadal należeć do klienta (i mogą umożliwić znalezienie [**sposobów na obejście Cloudflare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md)).

- [**SecurityTrails**](https://securitytrails.com/) (dane historyczne DNS/IP wymagają płatnego planu)

Możesz też sprawdzić, które domeny wskazują na konkretny adres IP, korzystając z narzędzia [**hakip2host**](https://github.com/hakluke/hakip2host) lub internetowej usługi odwrotnego wyszukiwania adresów IP, takiej jak [**NetAPI**](https://netapi.com/lookup-ip/).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Wyszukiwanie podatności**

**Przeskanuj porty wszystkich adresów IP, które nie należą do sieci CDN** (ponieważ najprawdopodobniej nie znajdziesz tam niczego interesującego). W wykrytych uruchomionych usługach możesz **znaleźć podatności**.

**Znajdź** [**poradnik**](../pentesting-network/index.html) **na temat skanowania hostów.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Wyszukiwanie serwerów WWW

> Znaleźliśmy wszystkie firmy i ich zasoby, a także znamy zakresy adresów IP, domeny i subdomeny objęte zakresem. Czas poszukać serwerów WWW.

W poprzednich krokach prawdopodobnie przeprowadziłeś już **rozpoznanie wykrytych adresów IP i domen**, więc być może **znalazłeś już wszystkie potencjalne serwery WWW**. Jeśli jednak nie, teraz pokażemy kilka **szybkich sposobów na wyszukiwanie serwerów WWW** w obrębie zakresu.

Pamiętaj, że będzie to **ukierunkowane na wykrywanie aplikacji internetowych**, więc należy również **przeprowadzić skanowanie podatności** i **portów** (**jeśli zezwala na to zakres** ).

**Szybką metodę** wykrywania **otwartych portów** związanych z serwerami **WWW** przy użyciu [**masscan** znajdziesz tutaj](../pentesting-network/index.html#http-port-discovery).\
Innym przydatnym narzędziem do wyszukiwania serwerów WWW jest [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) oraz [**httpx**](https://github.com/projectdiscovery/httpx). Wystarczy przekazać listę domen, a narzędzie spróbuje połączyć się z portem 80 (http) i 443 (https). Możesz też wskazać inne porty do sprawdzenia:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Zrzuty ekranu**

Po wykryciu **wszystkich serwerów WWW** objętych zakresem (wśród **adresów IP** firmy oraz wszystkich jej **domen** i **subdomen**) prawdopodobnie **nie wiesz, od czego zacząć**. Uprośćmy więc sprawę i zacznijmy od zrobienia zrzutów ekranu wszystkich tych serwerów. Już samo **rzucenie okiem** na **stronę główną** może pomóc znaleźć **nietypowe** punkty końcowe, które są bardziej **podatne** na **luki w zabezpieczeniach**.

Do realizacji tego pomysłu możesz użyć [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) lub [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Możesz też użyć [**eyeballer**](https://github.com/BishopFox/eyeballer), aby przeanalizować wszystkie **zrzuty ekranu** i wskazać, **na których prawdopodobnie znajdują się luki w zabezpieczeniach**, a na których nie.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Zasoby w chmurze publicznej

Aby znaleźć potencjalne zasoby chmurowe należące do firmy, **zacznij od listy słów kluczowych identyfikujących tę firmę**. Na przykład w przypadku firmy kryptowalutowej możesz użyć takich słów jak: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Potrzebne będą też listy słów zawierające **popularne słowa używane w nazwach bucketów**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Następnie utwórz z tych słów **permutacje** (więcej informacji znajdziesz w sekcji [**Druga runda brute-force DNS**](#second-dns-bruteforce-round)).

Na podstawie powstałych list słów możesz użyć takich narzędzi jak [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **lub** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Pamiętaj, że szukając zasobów w chmurze, należy s**zukać czegoś więcej niż tylko bucketów w AWS**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Wyszukiwanie podatności**

Jeśli znajdziesz takie rzeczy jak **otwarte zasobniki lub ujawnione funkcje chmurowe** , powinieneś **uzyskać do nich dostęp** i sprawdzić, co oferują oraz czy możesz je wykorzystać.

## <span class="translation-source-anchor" id="emails"></span>Adresy e-mail

Mając w zakresie **domeny** i **subdomeny** , masz właściwie wszystko, czego **potrzebujesz, by zacząć szukać adresów e-mail**. Oto **API** i **narzędzia** , które najlepiej sprawdziły mi się przy wyszukiwaniu adresów e-mail firm:

- [**theHarvester**](https://github.com/laramies/theHarvester) – z API
- API [**https://hunter.io/**](https://hunter.io/) (wersja bezpłatna)
- API [**https://app.snov.io/**](https://app.snov.io/) (wersja bezpłatna)
- API [**https://minelead.io/**](https://minelead.io/) (wersja bezpłatna)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Wyszukiwanie podatności**

Adresy e-mail przydadzą się później do **łamania metodą brute force danych logowania do stron internetowych i usług uwierzytelniania** (takich jak SSH). Są też potrzebne do **ataków phishingowych**. Ponadto te API dostarczą jeszcze więcej **informacji o osobie** , do której należy adres e-mail, co jest przydatne w kampanii phishingowej.

## <span class="translation-source-anchor" id="credential-leaks"></span>Wycieki danych logowania

Mając **domeny,** **subdomeny** i **adresy e-mail** , możesz zacząć szukać danych logowania, które wyciekły w przeszłości i są powiązane z tymi adresami e-mail:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Wyszukiwanie podatności**

Jeśli znajdziesz **prawidłowe, ujawnione** dane logowania, będzie to bardzo łatwy sukces.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Wycieki sekretów

Wycieki danych logowania są związane z włamaniami do firm, podczas których **ujawniono i sprzedano poufne informacje**. Firmy mogą jednak paść ofiarą **innych wycieków** , których informacje nie znajdują się w tych bazach:

### <span class="translation-source-anchor" id="github-leaks"></span>Wycieki z GitHuba

Dane logowania i klucze API mogą wyciec do **publicznych repozytoriów** **firmy** lub **użytkowników** pracujących w tej firmie na GitHubie.\
Możesz użyć **narzędzia** [**Leakos**](https://github.com/carlospolop/Leakos), aby **pobrać** wszystkie **publiczne repozytoria** **organizacji** i jej **programistów** oraz uruchomić [**gitleaks**](https://github.com/gitleaks/gitleaks) automatycznie na ich zawartości.

**Leakos** można również wykorzystać do uruchomienia **gitleaks** na całym **tekście** dostarczonym przez przekazane mu **adresy URL** , ponieważ czasami **strony internetowe również zawierają sekrety**.

#### <span class="translation-source-anchor" id="github-dorks"></span>Dorki GitHuba

Sprawdź stronę [GitHub dorks and leaks](github-leaked-secrets.md), aby znaleźć potencjalne **dorki GitHuba** do przeszukania organizacji.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Wycieki w serwisach Paste

Czasami atakujący lub po prostu pracownicy **publikują treści firmowe w serwisach typu paste**. Mogą one zawierać **wrażliwe informacje**, ale nie muszą — mimo to warto ich szukać.\
Możesz użyć narzędzia [**Pastos**](https://github.com/carlospolop/Pastos), aby przeszukiwać jednocześnie ponad 80 serwisów typu paste.

### <span class="translation-source-anchor" id="google-dorks"></span>Wyszukiwanie zaawansowane w Google

Stare, ale jare Google Dorks są zawsze przydatne do wyszukiwania **ujawnionych informacji, których nie powinno tam być**. Jedynym problemem jest to, że [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) zawiera kilka **tysięcy** możliwych zapytań, których nie da się uruchomić ręcznie. Możesz więc wybrać 10 ulubionych albo skorzystać z **narzędzia takiego jak** [**Gorks**](https://github.com/carlospolop/Gorks) **, aby uruchomić je wszystkie**.

_Pamiętaj, że narzędzia próbujące przeszukać całą bazę za pomocą zwykłej przeglądarki Google nigdy nie skończą pracy, ponieważ Google bardzo szybko cię zablokuje._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Wyszukiwanie podatności**

Jeśli znajdziesz **ważne, wyciekłe** dane uwierzytelniające lub tokeny API, to bardzo łatwy sukces.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Podatności w publicznym kodzie

Jeśli okaże się, że firma udostępnia **kod open source** , możesz go **przeanalizować** i poszukać w nim **podatności** .

**W zależności od języka** możesz użyć różnych **narzędzi** ; zobacz listę [narzędzi do przeglądu kodu źródłowego](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Dostępne są również bezpłatne usługi umożliwiające **skanowanie publicznych repozytoriów**, na przykład:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Metodologia testów penetracyjnych aplikacji internetowych**](../../network-services-pentesting/pentesting-web/index.html)

**Większość podatności** wykrywanych przez łowców błędów znajduje się w **aplikacjach internetowych**, dlatego na tym etapie chciałbym omówić **metodologię testowania aplikacji internetowych**, i możesz [**znaleźć te informacje tutaj**](../../network-services-pentesting/pentesting-web/index.html).

Chciałbym również szczególnie zwrócić uwagę na sekcję [**Narzędzia open source do automatycznego skanowania aplikacji internetowych**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), ponieważ choć nie należy oczekiwać, że wykryją bardzo poważne podatności, przydają się do włączania ich do **procesów pracy, aby uzyskać wstępne informacje o aplikacjach internetowych.**

## <span class="translation-source-anchor" id="recapitulation"></span>Podsumowanie

> Gratulacje! Na tym etapie wykonałeś już **całą podstawową enumerację**. Tak, podstawową, ponieważ można przeprowadzić znacznie więcej enumeracji (później poznamy więcej sztuczek).

Zatem udało ci się już:

1. Znaleźć wszystkie **firmy** objęte zakresem
2. Znaleziono wszystkie **zasoby** należące do firm (i przeprowadzono skanowanie pod kątem podatności, jeśli mieściło się to w zakresie)
3. Znaleziono wszystkie **domeny** należące do firm
4. Znaleziono wszystkie **subdomeny** tych domen (czy możliwe jest przejęcie którejś z nich?)
5. Znaleziono wszystkie **adresy IP** (z **CDN-ami i bez nich**) objęte zakresem.
6. Znaleziono wszystkie **serwery WWW** i wykonano ich **zrzuty ekranu** (czy jest na nich coś dziwnego, co warto dokładniej zbadać?)
7. Znaleziono wszystkie **potencjalne zasoby chmury publicznej** należące do firmy.
8. **Adresy e-mail**, **wycieki danych uwierzytelniających** i **wycieki sekretów** , które mogą zapewnić **duży sukces niewielkim wysiłkiem**.
9. **Testy penetracyjne wszystkich znalezionych witryn**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**W pełni automatyczne narzędzia do rekonesansu**

Istnieje wiele narzędzi, które wykonują część opisanych działań w określonym zakresie.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) – nieco przestarzałe i nieaktualizowane



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Jason Haddix – Metodyka łowcy błędów v4.0: rekonesans](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Strażnik](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – O faviconach: od ikon przeglądarki po analizę powierzchni ataku](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Wykorzystanie favicon.ico w bug bounty, OSINT i nie tylko](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Odkrywanie domen za pomocą ataku korelacji czasowej na Certificate Transparency](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Pasywne przejęcie: wykrywanie (i emulowanie) kosztownej kampanii przejmowania subdomen](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: unikalna metoda enumeracji subdomen](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Kompletny proces wykrywania subdomen, część 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Pełne wykrywanie subdomen metodą brute force z użyciem zautomatyzowanego procesu Trickest, część 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – zrzut ekranu z wynikiem favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
