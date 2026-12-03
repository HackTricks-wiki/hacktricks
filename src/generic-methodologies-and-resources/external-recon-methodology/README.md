# <span class="translation-source-anchor" id="external-recon-methodology"></span>Mbinu ya Upelelezi wa Nje

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Ugunduzi wa vipengee

Kwa orodha iliyoainishwa ya miradi zaidi ya OSINT na ugunduzi wa wavuti, tazama [Zana na Rasilimali za Watu Wengine](../third-party-tools-and-resources.md#osint).

> Umeambiwa kwamba kila kitu kinachomilikiwa na kampuni fulani kiko ndani ya upeo, na unataka kubaini kampuni hii inamiliki nini hasa.

Lengo la awamu hii ni kupata **kampuni zote zinazomilikiwa na kampuni kuu** , kisha **vipengee** vyote vya kampuni hizo. Ili kufanya hivyo, tutafanya yafuatayo:<sup>[[1]](#references)</sup>

1. Tafuta ununuzi uliofanywa na kampuni kuu; hii itatupatia kampuni zilizo ndani ya upeo.
2. Tafuta ASN ya kila kampuni (ikiwa ipo); hii itatupatia masafa ya IP yanayomilikiwa na kila kampuni.
3. Tumia utafutaji wa reverse WHOIS kutafuta maingizo mengine (majina ya mashirika, vikoa...) yanayohusiana na la kwanza (hili linaweza kufanywa mara kwa mara).
4. Tumia mbinu nyingine kama vichujio vya shodan `org`na `ssl` kutafuta vipengee vingine (mbinu ya `ssl` inaweza kufanywa mara kwa mara).

Kwa mchakato wa kukabidhi kutoka kwenye vikoa vidogo vilivyotatuliwa hadi utambazaji wa HTTP na ugunduzi wa milango, tazama [Mbinu za Upimaji wa Kupenya](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Ununuzi**

Kwanza kabisa, tunahitaji kujua ni **kampuni gani nyingine zinazomilikiwa na kampuni kuu**.\
Chaguo moja ni kutembelea [https://www.crunchbase.com/](https://www.crunchbase.com), **kutafuta** **kampuni kuu**, kisha **kubofya** sehemu ya “**ununuzi**”. Hapo utaona kampuni nyingine zilizonunuliwa na kampuni kuu.\
Chaguo jingine ni kutembelea ukurasa wa **Wikipedia** wa kampuni kuu na kutafuta **ununuzi**.\
Kwa kampuni za umma, angalia **hati za SEC/EDGAR**, kurasa za **mahusiano na wawekezaji** , au rejista za kampuni za nchini (kwa mfano, **Companies House** nchini Uingereza).\
Kwa chati za kimataifa za kampuni na kampuni tanzu, jaribu **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) na hifadhidata ya **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> Sawa, kufikia hapa unapaswa kujua kampuni zote zilizo ndani ya upeo. Hebu tuone jinsi ya kupata vipengee vyake.

### <span class="translation-source-anchor" id="asns"></span>**ASN**

Nambari ya mfumo unaojiendesha (**ASN**) ni **nambari ya kipekee** inayotolewa kwa **mfumo unaojiendesha** (AS) na **Mamlaka ya Ugawaji wa Nambari za Intaneti (IANA)**.\
**AS** inajumuisha **vitalu** vya **anwani za IP** vilivyo na sera iliyobainishwa wazi ya kufikia mitandao ya nje, na husimamiwa na shirika moja ingawa huenda vikaundwa na waendeshaji kadhaa.

Ni vyema kubaini kama **kampuni imepewa ASN yoyote** ili kupata **masafa yake ya IP.** Itakuwa vyema kufanya **jaribio la udhaifu** dhidi ya **mashine** zote zilizo ndani ya **upeo** na **kutafuta vikoa** ndani ya IP hizi.\
Unaweza kutafuta kwa jina la kampuni, IP, au kikoa katika [https://bgp.he.net/](https://bgp.he.net) au [https://ipinfo.io/](https://ipinfo.io/).\
**Kulingana na eneo la kampuni, viungo hivi vinaweza kusaidia kupata data zaidi:** [**AFRINIC**](https://www.afrinic.net) **(Afrika),** [**Arin**](https://www.arin.net/about/welcome/region/)**(Amerika Kaskazini),** [**APNIC**](https://www.apnic.net) **(Asia),** [**LACNIC**](https://www.lacnic.net) **(Amerika ya Kusini),** [**RIPE NCC**](https://www.ripe.net) **(Ulaya). Hata hivyo, huenda taarifa zote** muhimu **(masafa ya IP na Whois)** tayari zinaonekana kwenye kiungo cha kwanza.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Pia, [**BBOT**](https://github.com/blacklanternsecurity/bbot) **hu** 
 jumlisha na kufupisha ASN kiotomatiki mwishoni mwa uchanganuzi.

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

Unaweza pia kupata masafa ya IP ya shirika ukitumia [ASNLookup](https://asnlookup.com/), ambayo ina kiwango cha API ya bure chenye mipaka.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Kutafuta udhaifu**

Kwa wakati huu tunajua **rasilimali zote zilizo ndani ya wigo**, kwa hivyo ikiwa una ruhusa unaweza kuendesha **kichanganuzi cha udhaifu** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) kwenye wapangishi wote.\
Pia, unaweza kuendesha [**uchanganuzi wa milango**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **au kutumia huduma kama** Shodan, Censys, au ZoomEye **ili kupata** milango iliyo wazi, **na kulingana na utakachogundua unapaswa** kuangalia katika kitabu hiki jinsi ya kufanya majaribio ya kupenya huduma mbalimbali zinazoweza kuwa zinaendeshwa.\
**Pia, inafaa kutaja kwamba unaweza pia kuandaa baadhi ya** orodha za majina ya watumiaji **na** manenosiri **chaguomsingi, kisha ujaribu** kutumia nguvu ya kubahatisha kwenye huduma ukitumia [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Vikoa

> Tunajua kampuni zote zilizo ndani ya wigo na rasilimali zake; ni wakati wa kutafuta vikoa vilivyo ndani ya wigo.

_Tafadhali kumbuka kuwa mbinu zinazopendekezwa hapa chini zinaweza pia kugundua vikoa vidogo, na taarifa hizo hazipaswi kupuuzwa._

Kwanza kabisa, unapaswa kutafuta **kikoa kikuu**(vikoa) cha kila kampuni. Kwa mfano, kwa _Tesla Inc._ kitakuwa _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**DNS ya kinyume**

Baada ya kupata masafa ya IP ya vikoa, unaweza kufanya **utafutaji wa kinyume wa DNS** kwenye IP hizo ili kupata vikoa zaidi vilivyo ndani ya upeo. Tumia seva ya DNS ya mlengwa au seva ya DNS inayojulikana sana (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Ili hili lifanye kazi, msimamizi lazima awashe PTR mwenyewe.\
Unaweza pia kutumia [SecurityTrails](https://securitytrails.com/) kupata taarifa hii, ingawa data ya kihistoria ya DNS inahitaji mpango wa kulipia.\
Kwa masafa makubwa, zana kama [**massdns**](https://github.com/blechschmidt/massdns) na [**dnsx**](https://github.com/projectdiscovery/dnsx) zinafaa kwa kuendesha kiotomatiki utafutaji wa kinyume na uongezaji wa taarifa.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Whois ya kinyume (mzunguko)**

Ndani ya **whois** unaweza kupata **taarifa** nyingi za kuvutia kama vile **jina la shirika**, **anwani**, **barua pepe**, nambari za simu... Lakini kinachovutia zaidi ni kwamba unaweza kupata **rasilimali zaidi zinazohusiana na kampuni** ukifanya **utafutaji wa reverse WHOIS kwa kutumia sehemu yoyote kati ya hizo** (kwa mfano, sajili nyingine za WHOIS ambako barua pepe hiyo hiyo inaonekana).\
Unaweza kutumia zana za mtandaoni kama:

- [https://ip.thc.org/](https://ip.thc.org/) - **Bila malipo** (Wavuti na API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Bila malipo**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Bila malipo**
- [https://www.whoxy.com/](https://www.whoxy.com) - Kiolesura cha wavuti **bila malipo** ; API ya kulipia.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Ya kulipia
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Si ya bure (utafutaji **100 wa bure** pekee)
- [https://www.domainiq.com/](https://www.domainiq.com) - Si ya bure
- [https://securitytrails.com/](https://securitytrails.com/) - Ufikiaji mdogo wa API bila malipo kwa DNS/subdomain za sasa; utafutaji wa kihistoria na wa reverse huhitaji mpango wa kulipia.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - Salio 500 za API bila malipo unapojisajili; baada ya hapo ni ya kulipia.

Unaweza kufanyia kazi hii kiotomatiki kwa kutumia [**DomLink** ](https://github.com/vysecurity/DomLink)(unahitaji ufunguo wa API wa whoxy).\
Unaweza pia kugundua baadhi ya rekodi za reverse WHOIS kiotomatiki kwa kutumia [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Kumbuka kwamba unaweza kutumia mbinu hii kugundua majina zaidi ya vikoa kila unapopata kikoa kipya.**

### <span class="translation-source-anchor" id="trackers"></span>**Vifuatiliaji**

Ukipata **kitambulisho kilekile cha kifuatiliaji kilekile** kwenye kurasa 2 tofauti, unaweza kudhani kwamba **kurasa zote mbili** **zinasimamiwa na timu ileile**.\
Kwa mfano, ukiona **kitambulisho kilekile cha Google Analytics** au **kitambulisho kilekile cha Adsense** kwenye kurasa kadhaa.

Kuna kurasa na zana kadhaa zinazokuwezesha kutafuta kwa kutumia vifuatiliaji hivi na vingine:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - Huduma ya wavuti na API ya **kulipia** ([bei](https://www.stackscan.com/pricing)); kwa sasa hakuna mpango wa bure unaotangazwa. Tumia rasilimali yoyote inayotolewa kutafuta uhusiano, si vitambulisho vya vifuatiliaji pekee: njia ya hati, jina la kifurushi kinachopangishwa kwenye seva yako, au seva pangishi ambako rasilimali inapakuliwa, na upate kila tovuti inayokitumia.

API hurejesha teknolojia zinazotumiwa na kikoa kimoja, jambo linalofaa kuthibitisha kuwa rasilimali inayochunguzwa inahusiana na mfumo huo huo:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Hurejesha kila teknolojia iliyotambuliwa pamoja na kategoria yake. Kwa sasa utafutaji wa uhusiano wa rasilimali unapatikana kwenye wavuti pekee; API inatoa utafutaji kwa kila kikoa.

### <span class="translation-source-anchor" id="favicon"></span>**Ikoni ya favicon**

Je, unajua kwamba tunaweza kupata vikoa na vikoa vidogo vinavyohusiana na lengo letu kwa kutafuta heshi sawa ya ikoni ya favicon? Hivi ndivyo hasa zana ya [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) iliyotengenezwa na [@m4ll0k2](https://twitter.com/m4ll0k2) hufanya. Hivi ndivyo ya kuitumia:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Matokeo ya Favihash yaliyotumika kugundua vikoa vinavyotumia heshi sawa ya favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Kwa ufupi, favihash itaturuhusu kugundua vikoa vyenye heshi ya ikoni ya favicon inayofanana na ya lengo letu.

![Matokeo ya favihash yaliyotumika kugundua vikoa vyenye heshi sawa ya favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Tumia heshi ya favicon inayojulikana kama kigezo cha kutafuta kwenye Shodan au FOFA ili kupata matukio mengine yaliyo wazi ya teknolojia hiyo hiyo.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Hivi ndivyo unavyoweza **kukokotoa heshi ya favicon** ya tovuti (MMH3 juu ya baiti za favicon zilizo **msimbo wa base64** ):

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

Unaweza pia kupata heshi za favicon kwa wingi ukitumia [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`) na kisha kutumia matokeo hayo kutafuta kwenye Shodan/Censys.

Chukulia alama za utambulisho za favicon kama vidokezo, na uzihakiki kwa kutumia viashiria vinavyoizunguka.<sup>[[3]](#references)[[4]](#references)</sup>

- **Chukulia heshi kama kiashiria, si uthibitisho**: MMH3 ni fupi; migongano ya heshi, ikoni zinazotumiwa tena, na udanganyifu wa makusudi vinawezekana.
- **Chunguza zaidi ya** `/favicon.ico`: kagua njia za mfumo wa uundaji/build, faili za manifest, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, URL za data zilizo ndani ya mstari, na tagi za HTML `<link rel="icon">`.
- **Huenda vipengee tuli bado vinaweza kufikiwa hata vikiwa nyuma ya vidhibiti vya WAF/SSO/IdP**: omba ikoni moja kwa moja na ukague `ETag`, `Last-Modified`, uelekezaji upya na vichwa vya akiba.
- **Hakiki matokeo yanayolingana kwa kutumia viashiria vinavyoizunguka**: linganisha kichwa, heshi ya HTML/sehemu ya mwili, vichwa, majina ya mada za cheti cha TLS/SAN, vipengele vya bidhaa na milango iliyo wazi.
- **Panga kulingana na heshi ya HTML/sehemu ya mwili**: kiolezo thabiti huimarisha alama ya utambulisho; violezo tofauti huashiria ikoni ya jumla au inayoshirikiwa.
- **Chukulia heshi inayoonekana katika saini, milango na bidhaa zisizohusiana kuwa huenda ni ya honeypot au kishikilia nafasi.**
- **Kwa malengo yenye utata, linganisha ukurasa halisi na njia isiyokuwepo** kama vile `/_favicon_probe_<8-hex>`; majibu yanayofanana ya upangishaji au ukurasa wa maegesho yanaweza kueleza matumizi ya ikoni hiyo hiyo.
- **Anza uchunguzi wa awali kwa kutumia kanuni za utambuzi za Nuclei au seti za data za umma** zinazohusisha heshi za favicon na bidhaa na CPE.
- **Kumbuka pengo la ufunikaji linalotokana na kuzingatia IP**: sehemu zinazoelekezwa kupitia CDN, zinazotumia uelekezaji wa SNI au anycast, na zinazopatikana kupitia vikoa pekee huenda zisiwepo kwenye seti za data zinazofanana na Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Hakimiliki / Mfuatano wa kipekee**

Tafuta ndani ya kurasa za wavuti **mifuatano inayoweza kushirikiwa na tovuti tofauti ndani ya shirika moja**. **Mfuatano wa hakimiliki** unaweza kuwa mfano mzuri. Kisha tafuta mfuatano huo kwenye **Google**, kwenye **vivinjari** vingine au hata kwenye **Shodan**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Muda wa CRT**

Ni kawaida kuwa na kazi ya cron kama vile

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

ili kufanya upya vyeti vyote kwenye seva kwa wakati mmoja. Kulinganisha mihuri ya muda ya vyeti au nafasi katika kumbukumbu za uwazi wa vyeti kunaweza kufichua vikoa vinavyohusiana.<sup>[[6]](#references)</sup>

Tumia pia kumbukumbu za **uwazi wa vyeti** moja kwa moja:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Taarifa za DMARC za barua pepe

Unaweza kutumia tovuti kama [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) au zana kama [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) ili kupata **vikoa na vikoa vidogo vinavyoshiriki taarifa zilezile za DMARC**.\
Huduma nyingine muhimu ni [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Utekaji wa kupita kiasi**

Rekodi ya A iliyoachwa inaweza kufikiwa tena mtoa huduma wa wingu anapokabidhi upya anwani ya IP. Utafiti uliorejelewa unaonyesha mtiririko wa kazi wa kutumia fursa hii kwa kuanzisha instance na kulinganisha anwani yake na data ya DNS tulivu; jaribu hali za utekaji ndani ya wigo ulioidhinishwa pekee.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Njia nyingine**

Rudia hatua zinazofaa za ugunduzi kila unapopata kikoa kipya: kila matokeo yanaweza kufichua majina zaidi ya cheti, uhusiano wa DNS tulivu, ulinganifu wa favicon na vitambulisho vya mashirika ambavyo havikuonekana kwenye kikoa cha awali.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Kwa kuwa tayari unajua jina la shirika linalomiliki nafasi ya IP, unaweza kutafuta data hiyo kwenye Shodan kwa kutumia: `org:"Tesla, Inc."` Kagua seva pangishi zilizopatikana ili kuona vikoa vipya visivyotarajiwa kwenye cheti cha TLS.

Unaweza kufikia **cheti cha TLS** cha ukurasa mkuu wa wavuti, kupata **jina la Shirika** kisha utafute jina hilo ndani ya **vyeti vya TLS** vya kurasa zote za wavuti zinazojulikana na **Shodan** kwa kutumia kichujio: `ssl:"Tesla Motors"` au utumie zana kama [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)ni zana inayotafuta **vikoa vinavyohusiana** na kikoa kikuu pamoja na **vikoa vidogo** vyake; inavutia sana.

**DNS tulivu / DNS ya kihistoria**

Data ya DNS tulivu ni nzuri kwa kutafuta **rekodi za zamani na zilizosahaulika** ambazo bado zinaelekezwa au zinaweza kutekwa. Angalia:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Kutafuta udhaifu**

Angalia uwezekano wa [kuteka kikoa](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Huenda kampuni fulani **inatumia kikoa fulani** lakini **imepoteza umiliki wake**. Kisajili tu (ikiwa ni nafuu vya kutosha) kisha uijulishe kampuni.

Ukipata **kikoa chochote chenye IP tofauti** na zile ambazo tayari umepata wakati wa ugunduzi wa rasilimali, unapaswa kufanya **uchanganuzi wa msingi wa udhaifu** (kwa kutumia Nessus au OpenVAS) na [**uchanganuzi wa milango**](../pentesting-network/index.html#discovering-hosts-from-the-outside) kwa kutumia **nmap/masscan/shodan**. Kulingana na huduma zinazoendeshwa, unaweza kupata katika **kitabu hiki mbinu za "kuzishambulia"**.\
_Kumbuka kwamba wakati mwingine kikoa hupangishwa kwenye IP isiyodhibitiwa na mteja, kwa hiyo hakijajumuishwa kwenye wigo; kuwa mwangalifu._

## <span class="translation-source-anchor" id="subdomains"></span>Vikoa vidogo

> Tunajua kampuni zote zilizo ndani ya wigo, rasilimali zote za kila kampuni na vikoa vyote vinavyohusiana na kampuni hizo.

Ni wakati wa kutafuta vikoa vidogo vyote vinavyowezekana vya kila kikoa kilichopatikana.

> [!TIP]
> Kumbuka kwamba baadhi ya zana na mbinu za kutafuta vikoa zinaweza pia kusaidia kutafuta vikoa vidogo

### **DNS**

Hebu tujaribu kupata **vikoa vidogo** kutoka kwenye rekodi za **DNS** . Tunapaswa pia kujaribu **Uhamishaji wa Eneo** (Ikiwa kuna uwezekano wa kuathiriwa, unapaswa kuripoti).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Kwa API na mifumo inayohusu miundombinu, sifa, rekodi za uvunjaji wa data na uboreshaji wa taarifa zaidi ya ugunduzi wa vikoa vidogo, angalia [Katalogi ya API za Upelelezi na Taarifa za Tishio](reconnaissance-and-threat-intelligence-apis.md).

Njia ya haraka zaidi ya kupata vikoa vidogo vingi ni kutafuta katika vyanzo vya nje. **Zana** zinazotumika zaidi ni hizi (kwa matokeo bora zaidi, sanidi funguo za API):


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

Kuna **zana/API nyingine za kuvutia** ambazo, hata kama hazijabobea moja kwa moja katika kutafuta vikoa vidogo, zinaweza kuwa muhimu katika kuvipata, kama vile:

- [**IP.THC.ORG**](https://ip.thc.org) API ya bure

```bash
curl https://ip.thc.org/tesla.com
```

- [**API ya bure ya AnubisDB**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) API ya bure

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

- [**gau**](https://github.com/lc/gau)**:** hupata URL zinazojulikana kutoka AlienVault's Open Threat Exchange, Wayback Machine na Common Crawl kwa kikoa chochote.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Huchunguza wavuti kutafuta faili za JS na kutoa vikoa vidogo kutoka humo.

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

- [**Kifutaji cha vikoa vidogo cha Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) hutoa ufikiaji mdogo wa API bila malipo kwa data ya sasa ya DNS na vikoa vidogo; data ya kihistoria ya DNS/IP inahitaji mpango wa kulipia.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Mradi huu hutoa **vikoa vidogo vyote vinavyohusiana na programu za bug bounty bila malipo**. Unaweza pia kufikia data hii kwa kutumia [chaospy](https://github.com/Moaaz-0x/chaospy) au hata kufikia wigo unaotumiwa na mradi huu [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Unaweza kupata **ulinganisho** wa zana nyingi kati ya hizi hapa: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Kubashiri DNS kwa nguvu**

Hebu tujaribu kupata **vikoa vidogo** vipya kwa kubashiri kwa nguvu seva za DNS kwa kutumia majina yanayowezekana ya vikoa vidogo.

Kwa hatua hii utahitaji **orodha za maneno za vikoa vidogo vya kawaida kama**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Pia, utahitaji anwani za IP za visuluhishi vizuri vya DNS. Ili kutengeneza orodha ya visuluhishi vya DNS vinavyoaminika, unaweza kupakua visuluhishi kutoka [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) na kutumia [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) kuvichuja. Au unaweza kutumia: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Zana zinazopendekezwa zaidi za kubashiri DNS kwa nguvu ni:

- [**massdns**](https://github.com/blechschmidt/massdns): Hii ndiyo zana ya kwanza iliyoweza kubashiri DNS kwa nguvu kwa ufanisi. Ni ya haraka sana, hata hivyo inaweza kutoa matokeo chanya ya uongo.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Nafikiri hii hutumia kisuluhishi kimoja tu.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) ni kifungashio cha `massdns`, kilichoandikwa kwa Go, kinachokuwezesha kuorodhesha vikoa vidogo halali kwa kutumia ubashiri wa nguvu, na pia kutatua vikoa vidogo kwa kushughulikia wildcard na kusaidia kwa urahisi ingizo na matokeo.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Pia hutumia `massdns`.

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) hutumia asyncio kubashiri kwa nguvu majina ya vikoa kwa njia ya usiasinkroni.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Raundi ya pili ya kubashiri DNS kwa nguvu

Baada ya kupata vikoa vidogo kupitia vyanzo huria na ubashiri wa nguvu, unaweza kuzalisha mabadiliko ya vikoa vidogo vilivyopatikana ili kujaribu kupata vingine zaidi. Zana kadhaa zinafaa kwa kusudi hili:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** Ukipewa vikoa na vikoa vidogo, huzalisha michanganyiko yake.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Ukipewa vikoa na vikoa vidogo, huzalisha michanganyiko yake.
  - Unaweza kupata **orodha ya maneno** ya michanganyiko ya goaltdns [**hapa**](https://github.com/subfinder/goaltdns/blob/master/words.txt).

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Kwa kupewa vikoa na vikoa vidogo, huzalisha mchanganyiko. Ikiwa faili la mchanganyiko halijaainishwa, gotator itatumia faili lake yenyewe.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Mbali na kuzalisha mchanganyiko wa vikoa vidogo, inaweza pia kujaribu kuvitatua (lakini ni bora kutumia zana zilizotajwa hapo awali).
  - Unaweza kupata **orodha ya maneno** ya mchanganyiko wa altdns [**hapa**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Zana nyingine ya kutengeneza mchanganyiko, kufanya mabadiliko na kurekebisha vikoa vidogo. Zana hii hutumia mbinu ya kujaribu michanganyiko yote ya matokeo (haitumii DNS wildcard).
  - Unaweza kupata orodha ya maneno ya mchanganyiko wa dmut [**hapa**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** Kwa kutegemea kikoa, **huzalisha majina mapya yanayowezekana ya vikoa vidogo** kwa kutumia ruwaza zilizoainishwa ili kujaribu kugundua vikoa vidogo zaidi.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Uzalishaji mahiri wa mchanganyiko

- [**regulator**](https://github.com/cramppet/regulator): Hujifunza ruwaza zinazofanana na regex kutoka kwenye vikoa vidogo vilivyogunduliwa na huzalisha majina yanayoweza kutatuliwa.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ ni kififuzaji cha kulazimisha vikoa vidogo, kilichounganishwa na algoriti rahisi sana lakini yenye ufanisi inayoongozwa na majibu ya DNS. Hutumia seti ya data ya ingizo iliyotolewa, kama vile orodha ya maneno maalum au rekodi za kihistoria za DNS/TLS, ili kuunda kwa usahihi majina zaidi ya vikoa yanayohusiana na kuyaendeleza zaidi kwa mzunguko kulingana na taarifa zilizokusanywa wakati wa uchanganuzi wa DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Mtiririko wa Kazi wa Ugunduzi wa Vikoa Vidogo**

Mifano ya mtiririko wa kazi wa Trickest huunganisha OSINT, kulazimisha DNS na hatua za mchanganyiko ili kuorodhesha vikoa vidogo kwa njia inayoweza kurudiwa.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / Wenyeji Pepe**

Ikiwa umepata anwani ya IP iliyo na **ukurasa mmoja au kadhaa wa wavuti** unaohusiana na vikoa vidogo, unaweza kujaribu **kutafuta vikoa vingine vidogo vyenye tovuti kwenye IP hiyo** kwa kutafuta vikoa vya IP hiyo katika **vyanzo vya OSINT** au kwa **kujaribu kwa nguvu majina ya vikoa ya VHost kwenye IP hiyo**.

#### OSINT

Unaweza kupata baadhi ya **VHosts kwenye IP kwa kutumia** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **au API nyingine**.

**Kulazimisha kwa Nguvu**

Ikiwa unashuku kuwa kikoa kidogo kinaweza kufichwa kwenye seva ya wavuti, unaweza kujaribu kukitafuta kwa nguvu:

Kwa vhosts zinazotegemea jina, fuzz kichwa cha `Host` na utumie urekebishaji wa kiotomatiki wa ffuf kuchuja jibu chaguomsingi.<sup>[[2]](#references)</sup>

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
> Kwa mbinu hii unaweza hata kufikia sehemu za ndani/zilizofichwa.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Kulazimisha CORS**

Wakati mwingine utakutana na kurasa zinazorejesha tu kichwa _**Access-Control-Allow-Origin**_ pale kikoa/kikoa kidogo halali kinapowekwa kwenye kichwa cha _**Origin**_ . Katika hali hizi, unaweza kutumia tabia hii vibaya ili **kugundua** **vikoa vidogo** vipya.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Kulazimisha Ndoo**

Unapotafuta **vikoa vidogo** , angalia kama **vinaelekeza** kwenye aina yoyote ya **bucket**, na katika hali hiyo [**kagua ruhusa**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Pia, kwa kuwa kufikia hatua hii utakuwa unajua vikoa vyote vilivyo ndani ya wigo, jaribu [**kubashiri kwa nguvu majina ya bucket yanayowezekana na kukagua ruhusa**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Ufuatiliaji**

Unaweza **kufuatilia** ikiwa **vikoa vidogo vipya** vya kikoa vinaundwa kwa kufuatilia Kumbukumbu za **Certificate Transparency** , kama [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)inavyofanya.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Kutafuta udhaifu**

Kagua uwezekano wa [**kudukua umiliki wa kikoa kidogo**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Ikiwa **kikoa kidogo** kinaelekeza kwenye **S3 bucket**, [**kagua ruhusa**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Ukikuta **kikoa kidogo chenye IP tofauti** na zile ulizopata tayari katika ugunduzi wa mali, unapaswa kufanya **uchanganuzi wa msingi wa udhaifu** (kwa kutumia Nessus au OpenVAS) na [**uchanganuzi wa milango**](../pentesting-network/index.html#discovering-hosts-from-the-outside) kwa kutumia **nmap/masscan/shodan**. Kulingana na huduma zinazoendeshwa, unaweza kupata katika **kitabu hiki mbinu za "kuzishambulia"**.\
_Kumbuka kwamba wakati mwingine kikoa kidogo hupangishwa kwenye IP ambayo haidhibitiwi na mteja, kwa hiyo haiko ndani ya wigo; kuwa mwangalifu._

## <span class="translation-source-anchor" id="ips"></span>IP

Katika hatua za mwanzo huenda **ulipata baadhi ya safu za IP, vikoa na vikoa vidogo**.\
Ni wakati wa **kukusanya IP zote kutoka kwenye safu hizo** na za **vikoa/vikoa vidogo (maswali ya DNS).**

Kwa kutumia huduma kama zifuatazo, unaweza pia kupata **IP zilizotumiwa awali na vikoa na vikoa vidogo**. Huenda IP hizi bado zinamilikiwa na mteja (na zinaweza kukuwezesha kupata [**njia za kupita CloudFlare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md))

- [**SecurityTrails**](https://securitytrails.com/) (data za kihistoria za DNS/IP zinahitaji mpango wa kulipia)

Unaweza pia kutafuta vikoa vinavyoelekeza kwenye anwani mahususi ya IP kwa kutumia zana ya [**hakip2host**](https://github.com/hakluke/hakip2host) au huduma ya mtandaoni ya kutafuta IP kinyume kama vile [**NetAPI**](https://netapi.com/lookup-ip/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Kutafuta udhaifu**

**Changanua milango ya IP zote zisizo za CDN** (kwa kuwa kuna uwezekano mkubwa hutapata chochote cha kuvutia humo). Katika huduma zinazoendeshwa ambazo zimegunduliwa, unaweza **kupata udhaifu**.

**Pata** [**mwongozo**](../pentesting-network/index.html) **wa jinsi ya kuchanganua wapangishaji.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Utafutaji wa seva za wavuti

> Tumepata kampuni zote na mali zake, na tunajua safu za IP, vikoa na vikoa vidogo vilivyo ndani ya wigo. Ni wakati wa kutafuta seva za wavuti.

Katika hatua zilizotangulia huenda tayari ulifanya **uchunguzi wa IP na vikoa vilivyogunduliwa**, kwa hiyo huenda **tayari umepata seva zote za wavuti zinazowezekana**. Hata hivyo, kama bado hujazipata, sasa tutaangalia **mbinu za haraka za kutafuta seva za wavuti** ndani ya wigo.

Tafadhali kumbuka kuwa hili litaelekezwa kwenye **ugunduzi wa programu za wavuti**, kwa hivyo unapaswa **kuchunguza udhaifu** na **kuchanganua milango** pia (**ikiwa imekubaliwa** na wigo).

**Njia ya haraka** ya kugundua **milango iliyo wazi** inayohusiana na seva za **wavuti** kwa kutumia [**masscan** inaweza kupatikana hapa](../pentesting-network/index.html#http-port-discovery).\
Zana nyingine rahisi ya kutafuta seva za wavuti ni [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) na [**httpx**](https://github.com/projectdiscovery/httpx). Unapitisha tu orodha ya vikoa, kisha itajaribu kuunganisha kwenye mlango wa 80 (http) na 443 (https). Zaidi ya hayo, unaweza kubainisha ijaribu milango mingine:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Picha za skrini**

Kwa kuwa sasa umegundua **seva zote za wavuti** zilizopo ndani ya wigo (miongoni mwa **anwani za IP** za kampuni na **vikoa** na **vikoa vidogo** vyote), huenda **hujui pa kuanzia**. Kwa hiyo, tufanye iwe rahisi na tuanze kwa kupiga picha za skrini za zote. Kwa **kuangalia tu** **ukurasa mkuu** , unaweza kupata sehemu za mwisho **zisizo za kawaida** ambazo zina **uwezekano mkubwa** wa kuwa **na udhaifu**.

Ili kutekeleza wazo lililopendekezwa, unaweza kutumia [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) au [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Zaidi ya hayo, unaweza kutumia [**eyeballer**](https://github.com/BishopFox/eyeballer) kuchanganua **picha zote za skrini** ili ikuambie **ni zipi huenda zina udhaifu** na zipi hazina.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Rasilimali za Wingu za Umma

Ili kupata rasilimali za wingu zinazoweza kuwa za kampuni, unapaswa **kuanza na orodha ya maneno muhimu yanayotambulisha kampuni hiyo**. Kwa mfano, kwa kampuni ya sarafu-fiche unaweza kutumia maneno kama vile: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Utahitaji pia orodha za maneno za **maneno ya kawaida yanayotumiwa kwenye ndoo**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Kisha, kwa kutumia maneno hayo, unapaswa kutengeneza **mchanganyiko wa vibadala** (angalia [**Uvamizi wa Nguvu za Kikatili wa DNS katika Raundi ya Pili**](#second-dns-bruteforce-round) kwa maelezo zaidi).

Kwa orodha za maneno zitakazopatikana, unaweza kutumia zana kama vile [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **au** [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Kumbuka kuwa unapotafuta rasilimali za Wingu, unapaswa t**afuta zaidi ya ndoo za AWS pekee**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Kutafuta udhaifu**

Ukipata vitu kama **ndoo zilizo wazi au cloud functions zilizowekwa wazi** , unapaswa **kuzifikia** na ujaribu kuona zinakupa nini na kama unaweza kuzitumia vibaya.

## <span class="translation-source-anchor" id="emails"></span>Barua pepe

Ukiwa na **vikoa** na **vikoa vidogo** vilivyo ndani ya wigo, kimsingi una kila kitu **unachohitaji ili kuanza kutafuta barua pepe**. Hizi ndizo **API** na **zana** ambazo zimenifaa zaidi kutafuta barua pepe za kampuni:

- [**theHarvester**](https://github.com/laramies/theHarvester) - zenye API
- API ya [**https://hunter.io/**](https://hunter.io/) (toleo lisilolipishwa)
- API ya [**https://app.snov.io/**](https://app.snov.io/) (toleo lisilolipishwa)
- API ya [**https://minelead.io/**](https://minelead.io/) (toleo lisilolipishwa)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Kutafuta udhaifu**

Barua pepe zitakusaidia baadaye **kujaribu kwa nguvu kuingia kwenye tovuti na huduma za uthibitishaji** (kama vile SSH). Pia, zinahitajika kwa ajili ya **mashambulizi ya hadaa**. Zaidi ya hayo, API hizi zitakupa **taarifa zaidi kuhusu mtu** aliye nyuma ya barua pepe, ambazo zitasaidia katika kampeni ya hadaa.

## <span class="translation-source-anchor" id="credential-leaks"></span>Uvujaji wa vitambulisho

Ukiwa na **vikoa,** **vikoa vidogo** na **barua pepe** , unaweza kuanza kutafuta vitambulisho vilivyovuja hapo awali vinavyohusiana na barua pepe hizo:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Kutafuta udhaifu**

Ukipata vitambulisho **halali vilivyovuja** , hili ni jambo rahisi sana kufanikisha.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Uvujaji wa siri

Uvujaji wa vitambulisho unahusiana na udukuzi wa kampuni ambapo **taarifa nyeti zilivuja na kuuzwa**. Hata hivyo, kampuni zinaweza kuathiriwa na **uvujaji mwingine** ambao taarifa zake hazipo kwenye hifadhidata hizo:

### <span class="translation-source-anchor" id="github-leaks"></span>Uvujaji wa GitHub

Vitambulisho na API vinaweza kuvuja katika **hazina za umma** za **kampuni** au za **watumiaji** wanaofanya kazi katika kampuni hiyo ya GitHub.\
Unaweza kutumia **zana** ya [**Leakos**](https://github.com/carlospolop/Leakos) ili **kupakua** hazina zote **za umma** za **shirika** na za **watengenezaji wake** , kisha uendeshe [**gitleaks**](https://github.com/gitleaks/gitleaks) juu yake kiotomatiki.

**Leakos** pia inaweza kutumiwa kuendesha **gitleaks** kwenye **maandishi** yote yanayotolewa na **URL zilizopitishwa** , kwani wakati mwingine **kurasa za wavuti pia huwa na siri**.

#### <span class="translation-source-anchor" id="github-dorks"></span>Dorks za GitHub

Angalia [ukurasa wa dorks na uvujaji wa GitHub](github-leaked-secrets.md) ili kupata **dorks za GitHub** zinazoweza kutumika kutafuta ndani ya shirika.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Uvujaji kwenye Pastes

Wakati mwingine washambuliaji au wafanyakazi tu **huchapisha maudhui ya kampuni kwenye tovuti za kubandika maandishi**. Huenda yakawa na **maelezo nyeti** au yasiwe nayo, lakini kuyatafuta kunavutia sana.\
Unaweza kutumia zana ya [**Pastos**](https://github.com/carlospolop/Pastos) kutafuta kwenye tovuti zaidi ya 80 za kubandika maandishi kwa wakati mmoja.

### <span class="translation-source-anchor" id="google-dorks"></span>Utafutaji wa Google Dorks

Google dorks za zamani lakini bado zenye manufaa husaidia kila mara kupata **maelezo yaliyowekwa wazi ambayo hayakupaswa kuwepo hapo**. Tatizo pekee ni kwamba [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) ina **maelfu kadhaa** ya hoja zinazowezekana ambazo huwezi kuendesha mwenyewe. Kwa hiyo, unaweza kuchagua 10 unazopenda, au utumie **zana kama** [**Gorks**](https://github.com/carlospolop/Gorks) **kuzitekeleza zote**.

_Kumbuka kwamba zana zinazojaribu kuendesha hifadhidata yote kwa kutumia kivinjari cha kawaida cha Google hazitamaliza kamwe, kwa kuwa Google itakuzuia haraka sana._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Kutafuta udhaifu**

Ukipata vitambulisho vya kuingia au tokeni za API **zilizovuja na ambazo ni halali** , huo ni ushindi rahisi sana.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Udhaifu katika msimbo wa umma

Ukigundua kuwa kampuni ina **msimbo wa chanzo huria** , unaweza **kuuchanganua** na kutafuta **udhaifu** ndani yake.

**Kulingana na lugha** , kuna **zana** mbalimbali unazoweza kutumia; tazama orodha ya [zana za kukagua msimbo wa chanzo](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Pia kuna huduma za bila malipo zinazokuruhusu **kuchanganua hazina za umma**, kama vile:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Mbinu ya upimaji wa kupenya kwenye wavuti**](../../network-services-pentesting/pentesting-web/index.html)

**Udhaifu mwingi** unaopatikana na wawindaji wa hitilafu upo ndani ya **programu za wavuti**, kwa hiyo katika hatua hii ningependa kuzungumzia **mbinu ya kupima programu za wavuti**, na unaweza [**kupata maelezo haya hapa**](../../network-services-pentesting/pentesting-web/index.html).

Pia ningependa kutaja hasa sehemu ya [**Zana huria za vichanganuzi otomatiki vya wavuti**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), kwani ingawa hupaswi kutarajia zipate udhaifu nyeti sana, zinafaa kujumuishwa katika **mifuatano ya kazi ili kupata taarifa za awali kuhusu wavuti.**

## <span class="translation-source-anchor" id="recapitulation"></span>Muhtasari

> Hongera! Kufikia hatua hii tayari umekamilisha **ugunduzi wote wa msingi**. Ndiyo, ni wa msingi kwa sababu kuna ugunduzi mwingi zaidi unaoweza kufanywa (tutaona mbinu zaidi baadaye).

Kwa hiyo tayari umefanya yafuatayo:

1. Umepata **kampuni** zote zilizo ndani ya wigo
2. Yalipata **vipengee** vyote vya kampuni (na fanya uchunguzi wa udhaifu ikiwa uko ndani ya wigo)
3. Yalipata **vikoa** vyote vinavyomilikiwa na kampuni
4. Yalipata **vikoa vidogo** vyote vya vikoa (je, kuna uwezekano wa mtu kuchukua udhibiti wa kikoa kidogo?)
5. Yalipata **anwani zote za IP** (kutoka na **zisizotoka kwenye CDN**) zilizo ndani ya wigo.
6. Yalipata **seva zote za wavuti** na kupiga **picha za skrini** zake (kuna jambo lisilo la kawaida linalostahili kuchunguzwa kwa kina?)
7. Yalipata **vipengee vyote vya kompyuta ya wingu vinavyoweza kuwa vya umma** vinavyomilikiwa na kampuni.
8. **Barua pepe**, **uvujaji wa vitambulisho vya kuingia**, na **uvujaji wa siri** vinavyoweza kukupa **ushindi mkubwa kwa urahisi sana**.
9. **Kupima usalama wa wavuti zote ulizopata**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Zana za Kiotomatiki za Upelelezi Kamili**

Kuna zana kadhaa zinazoweza kutekeleza baadhi ya hatua zilizopendekezwa katika wigo fulani.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Imechakaa kidogo na haijasasishwa



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Jason Haddix – Mbinu ya Mwindaji wa Hitilafu v4.0: Toleo la Upelelezi](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Mlinzi](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Kuhusu Favicon: Kutoka Aikoni za Kivinjari hadi Taarifa za Kijasusi za Eneo la Mashambulizi](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Kutumia favicon.ico kama Silaha kwa BugBounties, OSINT na Mengineyo](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Kugundua Vikoa kupitia Shambulio la Ulinganifu wa Wakati kwenye Uwazi wa Vyeti](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Uchukuaji wa Udhibiti wa Kivivu: Kufichua (na Kuiga) Kampeni Ghali ya Uchukuaji wa Kikoa Kidogo](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: Mbinu ya Kipekee ya Kuhesabu Vikoa Vidogo](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Mchakato Kamili wa Kugundua Vikoa Vidogo, Sehemu ya 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Ugunduzi Kamili wa Vikoa Vidogo kwa Kutumia Mbinu ya Brute Force kupitia Mchakato Otomatiki wa Trickest, Sehemu ya 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – Picha ya skrini ya matokeo ya favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
