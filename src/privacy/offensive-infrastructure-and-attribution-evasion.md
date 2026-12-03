# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Ofanzivna infrastruktura i izbegavanje atribucije

{{#include ../banners/hacktricks-training.md}}

Operater retko postiže značajnu anonimnost pomoću samo jednog proksija. Prave kampanje grade **graf razdvajanja**: operater pristupa čvoru za pristup, čvorovi za prosleđivanje skrivaju taj čvor od izlaznog čvora, preusmerivači štite stvarni C2, a jednokratna imena upućuju na javnu ivicu.

Koristite [Katalog tehnika za anonimni pristup internetu](anonymous-internet-access-techniques.md) za standardizovan pregled prednosti, nedostataka, primene i detekcije za svaki put. Ova stranica detaljnije obrađuje sastavljanje protivničke infrastrukture.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

Zato je poslednja adresa koju vidi cilj dokaz o putanji, a ne dokaz o tome ko je upravljao tastaturom. MITRE povezuje glavne komponente sa tehnikama Acquire Infrastructure (T1583), Compromise Infrastructure (T1584), Proxy (T1090), Dynamic Resolution (T1568) i Web Service (T1102).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Klase infrastrukture

| Klasa | Zašto je akter koristi | Dugotrajna izloženost | Najbolja tačka oslonca za odbranu |
|---|---|---|---|
| Iznajmljeni VPS/oblak | Brz, predvidljiv, dostupan preko mreže, lako se ponovo uspostavlja | istorija zakupca, naplate, kontrolne konzole, izvornih prijava i imidža | događaji na nalogu/kontrolnoj ravni i ponavljajući otisak servera |
| Komercijalni VPN/Tor | Veliki skup zajedničkih izlaznih adresa; bez administriranja servera | uvid provajdera/čuvara i vremenska korelacija od kraja do kraja | ponašanje odredišta, dokazi sa krajnjih tačaka i korelacija tokova |
| Rezidencijalni/mobilni proksi | ASN potrošačke mreže i geografska uverljivost | evidencija posrednika/korisnika; ponašanje proxyware-a ili zaraženog uređaja | nemoguće putovanje, proksi protokoli i promena adrese po sesiji |
| Kompromitovani server/ruter/IoT uređaj | Pozajmljuje reputaciju žrtve i njenu jurisdikciju | implant, tok upravljanja i ponavljajući uzvodni kontroler | telemetrija uređaja i ORB topologija, a ne jedna izlazna IP adresa |
| CDN/redirector | Razdvaja javnu ivicu od pozadinskog C2 | TLS/HTTP sintaksa, sertifikat, rutiranje i artefakti naloga u oblaku | povezivanje ivice sa izvornim serverom i grupisanje prema obliku zahteva |
| Legitimna veb-usluga | Uklapa se u dozvoljeni GitHub/oblak/društveni saobraćaj | API token, identifikatori zakupca/objekta i neuobičajeno poreklo procesa | proces na krajnjoj tački i semantika usluge/API-ja |
| Fizička/mobilna/satelitska putanja | Menja prividno fizičko poreklo | RF, operater, pretplatnik, uređaj i podaci o lokaciji | kombinovani radio/fizički i mrežni dokazi |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Mreže operativnih relejnih kutija

**ORB mreža** je upravljana flota proksi servera koja se koristi kao posrednička usluga. Mandiant ih deli na unapred obezbeđene mreže iznajmljenih servera, mreže bez unapred obezbeđene infrastrukture koje se sastoje od kompromitovanih rutera/IoT uređaja i hibridne mreže. Zrela topologija ima četiri logičke uloge:<sup>[[2]](#references)</sup>

1. **Administracioni server (ACOS):** održava inventar, akreditive, stanje i smernice za rutiranje.
2. **Pristupni/relejni čvor:** proverava identitet klijenata ili operatera; predstavlja stabilnu ulaznu tačku u promenljivu mrežu.
3. **Čvorovi za prosleđivanje:** jedan ili više iznajmljenih ili kompromitovanih sistema prosleđuju neprozirne veze.
4. **Izlazni/privremeni čvor:** prikazuje konačnu izvornu adresu ciljevima izviđanja, eksploatacije ili C2.

Mreža može da bira izlazne čvorove prema državi, ASN-u, latenciji ili dostupnosti i da menja čvorove koji nisu ispravni. Više grupa koje predstavljaju pretnju može da iznajmi istu mrežu. Mandiant je zapazio da je IPv4 adresa kod nekih ORB-ova ostala povezana svega 31 dan; zato preporučuje da se **mreža posmatra kao entitet nalik akteru koji se stalno menja**, umesto da se blokira zastarela lista IP adresa.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>Šta se time dobija — i šta se otkriva

- Cilj vidi izlazni čvor koji može biti geografski blizu i naizgled stambeni.
- Izlazni čvor vidi cilj i prethodni skok, ali ne nužno i operatera.
- Приступна услуга види корисника и захтев за рутирање. Независно управљана мрежа може да држи корисника одвојено од излазних чворова, али ствара моћан запис код супротне стране.
- Поновљени портови, редослед руковања, банери сервера, сертификати, периоди доступности и везе са контролером могу да открију целу флоту чак и док се IP адресе ротирају.
- Компромитованом рутеру често недостаје телеметрија крајње тачке, али његов интернет провајдер и даље има податке о претплатнику и протоку; заплена открива трагове импланта/конфигурације.

{% hint style="info" %}
За овлашћену вежбу репродукујте топологију помоћу виртуелних машина или рутера у власништву организације и сачувајте мапу атрибуције контролера. Не ангажујте отворене проксије нити уређаје трећих страна. [Лабораторијски водич](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) ствара исту структуру скокова видљиву браниоцима, без жртвовања посредника.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Резиденцијалне и мобилне прокси мреже

Услуге резиденцијалних проксија додељују сесије адресама потрошачког широкопојасног приступа; мобилни проксији излазе преко NAT скупова мобилних оператера. Извори могу бити изричито пријављени уређаји, SDK/прокси софтвер уграђен у потрошачке апликације, препродавци или злонамерни софтвер. Ови извори нису истоветни: без информисаног пристанка, услуга заштите приватности постаје компромитована инфраструктура.

Начини ротације утичу на детекцију:

- **ротација по захтеву** доводи до брзих прекида у IP адресама и ASN-у/географској локацији, док идентитет на вишим слојевима остаје стабилан;
- **лепљиве сесије** задржавају излазни чвор на минуте или сате, налик обичном претплатнику;
- **повратни приступни мрежни пролази** кориснику откривају једну посредничку крајњу тачку, а интерно бирају излазне чворове;
- **мобилни скупови** постављају многе стварне претплатнике иза малог броја NAT адреса мобилног оператера, због чега је блокирање IP адреса скупо.

Браниоци треба да повежу IP адресу са аутентификованом сесијом, TLS/клијентским отиском, редоследом HTTP захтева, колачићем уређаја и понашањем. Наводно локална резиденцијална пријава коју прати пријава из друге земље, док све функције виших слојева остају исте, убедљивији је показатељ од саме репутације. Насупрот томе, дељење адреса и прелазак између мобилних станица узрокују легитимне промене, зато резиденцијалну/прокси класификацију никада не сматрајте коначном пресудом.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Контролни системи прокси софтвера и преклапање препродаваца

Немојте моделирати резиденцијални скуп као прост списак излазних чворова. Анализа екосистема IPIDEA открила је применљив **двослојни контролни систем**: уграђени SDK најпре шаље метаподатке о уређају/упису домену првог нивоа и добија распоред као и парове IP адреса и портова `connect`/`proxy` другог нивоа. Чвор периодично проверава порт connect другог нивоа да би преузео кодирани задатак, отвара другу везу са упареним proxy портом и прослеђује задате бајтове на тражено одредиште. SDK-ови и прокси брендови који су се наизглед разликовали имали су одвојене домене за откривање, али су се преко заједничког власништва и односа са препродавцима повезивали са истом инфраструктуром другог нивоа и преклапајућим скуповима излазних чворова.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Ово даје трајније полазне тачке за претрагу од блока резиденцијалних IP адреса:<sup>[[13]](#references)</sup>

- неочекивани процес услужног програма, VPN-а, игре или уграђеног уређаја шаље стабилан ID уређаја/кориснички кључ и прима променљиву листу сервера;
- крајња тачка проверава директну IP адресу на неуобичајеном порту, а затим се одмах пре отварања сокета ка новом одредишту повезује са другим портом на истој адреси;
- неколико привидних брендова дели Tier Two адресе, граматику протокола, код SDK-а или преклапање излазних чворова;
- различите апликације које контактирају различите Tier One домене добијају адресе из истог Tier Two скупа.

Преклапање такође ограничава приписивање: то што се IP адреса налази у оглашаваном скупу једног добављача не доказује који ју је препродавац, корисник или актер претњи користио у релевантном тренутку. Сачувајте временске ознаке протока, порекло процеса, тела одговора Tier One и идентификаторе задатака Tier Two.<sup>[[13]](#references)</sup> У овлашћеној вежби емулирајте ову хијерархију само помоћу крајњих тачака у власништву организације; никада не укључујте потрошачке уређаје нити софтвер за проксирање трећих страна.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Вишескочни прокси ланци

MITRE разликује екстерне проксије од **вишескочних проксија (T1090.003)**. Кључно својство није број скокова, већ раздвојеност знања и администрирања.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

Ако једна страна управља чворовима A и B, заједнички записници или временско усклађивање протока могу открити путању. Додавање комерцијалних VPN-ова један за другим са исте крајње тачке или налога може повећати кашњење, а да притом заједнички докази о идентитету, плаћању и времену остану видљиви. Tor умањује овај проблем независно изабраним релејима и заједничким дизајном клијента, али мрежа са малим кашњењем за интерактивну употребу не може да гарантује отпорност на посматрача који мери оба краја.

Чести пропусти су заобилажење тунела за DNS или IPv6, апликације које отварају сопствене сокете, директан приступ релејима управљачког саобраћаја, синхронизована активност, поново употребљени SSH кључеви и пријављивање на налоге који откривају идентитет. Исправна провера је тест отказа: зауставите сваки релеј редом и покажите да радно оптерећење не може да пређе на незаштићену путању.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Пад тунела и цурење ка узводној инфраструктури

Архитектура релеја често се најлакше може повезати са извором када откаже. Unit 42 је документовао вишеслојну шпијунску путању која је користила VPS-ове окренуте ка жртви, релејне VPS-ове, резиденцијалне проксије, Tor и друге прокси услуге; када је тунел изостављен или се урушио, скривена узводна инфраструктура повезала се директно са релејним системима и системима окренутим ка жртви. Истрага је такође користила X.509 сертификат који је накратко био изложен на узводној инфраструктури као везу за прелазак између слојева.<sup>[[14]](#references)</sup>

Држите **раван података** (`victim <-> exit`) одвојено од **равни управљања** (`operator/upstream -> relay administration`). Чувајте записнике о улазном саобраћају и аутентификацији на сваком слоју под вашом контролом, историју сертификата и кратке неуспеле везе — не само успешне C2 сесије. Извор који се појављује само током прекида релеја или директно администрира више чворова окренутих ка жртви вероватнији је кандидат за узводну инфраструктуру него обичан излазни чвор, али његов ASN или геолокација и даље су претпоставка, а не доказ идентитета оператера.

У овлашћеној лабораторији радно оптерећење треба да безбедно откаже. За радно оптерећење изоловано у мрежном именском простору Linux-а, прва путања мора да користи тунел; када га уклоните, и захтев и претрага путање морају да не успеју, уместо да изаберу физички узлазни линк:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Поновите тест за DNS и IPv6 и на свакој граници релеја. Ако било која проба успе, забележите стварни мрежни интерфејс и изворну адресу пре него што поправите рутирање засновано на смерницама или заштитни зид; то је цурење података које би истражитељ уочио.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Слојеви преусмеривача и обликовање саобраћаја

Јавни **преусмеривач** прихвата саобраћај који одговара граматици специфичној за операцију и прослеђује га заштићеном тимском серверу. Све остало може да одбије или да му послужи безазлен садржај.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Више слојева ограничава изложеност: откривање јавног домена не мора да открије тимски сервер. CDN-ovi dodaju anycast kapacitet i ugledan spoljašnji domen, ali CDN nalog i rubni zapisi postaju tačke za pripisivanje aktivnosti. TLS otisci, istorija sertifikata, karakteristične putanje/redosled zaglavlja, veličine odgovora, ponašanje pri preusmeravanju i liste dozvoljenih izvornih servera mogu povezati naizgled nepovezane ulazne tačke.

Za detekciju zabeležite polja reverznog proksija pre normalizacije, uporedite SNI/Host/authority, pregledajte retke kombinacije zaglavlja, grupišite tela odgovora i TLS otiske i potražite preklapanja konfiguracije u zapisima nadzora oblaka/CDN-a. Ovlašćeni red timovi ne bi trebalo da kopiraju stvarni brend niti da prikupljanje akreditiva smeštaju iza nepovezane treće strane.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Prosleđivanje domena i prosleđivanje bez domena

Kod klasičnog **prosleđivanja domena (T1090.004)**, TLS veza u SNI oglašava dozvoljeni ulazni domen, dok šifrovani HTTP `Host` ili HTTP/2 `:authority` zahteva drugi domen na pozadinskom serveru. CDN koji sarađuje usmerava saobraćaj prema unutrašnjoj vrednosti. Mrežni posmatrač bez TLS dešifrovanja vidi ulazni domen; CDN vidi obe vrednosti i izvorni server. U varijantama bez domena, SNI može biti prazan, dok drugo polje za usmeravanje bira odredište.<sup>[[4]](#references)</sup>

Ovo nije magično lažno predstavljanje: funkcioniše samo kada posrednik namerno ili slučajno dozvoljava nepodudaranje i zna kako da usmeri saobraćaj prema unutrašnjem nazivu. Veliki pružaoci usluga ograničili su prosleđivanje između naloga. Šifrovani ClientHello (ECH) menja ono što posmatrač na putanji može da vidi, ali ne uklanja zapise CDN-a, krajnje tačke niti aplikacije.

Tačke za detekciju obuhvataju:

- poreklo procesa na krajnjoj tački i odredište koje se ne očekuje za tu aplikaciju;
- nepodudaranje između SNI-ja i HTTP authority-ja tamo gde je TLS inspekcija zakonita i dostupna;
- zapise CDN-a koji pokazuju da jedan zakupac/ulazna tačka usmerava saobraćaj ka drugom authority-ju/izvornom serveru;
- neuobičajeno duge ili periodične sesije ka usluzi koja je obično interaktivna;
- stabilne veličine i ritam šifrovanih tokova dok se ulazni domeni menjaju.

Bezbedna laboratorijska vežba simulira nepodudaranje u usmeravanju na reverznom proksiju koji je u vašem vlasništvu; ne zloupotrebljava javni CDN.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Dinamičko razrešavanje: DDNS, DGA i brzo menjanje adresa

Dinamičko razrešavanje odvaja logičku uslugu od fiksne infrastrukture:

- **DDNS:** autentifikovani klijent ažurira stabilno ime nakon promene svoje adrese.
- **DGA:** krajnja tačka izvodi nazive domena iz početne vrednosti, često iz vremena ili ključa, ali ponekad i iz promenljivog javnog sadržaja; operater obezbeđuje DNS za aktivno ime.<sup>[[17]](#references)</sup>
- **Brzo menjanje adresa:** naziv vraća brzo promenljiv skup kompromitovanih/proksi adresa, često sa kratkim TTL-ovima.
- **Duplo brzo menjanje adresa:** rotiraju se i adrese usluga i adrese autoritativnih servera naziva, čime se skriva i kontrolni sloj.

Brzo menjanje adresa je obrazac raspodele opterećenja koji se koristi u zlonamerne svrhe, a ne samo „mnogo DNS odgovora“. Jači dokaz čine kombinacija kratkog TTL-a, velikog broja jedinstvenih adresa, široke geografske i ASN rasprostranjenosti, kratkog veka čvorova, ponavljajućeg ponašanja aplikacije i sumnjive istorije registracije. CDN-ovi legitimno dele nekoliko tih svojstava. MITRE preporučuje korelisanje DNS ponašanja sa procesom i naknadnim vezama.<sup>[[5]](#references)</sup>

DGA se može otkriti pomoću leksičke entropije, obrazaca suglasnika/cifara, naleta odgovora NXDOMAIN, sinhronizovanih domena koji su prvi put viđeni i konteksta procesa. DGA-ovi zasnovani na listama reči i generativni modeli zaobilaze jednostavna pravila entropije, zbog čega su važniji vremensko grupisanje na nivou čitave flote i poreklo aktivnosti na krajnjoj tački.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Promenljivo početno zrno slike za DGA zasnovan na listi reči

DGA ne mora da zavisi od vremena. Jedan učitavač preuzima stranicu javnog Telegram kanala, čita `src` elementa `tgme_page_photo_image`, preuzima tu profilnu sliku i hešira njenih **poslednjih 50 bajtova datoteke** , a ne dekodirane piksele. Četiri heš početne vrednosti biraju pridev, imenicu, glagol i broj. Promenom slike menja se izvedeni DNS naziv, bez potrebe za isporukom novog klijenta. Na obe strane koristite iste tačne bajtove preuzete slike i isti redosled liste reči; ponovno kodiranje slike ili promena redosleda na listi daje drugačije nazive.<sup>[[17]](#references)</sup>

Uz liste reči oporavljene iz klijenta, ovim se ponavlja korak izbora naziva. Heš iz izvora obrađuje bajtove jedan po jedan, koristi 64-bitni akumulator, množilac `0x1000193` i zasebne početne vrednosti za svaku komponentu:<sup>[[17]](#references)</sup>

<details>
<summary>Ponovite izbor naziva na osnovu liste reči i početnog zrna slike</summary>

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

Za razliku od [resolvera sa mrtvom poštanskom kutijom](#web-services-and-dead-drop-resolvers) koji objavljuje samu krajnju tačku, javni objekat ovde samo obezbeđuje promenljivo početno zrno; klijent lokalno izvodi krajnju tačku.

Zatim se od generisanog naziva traži DNS TXT zapis preko `https://dns.google/resolve?name=<domain>&type=TXT`. Klijent dekodira Base64-om polje `data` JSON odgovora, proverava potpis Ed25519 pomoću ugrađenog javnog ključa i tek tada dešifruje komandu pomoću AES-ECB-a. Uočeni otvoreni tekst počinje selektorom metode i URL-om za šifrovani sadržaj. Provera potpisa znači da samo razrešiv TXT zapis ne može da pruži prihvaćene zadatke.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Kompromitovani domeni i zasenčavanje domena

Akter može da otme nalog kod registrara/DNS-a, preuzme napušteni poddomen ili doda zapise ispod domena koji je inače ugledan. **Zasenčavanje domena** čuva legitimni osnovni domen, dok veliki broj poddomena pod kontrolom napadača upućuje na promenljive hostove za isporuku ili C2. Tako se pozajmljuju starost i reputacija domena, a blokiranje čitavog domena može biti izbegnuto.<sup>[[6]](#references)</sup>

Braniteljima su potrebni dnevnici revizije naloga kod registrara i autoritativnog DNS-a, MFA, zaključavanje registra/registrara, upozorenja o novim delegacijama/API tokenima/serverima imena, nadzor transparentnosti sertifikata i popis resursa u oblaku na koje DNS upućuje. Istražite razrešavanje i istoriju sertifikata poddomena nezavisno od reputacije osnovnog domena.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Veb-usluge i resolveri sa mrtvom poštanskom kutijom

**Resolver sa mrtvom poštanskom kutijom (T1102.001)** čuva kodirani pokazivač ka aktuelnom C2-u u legitimnoj objavi, profilu, dokumentu, repozitorijumu, objektu u oblaku ili polju na blokčejnu. Malver preuzima javni objekat, dekodira domen/IP adresu i povezuje se sa sledećom fazom. Dvosmerne varijante razmenjuju komande ili datoteke putem API-ja usluge.<sup>[[7]](#references)</sup>

Jedna varijanta resolvera specifična za GitHub koristi API za pretragu Issues samo kada ne uspe kanal repozitorijuma za koji je izvršena autentifikacija. Клијент тражи проблеме који одговарају тренутном датуму, репозиторијуму и типу проблема, прати URL коментара за сваки проблем и издваја шифрат између ознака `<!--` и `-->`. Након дешифровања по хосту и датуму, поља као што су `Owner`, `LicRepo` и `LicToken` замењују власника, путању и токен примарног репозиторијума. То омогућава оператеру да ротира акредитиве и крајње тачке без замене клијента; коментар проблема служи као резолвер, док датотеке у репозиторијуму остају канал за задатке.<sup>[[15]](#references)</sup>

Варијанта за Android при покретању бира једну од две јавне Telegram странице и издваја шифрат између два појављивања ознаке уграђене у APK. Она декодира вредност из Base64URL формата и дешифрује је помоћу AES-128-CBC: првих 16 бајтова вредности `SHA-256(marker)` представљају кључ, а преосталих 16 бајтова IV. Отворени текст је стварни основни URL за C2, а не URL Telegram странице. При поновном извођењу резолуције сачувајте садржај странице и тачну ознаку; променом јавне странице мења се крајња тачка без поновне изградње APK-а.<sup>[[16]](#references)</sup>

Ово повећава отпорност и скрива позадински C2 од статичке анализе бинарног фајла. Такође ствара стабилне идентификаторе објеката, закупаца, репозиторијума, API-ја и образаца приступа. Браниоци треба да повежу:

1. процес који је контактирао услугу;
2. тачну API путању/објекат и хеш одговора;
3. активности декодирања или обраде ниски;
4. нову одлазну везу убрзо затим; и
5. исто понашање на другим местима у инфраструктури.

Блокирање целог GitHub-а, складишта у облаку или друштвених мрежа ретко је изводљиво. Политике излазног саобраћаја које узимају у обзир услуге и корелација на нивоу процеса ефикасније су од блокирања само на основу домена.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Лажни идентитети, налози и набавне целине

Анонимност инфраструктуре пада када лажни идентитет, адреса е-поште за опоравак налога, телефон, начин плаћања, прегледач или администраторска IP адреса повеже различите целине. Операције повезане са државама много пре употребе негују профиле на друштвеним мрежама, идентитете за е-пошту и налоге у облаку; ATT&CK ово бележи као Establish Accounts (T1585), укључујући под-технике за друштвене мреже, е-пошту и облак.<sup>[[8]](#references)</sup>

Бранилац или истражитељ гради граф на основу:

- времена креирања и прве пријаве, локалног окружења, временске зоне и радног распореда;
- података за опоравак налога, MFA уређаја, идентификационих докумената и средстава плаћања;
- отисака прстију прегледача/TLS-а и историје изворне мреже;
- поновне употребе аватара, порекла слика, стила писања и раста друштвеног графа;
- заједничког регистранта домена, сервера имена, сертификата, аналитичког ID-а или урезивања у репозиторијум;
- радњи на управљачкој равни које заобилазе архитектуру јавног релеја.

За овлашћени црвени тим, синтетичке персоне треба документовати код руководиоца вежбе, користити канале за опоравак/плаћање у власништву организације, избегавати лажно представљање стварних особа које нису укључене и планирати њихово повлачење. SOC може остати необавештен; операција не сме постати неодговорна.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Нови сложени обрасци које треба узети у обзир у моделирању претњи

Следеће представља **комбинације које су осмислили браниоци**, а не тврдње да је неки именовани актер применио сваки тачно такав дизајн. Оне комбинују већ уочене примитиве и корисне су као хипотезе за љубичасти тим.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Асиметрично једносмерно задавање задатака

Команде стижу преко јавног, емитованог или само-дописивог извора, док резултати одлазе другим, неповезаним каналом са закашњењем. Примери овог примитива обухватају једносмерну комуникацију путем веб-услуге и мртве поштанске сандучиће. Раздвајање спречава да један ток изгледа двосмерно и отежава једноставно повезивање захтева и одговора.<sup>[[9]](#references)</sup>

**Откривање:** сачувајте евиденцију читања на нивоу објеката, а затим повежите промене стања процеса и касније одлазне преносе података у ширем временском оквиру. Потражите редак процес који чита исти јавни објекат чак и када одмах не уследи одговор.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Промовисање канала у више фаза

Тиха прва фаза врши попис и унапређује само одабране системе на неповезани канал друге фазе. Друга крајња тачка, протокол и процес можда не деле никакву инфраструктуру са првом фазом. То ограничава излагање инфраструктуре напредних могућности и изричито је моделовано као ATT&CK T1104.<sup>[[10]](#references)</sup>

**Откривање:** повежите `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; не закључујте инцидент након блокирања првог домена.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Превођење релеја између протокола

Различити чворови преводе HTTPS, QUIC, WebSocket, DNS, SSH или API реда порука, уместо да транспарентно прослеђују пакете. Превођењем се уклања један препознатљив отисак протокола од почетка до краја, али настају мрежни пролази са карактеристичним временским обрасцима, баферовањем и семантичким конверзијама. Тунелирање протокола (T1572) може се комбиновати са проксијима и лажним представљањем сервиса.<sup>[[11]](#references)</sup>

**Откривање:** потражите хостове мрежних пролаза који примају један протокол, а покрећу други, уз тесно повезано понашање у погледу бајтова и времена; упоредите намеру крајње тачке са протоколом који се заправо преноси.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Пасивно активирање на рубним уређајима

Уместо да шаље сигнале, имплант надгледа саобраћај који већ стиже до рутера/VPN-а и активира се само на одређену магичну вредност, образац изворног порта или аутентификовани токен. Уобичајени саобраћај наставља да стиже до стварног сервиса. ATT&CK ово назива саобраћајним сигнализирањем (T1205), уз документоване примере мрежних уређаја и APT група.<sup>[[12]](#references)</sup>

**Откривање:** провера интегритета фирмвера/датотека, снимање сирових пакета током овлашћене претраге, неочекивани филтери сокета и различито понашање сервиса. Одсуство периодичног сигнала не доказује да је рубни уређај чист.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Ротација безсерверског и ефемерног изворног окружења

Предњи сервер задржава стабилан логички идентитет, док краткотрајне функције/контејнери обрађују појединачне фазе у више региона/налога. То скраћује трајање података на диску и избегава фиксне IP адресе изворних сервера, али телеметрија о креирању у контролној равни, имиџу/слоју, улози, тајни, ID-у захтева и обрачуну постаје трајни граф.

**Откривање:** чувајте евиденције ревизије у облаку и евиденције позива изван радног оптерећења; групишите шаблоне примене, улоге, кључеве окружења и односе између предњих и изворних сервера.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Разноврсност слојева приватности

Операција може намерно да избегне један хомогени ланац: на пример, један канал користи изнајмљени релеј, за задавање задатака користи се јавни објекат, излаз иде преко мобилне везе лабораторије у власништву, а администрација користи засебну мрежу организације. Тиме се смањује вредност компромитовања једног провајдера, али се повећава ризик од временске корелације између слојева и оперативних грешака.

**Откривање:** саставите временске линије кампање на основу података из сензора идентитета, DNS-а, SaaS-а, мреже и облака. Тражите синхронизоване промене стања, а не идентичне индикаторе.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Децентрализована скровишта у логовима транспарентности

Актер може да постави мали шифровани показивач у било који трајни јавни систем са додавањем без могућности измене, складиште са адресирањем на основу садржаја или ток налик логовима транспарентности. Јавни објекат је отпоран, али његов тачан индекс/хеш садржаја и понашање клијента који га периодично проверава постају стабилни идентификатори.

**Откривање:** бележите пуне идентификаторе API-ја/објеката и хешеве одговора; активирајте упозорење када нестандардни процеси периодично проверавају непроменљиве објекте, а затим их декодирају или успостављају нове везе.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Операције са одложеним складиштењем и прослеђивањем

Интерактивни C2 ствара снажну временску корелацију. Архитектура са складиштењем и прослеђивањем групише шифроване задатке и враћа резултате неколико минута или сати касније преко другог реда или физичког преноса. Жртвује се брз одзив у замену за слабију временску корелацију од почетка до краја.

**Откривање:** продужите временске прозоре корелације, моделирајте периодичан приступ редовима и испитајте привремено смештање података на крајњим тачкама. Груписање премешта сигнал са временских образаца пакета на заказано понашање процеса/датотека; не уклања га.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Преглед дизајна: размишљајте из угла посматрача

За сваку путању попуните ову табелу пре примене и након прикупљања података:

| Sloj | Види извор? | Види одредиште? | Види садржај? | Стабилни идентификатори | Задржавање података/правни власник |
|---|---:|---:|---:|---|---|
| локална мрежа/оператер | | | | | |
| улазна/приступна услуга | | | | | |
| оператер(и) преноса | | | | | |
| exit/redirector/CDN | | | | | |
| ауторитативни DNS/регистратор | | | | | |
| циљ | | | | | |
| провајдер налога/плаћања | | | | | |

Ако један уобичајени провајдер може да попуни сваку колону, архитектура прикрива активност од циља, али не обезбеђује поуздано раздвајање. Ако ниједан интерни контролор не може да повеже активност са конкретним ангажманом, архитектура није погодна за професионално црвено тимовање.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [MITRE ATT&CK — Набавка инфраструктуре (T1583), компромитовање инфраструктуре (T1584) и прокси (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — Шпијунски актери повезани с Кином користе ORB мреже](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Вишеструко усмерени прокси (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Усмеравање домена (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — DNS sa brzom promenom adresa (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Компромитовање инфраструктуре: домени (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Веб услуга: разрешивач за скривено преузимање података (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Отварање налога (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Веб услуга: једносмерна комуникација (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Вишефазни канали (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Тунелирање протокола (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Сигнализација саобраћаја (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Ометање највеће светске мреже резиденцијалних проксија](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — Кампање из сенке: откривање глобалне шпијунаже](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - Кампања Blinder Tunnel циља инфраструктуру Ирака](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: вештачка интелигенција је направила преклопне екране. Жртве остају без PIN кодова](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Трикови из прошлости примењени преко потписаних бинарних датотека ChatGPT-а и Claude-а](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
