# <span class="translation-source-anchor" id="offensive-infrastructure-and-attribution-evasion"></span>Aanvals-infrastruktuur en ontduiking van toeskrywing

{{#include ../banners/hacktricks-training.md}}

’n Operateur verkry selde betekenisvolle anonimiteit met net een instaanbediener. Werklike veldtogte bou ’n **skeidingsgrafiek**: die operateur bereik ’n toegangsnodus, deurkruisingsnodusse verberg daardie nodus vir die uitgang, herleiers beskerm die werklike C2, en weggooibare name wys na die openbare rand.

Gebruik die [Katalogus van tegnieke vir anonieme internettoegang](anonymous-internet-access-techniques.md) vir ’n gestandaardiseerde oorsig van die voor- en nadele, ontplooiing en opsporing van elke roete. Hierdie bladsy delf dieper in die samestelling van teenstanders se infrastruktuur.

```text
operator -> access relay -> traversal mesh -> exit/redirector -> target
                |                 |                |
          account/provider   relay operator   target telemetry
```

Die laaste adres wat ’n teiken sien, is dus bewys van ’n roete, nie bewys van wie die sleutelbord beheer het nie. MITRE koppel die belangrikste komponente aan Infrastruktuur verkry (T1583), Infrastruktuur kompromitteer (T1584), Instaanbediener (T1090), Dinamiese resolusie (T1568) en Webdiens (T1102).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="infrastructure-classes"></span>Infrastruktuurklasse

| Klas | Waarom ’n akteur dit gebruik | Volgehoue blootstelling | Verdediger se beste aanknopingspunt |
|---|---|---|---|
| Gehuurde VPS/wolk | Vinnig, voorspelbaar, herleibaar, maklik om te herbou | Huurder-, fakturerings-, konsole-, oorspronklike aanmeldings- en beeldgeskiedenis | Rekening-/beheervlakgebeure en herhaalde bediener-vingerafdruk |
| Kommersiële VPN/Tor | Groot gedeelde uitgangsadresversameling; geen bedieneradministrasie nie | Sigbaarheid by verskaffer/wagknoop en tydsberekening van punt tot punt | Gedrag by bestemming, eindpuntbewyse en verkeersvloeikorrelering |
| Residensiële/mobiele instaanbediener | Verbruikers-ASN en geografiese geloofwaardigheid | Makelaar-/kliënterekords; proxyware- of besmette-gasheer-gedrag | Onmoontlike reis, instaanprotokolle en adresverandering per sessie |
| Gekompromitteerde bediener/roeteerder/IoT | Leen slagoffer se reputasie en jurisdiksie | Inplanting, bestuursverkeer en herhaalde stroomop-beheerder | toesteltelemetrie en ORB-topologie, nie een uitgang-IP-adres nie |
| CDN/redirector | Skei die openbare rand van die back-end-C2 | TLS/HTTP-sintaksis, sertifikaat-, roeterings- en wolkrekeningartefakte | korrelasie tussen rand en oorsprong, en groepering volgens versoekvorm |
| Wettige webdiens | Versmelt met toegelate GitHub-, wolk- en sosiale verkeer | API-token, huurders-/objekidentifiseerders en ongewone prosesafstamming | eindpuntproses plus diens-/API-semantiek |
| Fisiese-/sellulêre-/satellietroete | Verander die skynbare fisiese oorsprong | RF-, diensverskaffer-, intekenaar-, toestel- en liggingrekords | radio-/fisiese en netwerkbewyse gekombineer |

## <span class="translation-source-anchor" id="operational-relay-box-networks"></span>Operasionele aflosboksnetwerke

’n **ORB-netwerk** is ’n bestuurde instaanbedienervloot wat as ’n tussengangerdiens gebruik word. Mandiant verdeel dit in voorsiene netwerke van gehuurde bedieners, nie-voorsiene netwerke van gekompromitteerde roeteerders/IoT-toestelle, en hibriede netwerke. ’n Volwasse topologie het vier logiese rolle:<sup>[[2]](#references)</sup>

1. **Administrasiebediener (ACOS):** hou die inventaris, geloofsbriewe, toestand en roeteringsbeleid by.
2. **Toegangs-/aflosnodus:** staaf kliënte of operateurs; dit is die stabiele ingang na ’n veranderende maasnetwerk.
3. **Deurvoernodusse:** een of meer gehuurde of gekompromitteerde stelsels stuur ondeursigtige verbindings deur.
4. **Uitgang-/stadiëringsnodus:** bied die finale bronadres aan teikens vir verkenning, uitbuiting of C2.

Die maasnetwerk kan uitgange volgens land, ASN, latensie of beskikbaarheid kies en ongesonde nodusse roteer. Verskeie bedreigingsgroepe kan dieselfde netwerk huur. Mandiant het waargeneem dat ’n IPv4-adres in sommige gevalle slegs 31 dae lank met sekere ORB’s geassosieer gebly het; daarom beveel Mandiant aan dat die **netwerk as ’n entiteit soos ’n bedreigingsakteur beskou word wat voortdurend verander**, eerder as om ’n verouderde lys IP-adresse te blokkeer.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="what-this-buysand-what-it-leaks"></span>Wat dit oplewer—en wat dit verklap

- Die teiken sien ’n uitgang wat moontlik geografies naby en oënskynlik residensieel is.
- Die uitgang sien die teiken en die voorafgaande skakel, maar nie noodwendig die operateur nie.
- Die toegangsdiens sien die kliënt en die roeteversoek. ’n Onafhanklik bestuurde mesh-netwerk kan die kliënt van die uitgange afgesonder hou, maar dit skep ’n kragtige rekord by ’n teenparty.
- Herhaalde poorte, handdrukvolgorde, bedienerbaniere, sertifikate, beskikbaarheidstydperke en beheerderverhoudings kan die vloot blootlê, selfs terwyl IP’s roteer.
- ’n Gekompromitteerde roeteerder het dikwels nie eindpunttelemetrie nie, maar sy internetdiensverskaffer het steeds intekenaar- en vloeidata; ’n beslaglegging stel inplanting-/konfigurasie-artefakte bloot.

{% hint style="info" %}
Voer die topologie vir ’n gemagtigde oefening na met virtuele masjiene of roeteerders wat deur die organisasie besit word, en hou die beheerder se toeskrywingskaart. Moenie oop instaanbedieners of toestelle van derde partye werf nie. Die [laboratoriumgids](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain) skep dieselfde hopstruktuur wat vir verdedigers sigbaar is, sonder om ’n tussenganger te viktimiseer.
{% endhint %}

## <span class="translation-source-anchor" id="residential-and-mobile-proxy-networks"></span>Residensiële en mobiele instaanbedienernetwerke

Residensiële instaanbedienerdienste ken sessies aan verbruikersbreëbandadresse toe; mobiele instaanbedieners verlaat die netwerk deur draer-NAT-poele. Die aanbod kan kom van toestelle wat uitdruklik ingeskryf is, SDK’s/instaanbedienersagteware wat by verbruikerstoepassings ingesluit is, herverkopers of wanware. Hierdie oorspronge is nie gelykwaardig nie: sonder ingeligte toestemming verander ’n privaatheidsdiens in gekompromitteerde infrastruktuur.

Rotasiemodusse beïnvloed opsporing:

- **rotasie per versoek** veroorsaak vinnige diskontinuïteite in IP en ASN/geografie, terwyl identiteit op hoër lae stabiel bly;
- **klewerige sessies** behou ’n uitgang vir minute of ure en lyk soos ’n gewone intekenaar;
- **terugkoppelpoorte** stel een makelaarseindpunt aan die kliënt bloot en kies uitgange intern;
- **mobiele poele** plaas baie egte intekenare agter ’n klein stel draer-NAT-adresse, wat ’n IP-blokkering duur maak.

Verdedigers behoort die IP-adres met die geverifieerde sessie, TLS-/kliëntvingerafdruk, HTTP-volgorde, toestelkoekie en gedrag te korreleer. ’n Aangebied plaaslike residensiële aanmelding wat deur ’n ander land gevolg word terwyl alle kenmerke op hoër lae identies bly, is sterker bewys as reputasie alleen. Omgekeerd veroorsaak adresdeling en mobiele oorskakeling wettige wisseling, moet dus nooit residensiële/instaanbedienerklassifikasie as ’n uitspraak beskou nie.

### <span class="translation-source-anchor" id="proxyware-control-planes-and-reseller-overlap"></span>Beheervlakke van instaanbedienersagteware en oorvleueling tussen herverkopers

Moenie ’n residensiële poel as ’n plat lys uitgange modelleer nie. Ontleding van die IPIDEA-ekosisteem het ’n herbruikbare **beheervlak met twee vlakke** blootgelê: ’n ingebedde SDK rapporteer eers toestel-/inskrywingsmetadata aan ’n Vlak Een-domein en ontvang skedulering plus IP:poort-pare vir Vlak Twee se `connect`/`proxy`. Die nodus raadpleeg periodiek die Vlak Twee-connect-poort vir ’n geënkodeerde taak, open ’n tweede verbinding met die gepaarde instaanbedienerpoort en stuur die verskafte grepe aan die aangevraagde bestemming deur. SDK’s en instaanbedienerhandelsmerke wat oënskynlik verskil, het afsonderlike ontdekkingsdomeine gehad, maar het deur gemeenskaplike eienaarskap en herverkoperverhoudings op gedeelde Vlak Twee-infrastruktuur en oorvleuelende uitgangspoele saamgekom.<sup>[[13]](#references)</sup>

```text
enrolled node -> Tier One domain        -> Tier Two IP:port pairs
enrolled node -> Tier Two connect port  -> destination + connection ID
enrolled node -> Tier Two proxy port   <-> customer bytes -> destination
```

Dit lewer meer volhoubare jagpunte as ’n residensiële IP-blok:<sup>[[13]](#references)</sup>

- ’n Onverwagte nutsprogram-, VPN-, speletjie- of ingebedde toestelproses stuur ’n stabiele toestel-ID/kliëntsleutel en ontvang ’n veranderende bedienerlys;
- die eindpunt poll ’n direkte IP op ’n ongewone poort, en verbind dan onmiddellik voordat ’n nuwe bestemmingsokkel oopgemaak word met ’n ander poort op dieselfde adres;
- verskeie skynbare handelsmerke deel Tier Two-adresse, protokolgrammatika, SDK-kode of oorvleueling in uitgangnodusse;
- afsonderlike toepassings wat verskillende Tier One-domeine kontak, kry adresse uit dieselfde Tier Two-poel.

Die oorvleueling beperk ook attributering: om ’n IP in een verskaffer se geadverteerde poel te sien, bewys nie watter herverkoper, kliënt of bedreigingsakteur dit op die betrokke tydstip gebruik het nie. Bewaar vloeitydstempels, prosesafstamming, Tier One-reaksieliggame en Tier Two-taakidentifiseerders.<sup>[[13]](#references)</sup> Emuleer hierdie hiërargie in ’n gemagtigde oefening slegs met eindpunte wat deur die organisasie besit word; moet nooit verbruikerstoestelle of derdeparty-instaanbedienersagteware inskryf nie.

## <span class="translation-source-anchor" id="multi-hop-proxy-chains"></span>Veelvuldige-instaanbedienerkettings

MITRE onderskei eksterne instaanbedieners van **veelvuldige-instaanbedieners (T1090.003)**. Die belangrike eienskap is nie die aantal spronge nie, maar die skeiding van kennis en administrasie.<sup>[[3]](#references)</sup>

```text
operator --encrypted--> entry A --encrypted/relayed--> exit B --> target
              sees source                         sees destination
```

As een party A en B bedryf, kan gedeelde logboeke of vloeitydsberekening die kringloop rekonstrueer. Die byvoeging van opeenvolgende kommersiële VPN’s vanaf dieselfde eindpunt/rekening kan latensie verhoog terwyl gemeenskaplike identiteits-, betalings- en tydsberekeningbewyse behoue bly. Tor verminder hierdie probleem met relêpunte wat onafhanklik gekies word en ’n gedeelde kliëntontwerp, maar ’n interaktiewe netwerk met lae latensie kan nie weerstand waarborg teen ’n waarnemer wat albei kante meet nie.

Algemene foute sluit in DNS- of IPv6-omseiling, toepassings wat hul eie sokkels oopmaak, bestuursverkeer wat relêpunte direk bereik, gesinchroniseerde aktiwiteit, hergebruikte SSH-sleutels en aanmelding by identifiserende rekeninge. Die korrekte verifikasie is ’n mislukkings toets: stop elke relêpunt om die beurt en wys dat die werklading nie na ’n ongeënkripteerde roete kan terugval nie.

### <span class="translation-source-anchor" id="tunnel-collapse-and-upstream-leakage"></span>Tonnelineenstorting en lekkasie stroomop

’n Relêargitektuur is dikwels die maklikste om toe te skryf wanneer dit faal. Unit 42 het ’n spioenasieroete met verskeie vlakke gedokumenteer wat slagoffergesig VPS’e, relê-VPS’e, residensiële instaanbedieners, Tor en ander instaanbedienerdienste gebruik het; wanneer ’n tonnel weggelaat of ineengestort het, het verborge infrastruktuur stroomop direk met relê- en slagoffergesigstelsels verbind. Dieselfde ondersoek het ook ’n X.509-sertifikaat gebruik wat kortliks op infrastruktuur stroomop blootgestel is as ’n spilpunt tussen vlakke.<sup>[[14]](#references)</sup>

Hou die **datavlak** (`victim <-> exit`) apart van die **beheervlak** (`operator/upstream -> relay administration`). Bewaar inkomende verbindings- en verifikasiemeldings by elke vlak wat jy besit, sertifikaatgeskiedenisse en kort mislukte verbindings—nie net suksesvolle C2-sessies nie. ’n Bron wat slegs tydens relêonderbrekings verskyn of verskeie slagoffergesignodusse direk administreer, is ’n sterker kandidaat vir ’n bron stroomop as ’n gewone uitgangspunt, maar sy ASN/geoligging bly ’n hipotese, nie bewys van ’n operateur se identiteit nie.

’n Gemagtigde laboratorium moet die werklading laat faal op ’n geslote manier. Vir ’n werklading wat in ’n Linux-netwerknaamruimte geïsoleer is, moet die eerste roete die tonnel gebruik; nadat dit verwyder is, moet beide die versoek en die roete-opsoek misluk eerder as om die fisiese opwaartse skakel te kies:

```bash
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: dev wg0
ip -n workload link set wg0 down
ip netns exec workload curl --fail --connect-timeout 3 \
  --resolve "$OWNED_TEST_HOST:443:$OWNED_TEST_IP" "https://$OWNED_TEST_HOST/health"
ip netns exec workload ip route get "$OWNED_TEST_IP"  # expect: unreachable
```

Herhaal die toets vir DNS en IPv6 en by elke relêgrens. As enige peiling slaag, teken die werklike koppelvlak-/bronadres aan voordat jy beleidsroetering of die brandmuur herstel; daardie waarneming is die toeskrywingslek wat ’n ondersoeker sou sien.

## <span class="translation-source-anchor" id="redirector-tiers-and-traffic-shaping"></span>Herleierlae en verkeersvorming

’n Openbare **herleier** aanvaar verkeer wat by ’n operasiespesifieke grammatika pas en stuur dit aan na ’n beskermde spanbediener. Alles anders kan verwerp word of onskadelike inhoud vertoon.

```text
implant/browser -> CDN or redirector -> relay -> team server
                       |
                 request policy
           host + path + method + header + time
```

Verskeie lae beperk blootstelling: die afbrand van ’n openbare domein hoef nie die spanbediener bloot te stel nie. CDN’s voeg anycast-kapasiteit en ’n betroubare buitenste domein by, maar die CDN-rekening en randlogboeke word toeskrywingspunte. TLS-vingerafdrukke, sertifikaatgeskiedenisse, kenmerkende paaie/volgorde van opskrifte, reaksiegroottes, aanstuurgedrag en oorsprongtoelatingslyste kan fronte wat na bewering onverwant is, in groepe plaas.

Teken vir opsporing omgekeerde-instaanbedienervelde aan voordat dit genormaliseer word, vergelyk SNI/Host/authority, ondersoek seldsame kombinasies van opskrifte, groepeer reaksieliggame en TLS-vingerafdrukke, en deursoek wolk-/CDN-ouditlogboeke vir oorvleueling in konfigurasies. Gemagtigde rooi spanne moet vermy om ’n werklike handelsmerk na te boots of geloofsbriewe agter ’n onverwante derde party in te samel.

## <span class="translation-source-anchor" id="domain-fronting-and-domainless-fronting"></span>Domeinfronting en domeinlose fronting

Met klassieke **domeinfronting (T1090.004)** adverteer die TLS-verbinding ’n toegelate voordomein in SNI, terwyl die geënkripteerde HTTP `Host` of HTTP/2 `:authority` ’n ander agterkantdomein versoek. ’n Samewerkende CDN roeteer op grond van die binneste waarde. ’n Netwerkwaarnemer sonder TLS-dekripsie sien die voorkant; die CDN sien albei waardes en die oorsprong. In domeinlose variante kan SNI leeg wees terwyl ’n ander roeteerveld die bestemming kies.<sup>[[4]](#references)</sup>

Dit is nie magiese nabootsing nie: dit werk slegs wanneer die tussenganger doelbewus of per ongeluk die wanpassing toelaat en weet hoe om die binneste naam te roeteer. Groot verskaffers het fronting tussen rekeninge beperk. Encrypted ClientHello (ECH) verander wat ’n waarnemer op die roete kan sien, maar wis nie CDN-, eindpunt- of toepassingsrekords uit nie.

Opsporingspunte sluit in:

- die afkoms van die eindpuntproses en ’n bestemming wat nie vir daardie toepassing verwag word nie;
- wanpassing tussen SNI en HTTP-authority waar TLS-inspeksie wettig en beskikbaar is;
- CDN-logboeke wat wys dat een huurder/voorkant na ’n ander authority/oorsprong roeteer;
- ongewoon lang sessies of sessies met gereelde tussenposes na ’n diens wat normaalweg interaktief is;
- stabiele groottes en ritme van geënkripteerde datavloeie oor veranderende voordomeine heen.

Die veilige laboratorium simuleer die roetewanpassing op ’n eie omgekeerde instaanbediener; dit misbruik nie ’n openbare CDN nie.

## <span class="translation-source-anchor" id="dynamic-resolution-ddns-dga-and-fast-flux"></span>Dinamiese resolusie: DDNS, DGA en vinnige vloei

Dinamiese resolusie skei ’n logiese diens van vaste infrastruktuur:

- **DDNS:** ’n geverifieerde kliënt werk ’n stabiele naam by nadat sy adres verander.
- **DGA:** die eindpunt lei domeinname van ’n saadwaarde af, dikwels tyd of ’n sleutel, maar soms veranderlike openbare inhoud; die operateur reël DNS vir die aktiewe naam.<sup>[[17]](#references)</sup>
- **Vinnige vloei:** ’n naam lewer ’n vinnig veranderende stel gekompromitteerde/instaanadresse, dikwels met lae TTL-waardes.
- **Dubbele vloei:** beide diensadresse en gesaghebbende naambedieneradresse roteer, wat ook die beheerlaag verberg.

Vinnige vloei is ’n lasverspreidingspatroon wat teenstanders gebruik, nie bloot “baie DNS-antwoorde” nie. Sterker bewyse kombineer ’n lae TTL, ’n groot aantal unieke adresse, wye verspreiding oor ASN’s en geografiese gebiede, kort noduslewensduur, herhaalde toepassingsgedrag en verdagte registrasiegeskiedenis. CDN’s deel wettig verskeie van hierdie eienskappe. MITRE beveel aan dat DNS-gedrag met die proses en daaropvolgende verbindings gekorreleer word.<sup>[[5]](#references)</sup>

’n DGA kan opgespoor word deur leksikale entropie, konsonant-/syferpatrone, NXDOMAIN-uitbarstings, domeine wat gelyktydig die eerste keer waargeneem word, en proseskonteks. Woordelys-DGA’s en generatiewe modelle omseil eenvoudige entropiereëls, wat vlootwye temporele groepering en eindpuntlynage belangriker maak.

### <span class="translation-source-anchor" id="mutable-image-seed-for-a-wordlist-dga"></span>Veranderlike beeldsaad vir ’n woordelys-DGA

’n DGA hoef nie van tyd afhanklik te wees nie. Een laaier haal ’n openbare Telegram-kanaalbladsy op, lees die `src` van sy `tgme_page_photo_image`-element, laai daardie profielprent af en bereken ’n hash van sy **laaste 50 lêergrepe** , eerder as van die gedekodeerde pixels. Vier hashsade kies ’n byvoeglike naamwoord, selfstandige naamwoord, werkwoord en getal. As die beeld verander, verander die afgeleide DNS-naam sonder dat ’n nuwe kliënt versprei hoef te word. Gebruik presies dieselfde afgelaaide beeldgrepe en dieselfde woordelysvolgorde aan albei kante; as die beeld herkodeer word of ’n lys se volgorde verander, lewer dit ander name op.<sup>[[17]](#references)</sup>

Met die woordelyste wat van die kliënt herwin is, word die naamkeusestap hiermee herhaal. Die bron se greep-vir-greep-hash gebruik ’n 64-bis-akkumulator, vermenigvuldiger `0x1000193` en afsonderlike sade vir elke komponent:<sup>[[17]](#references)</sup>

<details>
<summary>Herhaal die woordelysnaamkeuse wat deur die beeld gesaai word</summary>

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

Anders as ’n [dead-drop-resolver](#web-services-and-dead-drop-resolvers) wat die eindpunt self publiseer, verskaf die openbare objek hier slegs ’n veranderlike saad; die kliënt lei die eindpunt plaaslik af.

Die gegenereerde naam word dan vir ’n DNS TXT-rekord deur `https://dns.google/resolve?name=<domain>&type=TXT` aangevra. Die kliënt Base64-dekodeer die JSON-antwoord se `data`-veld, verifieer ’n Ed25519-handtekening met sy ingebedde publieke sleutel, en AES-ECB-dekripteer eers daarna die opdrag. Die waargenome gewone teks begin met ’n metodekieser en ’n URL vir ’n geënkripteerde loonvrag. Die handtekeningkontrole beteken dat ’n oplosbare TXT-rekord alleen nie aanvaarde taakopdragte kan verskaf nie.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="compromised-domains-and-domain-shadowing"></span>Gekompromitteerde domeine en domeinskaduwing

’n Akteur kan ’n registrateur-/DNS-rekening kaap, ’n verlate subdomein oorneem, of rekords onder ’n andersins gerespekteerde domein byvoeg. **Domeinskaduwing** behou die wettige apex terwyl groot getalle aanvallerbeheerde subdomeine na veranderende aflewerings- of C2-gashere wys. Dit leen ouderdom en reputasie en kan domeinwye blokkering ontduik.<sup>[[6]](#references)</sup>

Verdedigers benodig ouditlogboeke van registrateurs en gesaghebbende DNS, MFA, register-/registrateurslotte, waarskuwings oor nuwe delegerings/API-tokens/naam-bedieners, monitering van sertifikaatdeursigtigheid, en ’n inventaris van wolkhulpbronne waarna DNS verwys. Ondersoek ’n subdomein se oplossing en sertifikaatgeskiedenis onafhanklik van die apex se reputasie.

## <span class="translation-source-anchor" id="web-services-and-dead-drop-resolvers"></span>Webdienste en dead-drop-resolvers

’n **dead-drop-resolver (T1102.001)** stoor ’n geënkodeerde verwysing na die huidige C2 in ’n wettige plasing, profiel, dokument, bewaarplek, wolkobjek of blokkettingveld. Wanware haal die openbare objek op, dekodeer ’n domein/IP en kontak die volgende stadium. Tweerigtingvariante ruil opdragte of lêers uit deur diens-API’s.<sup>[[7]](#references)</sup>

Een GitHub-spesifieke resolvervariant gebruik die Issues Search API slegs wanneer ’n geverifieerde bewaarplekkanaal misluk. Die kliënt soek na kwessies wat by die huidige datum, bewaarplek en kwessietipe pas, volg elke kwessie se kommentaar-URL en haal syferteks tussen `<!--`- en `-->`-merkers uit. Ná dekripsie per gasheer, afgelei van die datum, vervang velde soos `Owner`, `LicRepo` en `LicToken` die primêre bewaarplek se eienaar, pad en teken. Dit stel die operateur in staat om geloofsbriewe en eindpunte te roteer sonder om die kliënt te vervang; die kwessiekommentaar dien as ’n resolver, terwyl die bewaarpleklêers die taaktoevoerkanaal bly.<sup>[[15]](#references)</sup>

’n Android-variant kies met opstart een van twee openbare Telegram-bladsye en haal syferteks uit tussen twee voorkomste van ’n merker wat in die APK ingebed is. Dit dekodeer die waarde met Base64URL en dekripteer dit met AES-128-CBC: die eerste 16 grepe van `SHA-256(marker)` is die sleutel en die oorblywende 16 grepe is die IV. Die gewone teks is die werklike C2-basis-URL, nie die Telegram-bladsy-URL nie. Bewaar die bladsy-inhoud en presiese merker wanneer die resolvergedrag gereproduseer word; die verandering van die openbare bladsy roteer die eindpunt sonder dat die APK herbou hoef te word.<sup>[[16]](#references)</sup>

Dit bied veerkragtigheid en verberg die C2-stelsel aan die agterkant vir statiese binêre ontleding. Dit skep ook stabiele identifiseerders vir voorwerpe, huurders, bewaarplekke en API’s, sowel as toegangspatroon-identifiseerders. Verdedigers behoort die volgende te verbind:

1. die proses wat die diens gekontak het;
2. die presiese API-pad/voorwerp en antwoord-hash;
3. dekoderings- of stringverwerkingsaktiwiteit;
4. die nuwe uitgaande verbinding kort daarna; en
5. identiese gedrag elders in die vloot.

Dit is selde haalbaar om alle GitHub-, wolkberging- of sosialemediaverkeer te blokkeer. Uitgaande beleid wat diensbewus is, en korrelasie op prosesvlak vaar beter as blokkering wat slegs op domeine berus.

## <span class="translation-source-anchor" id="personas-accounts-and-procurement-compartments"></span>Personas, rekeninge en verkrygingskompartemente

Infrastruktuur-anonimiteit misluk wanneer ’n persona, herstel-e-posadres, telefoonnommer, betaling, blaaier of admin-IP verskillende kompartemente met mekaar verbind. Staatsgekoppelde operasies het sosiale profiele, e-posidentiteite en wolkrekeninge lank voor gebruik opgebou; ATT&CK boekstaaf dit as Establish Accounts (T1585), insluitend sosiale, e-pos- en wolk-subtegnieke.<sup>[[8]](#references)</sup>

’n Verdediger of ondersoeker bou ’n grafiek op grond van:

- die tyd van skepping en eerste aanmelding, streekinstellings, tydsone en werkskedule;
- herstelvelde, MFA-toestelle, identiteitsdokumente en betaalmiddele;
- blaaier-/TLS-vingerafdrukke en geskiedenis van bronnetwerke;
- hergebruikte avatars, beeldherkoms, skryfstyl en groei van die sosiale grafiek;
- ’n gedeelde domeinregistrant, naam-bediener, sertifikaat, ontledings-ID of bewaarplekverbintenis;
- aksies in die bestuursvlak wat die openbare aflosargitektuur omseil.

Vir ’n gemagtigde rooi span moet sintetiese personas aan die oefeningbeheerder gedokumenteer word, organisasie-besitte herstel-/betalingskanale gebruik, vermy word om werklike, onbetrokke persone na te boots, en ’n beplande aftrede hê. Die SOC mag onbewus bly; die operasie mag nie sonder aanspreeklikheid wees nie.

## <span class="translation-source-anchor" id="emerging-compound-patterns-to-threat-model"></span>Opkomende saamgestelde patrone om as bedreigingsmodel te gebruik

Die volgende is **verdediger-gedrewe samestellings**, nie bewerings dat ’n genoemde akteur elke presiese ontwerp ontplooi het nie. Hulle kombineer reeds waargenome boustene en is nuttige hipoteses vir pers spanne.

### <span class="translation-source-anchor" id="asymmetric-one-way-tasking"></span>Asimmetriese eenrigting-taaktoewysing

Opdragte kom via ’n openbare, uitsaaibare of slegs-byvoegbare bron aan, terwyl resultate ná ’n vertraging via ’n onverwante kanaal uitgaan. Voorbeelde van hierdie bousteen sluit eenrigtingkommunikasie via webdienste en dooie briewe in. Die skeiding voorkom dat ’n enkele vloei tweerigtingverkeer vertoon en bemoeilik eenvoudige versoek-/antwoord-korrelasie.<sup>[[9]](#references)</sup>

**Opsporing:** Bewaar leesaksies op objekvlak en korreleer dan prosesstatusveranderinge en latere uitgaande oordragte oor ’n langer tydvenster. Soek na ’n seldsame proses wat dieselfde openbare objek lees, selfs wanneer geen onmiddellike antwoord volg nie.

### <span class="translation-source-anchor" id="multi-stage-channel-promotion"></span>Kanaalbevordering in verskeie stadiums

’n Stil eerste stadium doen ’n inventaris en bevorder slegs geselekteerde stelsels na ’n onverwante tweedestadiumkanaal. Die tweede eindpunt, protokol en proses deel moontlik geen infrastruktuur met die eerste nie. Dit beperk blootstelling van bekwame infrastruktuur en word uitdruklik as ATT&CK T1104 gemodelleer.<sup>[[10]](#references)</sup>

**Opsporing:** koppel `first network process -> downloaded/configured state -> new process or injection -> unrelated destination`; moenie die voorval afsluit nadat die eerste domein geblokkeer is nie.

### <span class="translation-source-anchor" id="cross-protocol-relay-translation"></span>Kruisprotokol-herleivertaling

Verskillende skakels vertaal HTTPS, QUIC, WebSocket, DNS, SSH of ’n boodskapry-API, eerder as om pakkies deursigtig aan te stuur. Vertaling verwyder ’n enkele end-tot-end-protokolvingerafdruk, maar skep poorte met kenmerkende tydsberekening, buffering en semantiese omskakeling. Protokoltunneling (T1572) kan met gevolmagtigdes en diensnabootsing gekombineer word.<sup>[[11]](#references)</sup>

**Opsporing:** soek na poortgashere wat een protokol ontvang en ’n ander begin, met nou gekoppelde gedrag wat grepe en tyd betref; vergelyk die eindpunt se bedoeling met die protokol wat werklik vervoer word.

### <span class="translation-source-anchor" id="passive-activation-on-edge-devices"></span>Passiewe aktivering op randtoestelle

In plaas daarvan om bakenboodskappe te stuur, monitor ’n implantaat verkeer wat reeds ’n roeteerder/VPN bereik en aktiveer dit slegs op ’n magiese waarde, bronpoortpatroon of geverifieerde teken. Normale verkeer gaan voort na die werklike diens. ATT&CK noem dit Traffic Signaling (T1205), met gedokumenteerde voorbeelde van netwerktoestelle en APT’s.<sup>[[12]](#references)</sup>

**Opsporing:** firmware-/lêerintegriteit, rou pakkie-opname tydens ’n gemagtigde ondersoek, onverwagte sokfilters en differensiële diensgedrag. Die afwesigheid van ’n periodieke bakenboodskap bewys nie dat ’n randtoestel skoon is nie.

### <span class="translation-source-anchor" id="serverless-and-ephemeral-origin-rotation"></span>Rotasie van bedienerloos- en kortstondige oorspronge

’n Voorkant behou ’n stabiele logiese identiteit terwyl kortstondige funksies/houers individuele stadiums in verskeie streke/rekeninge hanteer. Dit verminder die leeftyd op skyf en vaste oorsprong-IP-adresse, maar beheervlak-skepping, beeld/lae, rol, geheim, versoek-ID en faktureringstelemetrie word die volhoubare grafiek.

**Opsporing:** behou wolkoudits en aanroepingslogboeke buite die werklading; groepeer ontplooiingsjablone, rolle, omgewingsleutels en voorkant-tot-oorsprong-verhoudings.

### <span class="translation-source-anchor" id="privacy-layer-diversity"></span>Diversiteit van privaatheidslae

’n Operasie kan doelbewus ’n homogene ketting vermy: een kanaal gebruik byvoorbeeld ’n gehuurde aflosbediener, taaktoewysing gebruik ’n openbare objek, ’n uitgang kom via ’n eie laboratorium se sellulêre skakel, en administrasie gebruik ’n aparte organisasienetwerk. Dit verminder die waarde daarvan om een verskaffer te kompromitteer, maar verhoog die risiko van tydsberekening oor verskillende lae en operasionele foute.

**Opsporing:** Stel veldtogtydlyne saam oor identiteit-, DNS-, SaaS-, netwerk- en wolksensors. Soek na gesinchroniseerde toestandsoorgange eerder as identiese aanwysers.

### <span class="translation-source-anchor" id="decentralized-or-transparency-log-dead-drops"></span>Gedesentraliseerde doodposbusse in deursigtigheidslogboeke

’n Akteur kan ’n klein geënkripteerde wyser in enige duursame, openbare stelsel wat slegs byvoegings toelaat, inhoudgeadresseerde berging of deursigtigheidsagtige stroom plaas. Die openbare objek is veerkragtig, maar die presiese indeks/inhoud-hash en die kliënt se peilgedrag word stabiele identifiseerders.

**Opsporing:** Teken volledige API-/objek-identifiseerders en antwoord-hashes aan; maak ’n waarskuwing wanneer nie-standaardprosesse onveranderlike objekte peil en daarna dekodeer of nuwe verbindings maak.

### <span class="translation-source-anchor" id="delayed-store-and-forward-operations"></span>Vertraagde stoor-en-aanstuur-bedrywighede

Interaktiewe C2 skep ’n sterk tydskorrelasie. ’n Stoor-en-aanstuur-ontwerp bondel geënkripteerde take en stuur resultate minute of ure later via ’n ander tou of fisiese oordrag terug. Dit offer responsiwiteit op vir swakker end-tot-end-tydsberekening.

**Opsporing:** Verleng korrelasievensters, modelleer periodieke tou-toegang en ondersoek eindpuntstadiëring. Bondelvorming verskuif die sein van pakkettydsberekening na geskeduleerde proses-/lêergedrag; dit wis dit nie uit nie.

## <span class="translation-source-anchor" id="design-review-think-in-observers"></span>Ontwerphersiening: dink vanuit waarnemers se perspektief

Vul hierdie tabel vir elke roete in, voor ontplooiing en ná insameling:

| Laag | Sien bron? | Sien bestemming? | Sien inhoud? | Stabiele identifiseerders | Bewaar-/regsverantwoordelike |
|---|---:|---:|---:|---|---|
| plaaslike netwerk/draer | | | | | |
| toegangsdienstoegang | | | | | |
| deurgangsoperateur(s) | | | | | |
| exit/redirector/CDN | | | | | |
| gesaghebbende DNS/registrateur | | | | | |
| teiken | | | | | |
| rekening-/betalingsverskaffer | | | | | |

As een gewone verskaffer elke kolom kan invul, bied die argitektuur verhulling teenoor die teiken, maar nie robuuste skeiding nie. As geen interne kontroleerder aktiwiteit na ’n opdrag kan terugvoer nie, is dit ongeskik vir professionele rooi-span-toetsing.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [MITRE ATT&CK — Verkryging van infrastruktuur (T1583), kompromittering van infrastruktuur (T1584) en instaanbediener (T1090)](https://attack.mitre.org/techniques/T1584/)
- [2] [Google Cloud/Mandiant — China-gekoppelde spioenasie-akteurs gebruik ORB-netwerke](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [3] [MITRE ATT&CK — Meerlaagse instaanbediener (T1090.003)](https://attack.mitre.org/techniques/T1090/003/)
- [4] [MITRE ATT&CK — Domeinvoorkanting (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [5] [MITRE ATT&CK — Vinnige DNS-vloei (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [6] [MITRE ATT&CK — Kompromittering van infrastruktuur: Domeine (T1584.001)](https://attack.mitre.org/techniques/T1584/001/)
- [7] [MITRE ATT&CK — Webdiens: Dooie-aflaaibesluitnemer (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [8] [MITRE ATT&CK — Vestig rekeninge (T1585)](https://attack.mitre.org/techniques/T1585/)
- [9] [MITRE ATT&CK — Webdiens: Eenrigtingkommunikasie (T1102.003)](https://attack.mitre.org/techniques/T1102/003/)
- [10] [MITRE ATT&CK — Meerstadiumkanale (T1104)](https://attack.mitre.org/techniques/T1104/)
- [11] [MITRE ATT&CK — Protokoltrekking (T1572)](https://attack.mitre.org/techniques/T1572/)
- [12] [MITRE ATT&CK — Verkeersseinering (T1205)](https://attack.mitre.org/techniques/T1205/)
- [13] [Google Threat Intelligence Group — Ontwrigting van die wêreld se grootste residensiële instaanbedienernetwerk](https://cloud.google.com/blog/topics/threat-intelligence/disrupting-largest-residential-proxy-network)
- [14] [Unit 42 — Die skaduveldtogte: Blootlegging van wêreldwye spioenasie](https://unit42.paloaltonetworks.com/shadow-campaigns-uncovering-global-espionage/)
- [15] [Unit 42 - Blinder Tunnel-veldtog teiken Irakse infrastruktuur](https://unit42.paloaltonetworks.com/blinder-tunnel-targets-critical-infrastructure/)
- [16] [RemControl: KI het die oorlegsels gebou. Slagoffers verloor hul PIN's](https://www.group-ib.com/blog/remcontrol-android-banking-trojan/)
- [17] [Check Point Research — Truuks uit die verlede ontplooi via ondertekende ChatGPT- en Claude-binêre lêers](https://research.checkpoint.com/2026/tricks-from-the-past-deployed-via-signed-chatgpt-and-claude-binaries/)

{{#include ../banners/hacktricks-training.md}}
