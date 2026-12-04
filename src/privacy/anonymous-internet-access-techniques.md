# <span class="translation-source-anchor" id="anonymous-internet-access-technique-catalog"></span>Katalog van tegnieke vir anonieme internettoegang

{{#include ../banners/hacktricks-training.md}}

Dit is die kanonieke inventaris van toegangspaaie. Dit dek protokol- en bedryfs**families**, nie elke verskaffernaam nie. Geen internetroete waarborg anonimiteit nie: rekening-, blaaier-, eindpunt-, tydsberekenings-, betalings-, wolkbeheervlak- en fisiese bewyse kan selfs ’n roete wat perfek lyk, verydel.

Elke inskrywing gebruik dieselfde velde. “Prosedure” beteken ’n wettige ontplooiing of ’n nabootsing in ’n laboratorium wat jy besit. Waar die werklike tegniek afhang van die kompromittering van ’n roeteerder, die steel van toegang of die misbruik van ’n onwillige tussenganger, vervang die demonstrasie dit met stelsels wat deur die oefening besit word.

## <span class="translation-source-anchor" id="coverage-matrix"></span>Dekkingsmatriks

| Familie | Wat die bestemming sien | Sterkste eienskap | Spoed | Behandeling |
|---|---|---|---|---|
| Gedeelde NAT/CGNAT | gedeelde openbare adres | onsekerheid tussen intekenare | hoog | ontplooibaar |
| VPN, VPS, SOCKS-/HTTP-/SSH-instaanbediener | aflosadres | vinnige skeiding van bronadresse | hoog | ontplooibaar |
| Meervoudige hops/gesplete aflos, MASQUE | finale instaanbediener | gesplete kennis of volledige IP-tonnel | high/moderate | ontplooibaar met betroubare aflosbedieners |
| Tor, brug, onion-diens | uitgang- of uie-identiteit | veelparty-roete en gemeenskaplike blaaier | matig | ontplooibaar |
| I2P, GNUnet, mixnet | oorlaag-eweknie/-poort | oorlaag- of tydsberekeningweerstand | low/variable | toepassingspesifiek |
| OHTTP/ODoH, Privaat aflos | gateway/egress | bron-/versoekpartisionering | hoog | slegs ondersteunde toepassings |
| openbare Wi-Fi, reisroeteerder | lokaal-/tonneladres | ligging-/toegangspadverandering | hoog | toestemming vereis |
| sellulêr/eSIM, satelliet | diensverskaffer-/verskafferadres | onafhanklike fisiese opskakel | high/variable | intekening-/diensverskaffer neem waar |
| afgeleë blaaier/springgasheer | afgeleë werkruimte | eindpunt- en uitgaande verbindingskeiding | hoog | ontplooiingsgereed |
| Residensiële/mobiele instaanbediener | verbruiker-/draeradres | voorkoms op verbruikersnetwerk | hoog | kritiek vir toestemming/herkoms |
| ORB/gekompromitteerde aflosbediener | ’n ander slagoffer se adres | verberging van oorsprong en geleende reputasie | hoog | slegs reproduksie in ’n laboratorium onder eie beheer |
| CDN/fronting/redirector | CDN-/vooradres | beskerm die agterkant-infrastruktuur | hoog | goedkeuring deur verskaffer/eienaar vereis |
| vinnige wisseling/DGA/dooiemanstelsel | wisselende nodus/diens | weerstand teen infrastruktuurontdekking | wisselend | slegs reproduksie in ’n laboratorium onder eie beheer |
| Drop/nearest-neighbor | plaaslike adres naby die teiken | oorsteek van ’n geografiese/netwerkgrens | hoog | slegs vir laboratorium op ’n eie webwerf |
| Store-and-forward/offline | gateway of fisiese ontvanger | verminder koppeling op grond van interaktiewe tydsberekening | laag | toepassingspesifiek |
| Inpropbare-/refraksievervoer | Tor-ingang of samewerkende omleidingsinstaanbediener | sensureerbestande bereikbaarheid | wisselend | ondersteunde kliënt of navorsingslaboratorium |
| IPFS-gateway/PIR/afgeleë verkryger | gateway of toepassingsdiens | uitgewer/navraag/versoek-partisionering | wisselend | slegs begrensde toepassing |
| Anycast/QUIC/MPTCP | stabiele makelaar of veelvuldige subvloeie | ontmoetingspunt en sessiekontinuïteit | hoog | beskikbaarheid, nie anonimiteit nie |
| CI/CD-outomatiseringsloper | gehoste loperadres | weggooibare, verantwoordbare uitgaande verbinding | hoog | slegs werkvloei op eie stelsel |
| Nie-IP plaaslike eerste hop | organisasiepoort | verwyder die internetprotokolstapel van die sensor | laag | ontplooiing wat deur die eienaar goedgekeur is |

## <span class="translation-source-anchor" id="direct-shared-nat-and-carrier-grade-nat"></span>Direkte gedeelde NAT en CGNAT (draer-graad-NAT)

**Werking:** verskeie gebruikers deel een publieke adres; die internettoegangsverskaffer koppel intekenaaradresse en -poorte aan die publieke tuple.

**Voordele:** vinnig; geen spesiale kliënt nodig nie; die bestemmingskant se IP-adres alleen kan dalk net ’n huishouding, lokaal of diensverskafferpoel identifiseer.

**Nadele:** die verskaffer kan intekenaar-/poort-/tydkarterings behou; rekeninge en vingerafdrukke bly bestaan; ander gebruikers kan die adres se reputasie benadeel.

**Prosedure:** (1) bevestig of die gemagtigde toegang NAT/CGNAT gebruik; (2) teken die presiese publieke IP-adres en bronpoort by ’n eindpunt wat jy besit aan; (3) hou toepassingidentiteite geskei; (4) moenie gedeelde adressering as ’n privaatheidsmaatreël beskou nie; (5) gebruik ’n sterker roete as die ISP nie bestemmings mag ken nie.

**Opsporing:** bestemmings behoort die bronpoort en presiese tyd te behou, nie net die IP-adres nie. Verskaffers korreleer NAT-toewysingslogboeke; ondersoekers koppel rekening-/toestel-/blaaierbewyse.

## <span class="translation-source-anchor" id="commercial-vpn"></span>Kommersiële VPN

**Werking:** ’n geënkripteerde voltonnelverbinding eindig by die VPN; bestemmings sien die VPN se uitgaande verkeer. Die VPN kan gewoonlik die bron, tydsberekening en bestemmings aan mekaar koppel.

**Voordele:** vinnig; eenvoudig; beskerm teen plaaslike passiewe waarneming; stabiele of gedeelde uitgangspunte; geskik vir beheerde rooi-span-uitgaande verkeer.

**Nadele:** gekonsentreerde vertroue; fakturerings-/aanmeldtelemetrie; foute met noodskakelaar/DNS/IPv6; gedeelde uitgangspunte word dikwels weens hul reputasie geblokkeer.

**Prosedure:** (1) identifiseer die verskaffer, eienaar, jurisdiksie, databewaring en assesseringsbeleid; (2) installeer die amptelike, ondertekende kliënt; (3) aktiveer voltonnel-, altyd-aan- en faalgeslote gedrag; (4) stuur DNS en IPv6 doelbewus deur die tonnel; (5) verifieer die waargenome IPv4/IPv6/DNS by ’n eindpunt wat jy besit; (6) stop/herkoppel die tonnel en bevestig dat daar geen onbeskermde terugval is nie.<sup>[[1]](#references)</sup>

**Opsporing:** plaaslike netwerke sien ’n lang geënkripteerde verbinding na VPN-infrastruktuur; verskaffers het stawings-/verbindingrekords; bestemmings gebruik ASN/reputasie saam met rekening-, TLS-/blaaier- en gedragskorrelasie.

## <span class="translation-source-anchor" id="self-hosted-vpn-or-rented-vps-egress"></span>Selfgehoste VPN of uitgaande verkeer via ’n gehuurde VPS

**Werking:** die operateur beheer ’n WireGuard-/OpenVPN-poort of stuur verkeer deur ’n gehuurde bediener.

**Voordele:** voorspelbare hoë spoed; vaste adres wat by ’n toelaatlys gevoeg kan word; pasgemaakte aantekening/brandmuur; goeie beheer oor insidente.

**Nadele:** klein anonimiteitsgroep; wolkhulptenant, betaling, bronaanmelding, API en beeldgeskiedenis koppel die operateur daaraan; ’n kenmerkende nuwe bediener is maklik om saam te groepeer.

**Prosedure:** (1) skep ’n organisasieprojek vir die spesifieke opdrag; (2) voorsien ’n ondersteunde beeld en vaste adres; (3) beperk bestuur tot MFA-/sleutelgebaseerde administrasie; (4) stel voltonnel-uitgaande verkeer en DNS op; (5) laat slegs bestemmings binne die omvang toe waar dit prakties is; (6) toets lek-/mislukkingsgedrag; (7) behou kontroleerderouditrekords; (8) vernietig geloofsbriewe en hulpbronne wanneer die omgewing afgebreek word.

**Opsporing:** korreleer die gasheer-ASN, die adres wat eerste waargeneem is, die sertifikaat-/diensvingerafdruk en skanderingsgedrag; wolkeienaars gebruik beheervlak-, konsole-, fakturerings- en vloeilogboeke.

## <span class="translation-source-anchor" id="http-connect-socks-and-ssh-forwarding"></span>HTTP CONNECT-, SOCKS- en SSH-aanstuur

**Werking:** ’n toepassing vra ’n instaanbediener om ’n TCP-stroom oop te maak; SOCKS kan, afhangend van die weergawe, ook naamresolusie en UDP vervoer; SSH stuur strome binne een geënkripteerde sessie aan.

**Voordele:** liggewig; per toepassing; vinnig; nuttig om verbindings te ketting en gesegmenteerde netwerke te bereik.

**Nadele:** toepassings kan dit omseil; DNS kan uitlek; die instaanbediener sien aangrensende eindpunte; blaaierstatus bly behoue; oop instaanbedieners kan lokvalle of gekompromitteerde stelsels wees.

**Prosedure:** (1) ontplooi die instaanbediener op ’n gasheer wat jy besit; (2) vereis verifikasie en beperk die bron/bestemming; (3) stel een weggooibare toepassingsprofiel op; (4) verseker afstands-DNS-resolusie waar nodig; (5) verifieer met ’n DNS-/HTTP-eindpunt wat jy besit; (6) blokkeer direkte uitgaande verkeer vir die werklas; (7) inspekteer en roteer instaanbedienerbewyse.

**Opsporing:** identifiseer prosesse wat tonnels kan gebruik, CONNECT-/SOCKS-onderhandeling, lang SSH-sessies en bestemmings wat nie met die toepassing strook nie; instaanbedienerlogboeke kan strome rekonstrueer.

## <span class="translation-source-anchor" id="url-rewriting-web-proxy-and-browser-proxy-extension"></span>Webinstaanbediener wat URL’s herskryf en blaaierinstaanbedieneruitbreiding

**Werking:** ’n webwerf haal ’n bestemming op en herskryf skakels/vorms deur sy eie oorsprong, of ’n uitbreiding stuur blaaierversoeke na ’n instaanbediener. Die bestemming sien die diens, terwyl die diens gewone teks kan sien nadat TLS beëindig is, en inhoud kan invoeg of behou.

**Voordele:** geen stelselwye kliënt nie; vinnig vir eenvoudige blaai; werk waar VPN-installasie onmoontlik is.

**Nadele:** die instaanbediener kan aanmeldbewyse/inhoud lees, aflaaie herskryf en gebruikers vingerafdruk; skrifte/WebSockets/aflaaie kan dit omseil; die blaaieruitbreiding het breë voorregte; klein anonimiteitstel en gereelde blokkering.

**Prosedure:** (1) gebruik slegs ’n instaanbediener wat deur die organisasie bedryf word vir gemagtigde toetsing; (2) isoleer dit in ’n weggooibare blaaier sonder persoonlike rekeninge; (3) verbied die invoer van wagwoorde en sensitiewe aflaaie; (4) verifieer dat elke subhulpbron op ’n bladsy wat jy besit deur die instaanbediener opgelos word; (5) toets WebSocket-, aflaai- en vormgedrag; (6) verwyder die uitbreiding/profiel ná gebruik.

**Opsporing:** die bestemming teken die instaanbediener aan; ondernemingsinstaanbediener-/DNS-logboeke en die uitbreidinginventaris identifiseer die diens; inhoudsekuriteit/verslagdoening of subhulpbronne as kanaries wat jy besit, onthul direkte omseiling; instaanbedienerlogboeke koppel gebruikersessies aan teikens.

## <span class="translation-source-anchor" id="multi-hop-proxy-or-provider-multi-hop-vpn"></span>Meerhop-instaanbediener of instaan-VPN-verskaffer met meerhoproetering

**Werking:** ’n ingang sien die bron, terwyl een of meer deurgangsrelêers dit skei van ’n uitgang wat die bestemming sien.

**Voordele:** geen gewone relêer hoef albei kante te ken nie; mislukking of beslaglegging op een nodus onthul minder; buigsame geografie.

**Nadele:** gedeelde administrasie/logboeke ondermyn die skeiding; latensie; tydsberekeningskorrelasie; meer fout- en DNS-roetes; dieselfde rekening/betaling kan al die hoppe aan mekaar koppel.

**Prosedure:** (1) bepaal watter waarnemer elke hop uitsluit; (2) gebruik relêers wat onafhanklik geadministreer word en wat jy besit/goedgekeur het wanneer skeiding belangrik is; (3) dwing toegang slegs via die ingang vanaf die werklas af; (4) verseker dat elke relêer slegs die volgende hop kan bereik; (5) verifieer logboeke by elke laag; (6) stop elke hop en bevestig dat verkeer by mislukking geblokkeer word. Reproduseer met [Lab 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain).

**Opsporing:** korreleer aangrensende NetFlow-tydsberekening/-volume, herhaalde instaanbedienerhanddrukke en gemeenskaplike beheerderinfrastruktuur; moenie die operateur se geografie uit die uitgang aflei nie.

## <span class="translation-source-anchor" id="split-knowledge-application-relay-and-ohttp"></span>Toepassingsrelêer met verdeelde kennis en OHTTP

**Meganika:** die kliënt enkripteer ’n staatlose HTTP-boodskap vir ’n poort en stuur dit deur ’n aflosbediener. Die aflosbediener sien die kliënt se IP-adres, maar nie die versoek nie; die poort sien die versoek, maar gewoonlik net die aflosbediener se IP-adres.

**Voordele:** sterk, ouditeerbare privaatheidskeiding vir ondersteunde versoeke; laer las as algemene anonimiteitsnetwerke.

**Nadele:** nie vir willekeurige blaai nie; koekies/staafverifikasie kan weer skakeling moontlik maak; samespanning tussen aflosbediener en poort en verkeersontleding bly moontlik; die toepassing moet dit implementeer.

**Prosedure:** (1) kies ’n toepassing wat RFC 9458 uitdruklik ondersteun; (2) verifieer poortsleutels via die amptelike konfigurasiepad; (3) vermy stabiele velde per gebruiker; (4) stuur slegs die ondersteunde staatlose versoek; (5) vergelyk die aflosbediener-, poort- en teikenlogboeke; (6) toets sleutelrotasie/-faling sonder direkte terugval.<sup>[[2]](#references)</sup>

**Opsporing:** ondernemings-eindpunte stel die proses wat die versoek begin en die OHTTP-aflosbediener bloot; poorte bespeur verkeerd gevormde/herhaalde verkeer; tydsberekening en stabiele inhouds-/rekeningvelde kan versoeke met mekaar verbind.

## <span class="translation-source-anchor" id="masque-connect-udpconnect-ip-and-http-privacy-proxies"></span>MASQUE CONNECT-UDP/CONNECT-IP en HTTP-privaatheidsinstaanbedieners

**Meganika:** HTTP Extended CONNECT oor TLS/QUIC dra UDP- of IP-pakkies deur ’n instaanbediener. Dit kan ’n moderne VPN-agtige tonnel implementeer en vervoer met HTTP/3 laat saamsmelt, maar die instaanbediener bly ’n waarnemer.<sup>[[3]](#references)</sup>

**Voordele:** doeltreffende multiverbinding/roaming; ondersteun UDP of volledige IP; kan deur moderne HTTP-infrastruktuur ontplooi word.

**Nadele:** nie ’n anonimiteitsnetwerk nie; die instaanbediener/rekening sien die bron en bestemmings; QUIC-/HTTP-vingerafdrukke en bekende paaie is vir eindpunte/diensverskaffers sigbaar.

**Prosedure:** (1) gebruik ’n kliënt/diens wat ondersteuning vir RFC 9298/9484 dokumenteer; (2) staaf die instaanbedienersertifikaat/-konfigurasie; (3) definieer toegelate teikenroetes; (4) aktiveer geënkripteerde DNS binne die pad; (5) verifieer UDP, TCP, IPv6 en oorskakeling teenoor eindpunte wat jy besit; (6) ondersoek instaanbediener se versoek- en vloeilogboeke.

**Opsporing:** eindpunte sien die kliëntproses en virtuele koppelvlak; netwerke kan volgehoue QUIC/TLS-verbindings na ’n instaanbediener klassifiseer; instaanbedienerlogboeke stel CONNECT-teiken/-pad en toegewysde roetes bloot.

## <span class="translation-source-anchor" id="tor-browser"></span>Tor-blaaier

**Meganika:** Tor kies wag-, middel- en uitgangsaflosbedieners; gelaagde enkripsie beperk wat elke aflosbediener kan sien. Tor-blaaier bied ’n gestandaardiseerde blaaier wat ontwerp is om vingerafdrukke teë te werk.

**Voordele:** ’n groot openbare anonimiteitspoel; geen gewone enkele aflosbediener ken albei kante nie; bestemmings kan nie aan mekaar gekoppel word nie, sonder dat jy bedieners hoef te bedryf.

**Nadele:** stadiger; hoofsaaklik vir TCP; reputasie-/blokkeringsprobleme by uitgangsaflosbedieners; aanmeldings en bekendmakings identifiseer die gebruiker; korrelasie van tydsberekening met lae latensie bly moontlik.

**Prosedure:** (1) laai Tor-blaaier van die projek af en verifieer dit; (2) behou die verstekinstellings en vermy uitbreidings; (3) kies ’n gepaste sekuriteitsvlak; (4) skep ’n aparte identiteit/sessie; (5) vermy identifiserende rekeninge en eksterne aktiewe dokumente; (6) gebruik HTTPS of geverifieerde uiedienste; (7) verifieer die uitgang slegs met ’n eindpunt wat jy besit.<sup>[[4]](#references)</sup>

**Opsporing:** plaaslike netwerke kan bekende wagverkeer identifiseer, tensy ’n brug/vervoer gebruik word; bestemmings sien uitgangsaflosbedieners en Tor-blaaiergedrag; waarnemers aan albei kante kan tydsberekening/volume korreleer.

## <span class="translation-source-anchor" id="tor-bridges-and-pluggable-transports"></span>Tor-brûe en inpropbare vervoermetodes

**Meganika:** ’n nie-openbare brug vervang die openbare wagaflosbediener; obfs4, Snowflake of WebTunnel verander die eerstehop-vervoer om eenvoudige blokkering/ondersoek te weerstaan.

**Voordele:** omseil sensuur en verberg duidelike bestemmings van openbare aflosbedieners; behou die Tor-kring ná ingang.

**Nadele:** vervoermodusse/ontdekking van brûe bly moontlik; wisselvallige werkverrigting; bied geen bykomende beskerming teen rekeninge of globale tydskorrelasie nie.

**Prosedure:** (1) probeer eers Tor direk; (2) kies in Tor-blaaier se verbindingsinstellings ’n ingeboude ondersteunde vervoermodus of vra vir ’n amptelike brug; (3) moenie lukrake binêre lêers/lyste gebruik nie; (4) koppel en voer ’n onskadelike toets uit; (5) toets herverbinding en die klok; (6) hou alle ander blaaierinstellings op die standaardwaardes.<sup>[[5]](#references)</sup>

**Opsporing:** Sensore gebruik bestemmingsontdekking, protokol-/vloeiklassifikasie en aktiewe ondersoek; verdedigers moet die gebruik van omseiling van ’n kompromittering onderskei en op eindpuntprosesse/-konteks staatmaak.

## <span class="translation-source-anchor" id="vpn-before-tor-and-tor-before-vpn"></span>VPN vóór Tor en Tor vóór VPN

**Meganika:** VPN-voor-Tor verberg direkte Tor-gebruik vir die toegangs-ISP, maar stel die bron aan die VPN bloot. Tor-voor-VPN gee die VPN verkeer ná Tor en dikwels ’n stabiele kliënt-/tonnelidentiteit.

**Voordele:** verwyder ’n spesifieke waarnemer wanneer dit korrek ontwerp is; kan netwerke bereik wat een laag blokkeer.

**Nadele:** kompleksiteit, ’n ongewone vingerafdruk, lekkasies, ’n kleiner anonimiteitsgroep en valse vertroue; die Tor Project beskou kombinasies as gevorderd.<sup>[[6]](#references)</sup>

**Prosedure:** (1) skryf neer watter waarnemer verwyder en watter nuwe waarnemer bekendgestel word; (2) gebruik ’n weggooibare omgewing; (3) vestig slegs die bedoelde buitenste roete; (4) dwing firewall-roetes af; (5) verifieer DNS/IPv4/IPv6 en elke mislukkingsvolgorde; (6) vergelyk albei verskaffers se sigbaarheid; (7) laat vaar die stapeling as dit geen meetbare voordeel inhou nie.

**Opsporing:** plaaslike/VPN-/Tor-waarnemers sien verskillende aangrensende lae; tydsberekening bly end-tot-end; ongewone geneste tonnelvingerafdrukke en verskafferrekeninge kan sessies aan mekaar koppel.

## <span class="translation-source-anchor" id="onion-service"></span>Uiediens

**Meganika:** sowel die kliënt as die diens bou Tor-kringe na ’n ontmoetingspunt, wat die diens se IP verberg en ’n uitgang vermy.

**Voordele:** beskerming van die bron en diens se ligging; end-tot-end-uieverifikasie; geen openbare inkomende poort nie; opsionele kliëntmagtiging.

**Nadele:** die oorsprong kan deur opdaterings/ontledings/foute uitlek; die uiesleutel is krities; toepassingsidentiteit/tydsberekening en kompromittering van die gasheer bly risiko’s.

**Prosedure:** (1) isoleer die toepassing en bind dit slegs aan loopback/socket; (2) installeer ’n ondersteunde Tor-weergawe; (3) stel ’n v3-uiediens op volgens amptelike instruksies; (4) beskerm/rugsteun sy sleutel slegs as ’n stabiele identiteit nodig is; (5) voeg kliëntmagtiging by vir geslote gebruik; (6) verwyder derdeparty-versoeke; (7) verifieer ekstern dat die oorsprong nie bereikbaar is nie.<sup>[[7]](#references)</sup>

**Opsporing:** gasheer-/netwerkverdedigers vind Tor-prosesse/-konfigurasie en uitgaande kringe; toepassingsfoute, DNS, sertifikate of derdepartyhulpbronne kan die oorsprong blootlê.

## <span class="translation-source-anchor" id="i2p-internal-services"></span>I2P-interne dienste

**Meganika:** I2P gebruik afsonderlike eenrigtingtonnels vir inkomende en uitgaande verkeer na bestemmings binne die oorlegnetwerk; uitgaan-instaanbedieners na die openbare internet voeg ’n vertrouenspunt by.

**Voordele:** gedesentraliseerde interne publisering; geen afhanklikheid van ’n amptelike uitgang nie; afsonderlike inkomende en uitgaande roetes.

**Nadele:** nie ’n algemene plaasvervanger vir die web nie; kleiner ekosisteem; gedrag van eweknieë wat lank aanhou; ’n uitgaan-instaanbediener kan openbare blaaiwerk waarneem.

**Prosedure:** (1) installeer vanaf die amptelike bron; (2) gebruik ’n toegewyde konteks; (3) laat integrasie/bandwydtestabilisering toe; (4) verkry toegang tot ’n I2P-inheemse diens wat jy besit; (5) vermy uitgaan-instaanbedieners tensy dit uitdruklik vereis word; (6) verifieer dat afsluiting geen direkte terugvalroete bied nie; (7) ondersoek plaaslike eweknie- en dienslogboeke.<sup>[[8]](#references)</sup>

**Opsporing:** plaaslike netwerke sien langdurige eweknieverkeer en selflaaigedrag; eindpunte openbaar roeteerder-/toepassingsprosesse; uitgaan-instaanbedieners teken uitgange aan.

## <span class="translation-source-anchor" id="mixnets"></span>Mengnetwerke

**Meganika:** pakkies van vaste grootte, bondelverwerking, vertraging, herrangskikking en dekkingsverkeer verminder tydskorrelasie; poorte verbind toepassings.

**Voordele:** beter weerstand teen tydsberekeningsontleding as laevertragingsinstaanbedieners; nuttig vir asinchroniese boodskappe/transaksies.

**Nadele:** vertraging, bandwydteoorhoofse koste, kleiner ontplooiings- en toepassingsbeperkings; poort- en rekeningmetadata kan behoue bly.

**Prosedure:** (1) kies ’n onderhoude kliënt en ondersteunde toepassing; (2) lees die werklike bedreigingsmodel; (3) installeer in ’n aparte kompartement; (4) stuur onskadelike data na ’n eindpunt wat jy besit; (5) meet vertraging/betroubaarheid en die antwoordpad; (6) toets poortfaling; (7) moet nooit vertragings/dekverkeer uitskakel bloot vir spoed nie.<sup>[[9]](#references)</sup>

**Opsporing:** eindpunte identifiseer die kliënt; toegangnetwerke kan poorte/pakketkadens klassifiseer; poorte en uitgangspunte sien aangrensende rolle, terwyl breër korrelasie langer statistiese tydvensters vereis.

## <span class="translation-source-anchor" id="gnunet-anonymous-file-sharing"></span>GNUnet-anonieme lêerdeling

**Meganismes:** GNUnet kan publiseer-/soek-/aflaaiversoeke deur eweknieë roeteer en dekverkeer byvoeg volgens ’n anonimiteitsvlak. Sy eie dokumentasie waarsku dat verstekvlak 1 nie dekverkeer vereis nie en dat kragtige verkeersontleding moontlik die oorsprong kan identifiseer.<sup>[[10]](#references)</sup>

**Voordele:** gedesentraliseerde, toepassingsgeïntegreerde anonieme deling; verstelbare vereiste vir dekverkeer.

**Nadele:** nie gewone anonieme webtoegang nie; koste in werkverrigting/berging; beperkings van eweknieë en verkeersontleding; GNUnet VPN-dokumentasie sê dat sy IP-oorleg nie goeie anonimiteit bied nie.

**Prosedure:** (1) installeer ’n onderhoude amptelike bouweergawe; (2) isoleer ’n toetspoort; (3) beperk bandwydte/berging; (4) publiseer ’n onskadelike, unieke toetslêer met ’n gekose anonimiteitsvlak; (5) haal dit van ’n ander eweknie wat jy besit af; (6) teken dekverkeer en vertraging aan; (7) moenie beweer dat die IP-VPN-komponent gelykwaardige anonimiteit bied nie.

**Opsporing:** eweknie-aanvangsverbinding, oorlegverkeer, plaaslike datastoor/proses en lêeridentifiseerders; ’n breë waarnemer kan verkeersvolume teenoor dekverkeer ontleed.

## <span class="translation-source-anchor" id="encrypted-dns-odoh-and-ech"></span>Geënkripteerde DNS, ODoH en ECH

**Meganismes:** DoH/DoT/DoQ enkripteer die verbinding met ’n resolver; ODoH skei die kliëntadres van die navraag tussen die instaanbediener en resolver; ECH enkripteer die interne TLS ClientHello/bedienernaam.

**Voordele:** verwyder gewone teks-DNS/SNI uit die sig van sommige plaaslike waarnemers; ODoH verdeel kennis van die bron/navraag.

**Nadele:** nie ’n IP-anonimiteitspad nie; resolver/instaanbediener/bediener behou elk hul rol; bestemmings-IP/tydsberekening/volume en eindpunt bly sigbaar; terugval kan inligting uitlek.

**Prosedure:** (1) kies of die bedryfstelsel, toepassing of tonnel DNS hanteer; (2) aktiveer streng geënkripteerde modus of ondersteunde ODoH; (3) toets ’n unieke domein wat jy besit; (4) neem ’n plaaslike opname om te bevestig dat geen onversluierde navraag sigbaar is nie; (5) laat die resolver faal en verifieer die beoogde gedrag; (6) bevestig vir ECH dat die bedienerdiagnostiek aanvaarding van die interne ClientHello toon.<sup>[[11]](#references)</sup>

**Opsporing:** eindpunt-/resolverlogboeke stel navrae bloot; netwerke identifiseer geënkripteerde-resolver-eindpunte en bestemmingsverbindings; ECH-status is by eindpunte/CDN sigbaar, selfs wanneer dit op die netwerkpad versteek is.

## <span class="translation-source-anchor" id="split-provider-privacy-relay"></span>Privaatheidsaflos met geskeide verskaffers

**Meganismes:** produkte soos iCloud Private Relay gebruik ’n ingangspunt wat die kliënt ken en ’n onafhanklik bedryfde uitgangspunt wat die bestemming ken, met hantering van ’n growwe streek.

**Voordele:** maklike verdeling van kennis; vinnig; geïntegreerde DNS-/webbeskerming vir ondersteunde verkeer.

**Nadele:** produk-/toepassingsomvang is beperk; rekening-/platformverskaffer identifiseer steeds die kliënt; nie arbitrêre stelselanonieme werking nie; risiko’s van samespanning/regstappe en tydsberekening.

**Prosedure:** (1) bevestig presies watter toepassings en verkeerstipes ondersteun word; (2) aktiveer die funksie binne ’n toegewyde platformkonteks waar toepaslik; (3) kies streekgedrag; (4) toets Safari/DNS en onondersteunde toepassings afsonderlik; (5) ondersoek die bestemmingsadres; (6) toets netwerkwisseling/faling.<sup>[[12]](#references)</sup>

**Opsporing:** toegang sien inkomende verkeer; bestemming sien uitgaande verkeer; platform-/aflosbedienerlogboeke en rekeningrekords dek hul onderskeie lae; toepassings wat nie ondersteun word nie, stel normale paaie bloot.

## <span class="translation-source-anchor" id="remote-browser-vdi-rdp-or-organization-jump-host"></span>Afgeleë blaaier, VDI, RDP of organisasie se springbediener

**Werking:** blaai en gereedskapuitvoering vind op ’n afgeleë stelsel plaas; die bestemming sien die stelsel se uitgaande verkeer, terwyl die werkruim verskaffer die operateurverbinding en beheervlak sien.

**Voordele:** vinnig; isoleer riskante inhoud; stabiele, beheerde uitgaande verkeer; wegdoenbare toestand en sterk organisatoriese ouditering.

**Nadele:** verskaffer-/administrateur kan die sessie/rekening waarneem; skerm-/knipbord-/lêerkanale lek inligting; afgeleë blaaier se vingerafdruk kan uniek wees; nie anoniem vir die werkruimeienaar nie.

**Prosedure:** (1) skep een werkruimte wat deur die organisasie besit word vir elke opdrag; (2) vereis MFA en beperk administrasie; (3) deaktiveer of beperk knipbord/oplaai/aflaai; (4) stuur verkeer deur goedgekeurde, vaste uitgaande verkeer; (5) gebruik geen persoonlike IdP/sinkronisering nie; (6) voer slegs nagegane bewyse uit; (7) vernietig die werkruimte en geloofsbriewe volgens skedule.

**Opsporing:** verskaffer- en IdP-logboeke koppel gebruikers aan sessies; bestemmings groepeer werkruimte se uitgaande verkeer/blaaier; ondernemingsverdedigers identifiseer afstandbeheerprotokolle en abnormale wolksessies.

## <span class="translation-source-anchor" id="public-or-guest-wi-fi"></span>Openbare of gas-Wi-Fi

**Werking:** verkeer verlaat die netwerk deur die lokaal se NAT of ’n tonnel wat daar begin is.

**Voordele:** hoë spoed en ’n gedeelde adres wat nie die huisadres is nie; geen toegewyde infrastruktuur nie.

**Nadele:** bewyse van assosiasie met die lokaal/DHCP/portaal, kameras, aankope en ligging; kwaadwillige eweknieë/toegangspunte; gebruiksvoorwaardes; fisiese risiko.

**Prosedure:** (1) verkry toegang wat aan gaste gebied word en bevestig die SSID by personeel; (2) gebruik ’n bygewerkte toestel met lae vertrouensvlak; (3) deaktiveer deling/outomatiese aansluiting en aktiveer private MAC; (4) voltooi die portaal sonder ’n hergebruikte identiteit; (5) begin ’n VPN-/Tor-pad wat verkeer sluit indien dit faal; (6) verifieer verkeer deur die gekoppelde toestel; (7) vergeet die netwerk.

**Opsporing:** die lokaal korreleer AP, MAC, DHCP, portaal en tyd; bestemming sien lokaal/tonnel; ondersoekers kombineer fisiese en toestelbewyse. Moet nooit toegangsbeheer omseil nie.

## <span class="translation-source-anchor" id="travel-router"></span>Reisroeteerder

**Werking:** ’n roeteerder wat die operateur besit, koppel aan die lokaal se Wi-Fi/Ethernet en bied ’n geïsoleerde interne netwerk met afgedwonge tonnelbeleid.

**Voordele:** isoleer werkstasies; sentrale noodskakelaar/DNS; konsekwente kliëntnetwerk; beskerm bevoorregte eindpunte teen plaaslike uitsendings.

**Nadele:** roeteerder word ’n stabiele radio-/DHCP-vingerafdruk; vergroot die aanvalsvlak; aanmeldportale en toestelverbinding kan die tonnel omseil.

**Prosedure:** (1) werk ondersteunde fermware by; (2) stel unieke bestuursbewyse in en deaktiveer WAN-admin/WPS/UPnP; (3) stel ’n private MAC vir die stroomopverbinding in waar dit toegelaat word; (4) skep ’n aparte interne SSID; (5) dwing ’n brandmuurbeleid vir DNS/IPv6 oor die volle tonnel af; (6) toets die portaal, heraansluiting en tonnelfaling.

**Opsporing:** die lokaal sien die roeteerder se assosiasie en verkeerspatroon; plaaslike RF-/DHCP-vingerafdrukke identifiseer dit; VPN-verskaffer sien die bron by die lokaal.

## <span class="translation-source-anchor" id="cellular-prepaid-sim-and-esim"></span>Sellulêr, voorafbetaalde SIM en eSIM

**Werking:** ’n modem gebruik die draer se radiotoegang en draer-NAT; ’n VPN-/Tor-laag kan die uitgangspunt wat die bestemming sien, verander.

**Voordele:** onafhanklik van plaaslike bedrade/Wi-Fi-netwerk; mobiel; hoë spoed; nuttige terugverbinding vir gemagtigde ontplooiings.

**Nadele:** draer ken intekenaar/eSIM, IMSI, IMEI, selle, tyd en toegewysde poorte; registrasiewette verskil; saamplek met persoonlike foon koppel toestelle.

**Prosedure:** (1) verkry diens wettig met die vereiste besonderhede korrek; (2) gebruik ’n aparte modem/toestel wat deur die organisasie besit word; (3) teken dit by die oefeningsbeheerder aan; (4) deaktiveer onverwante radio’s/rekeninge; (5) stel die goedgekeurde tonnel op; (6) toets of gekoppelde kliënttoestelle dit inderdaad gebruik; (7) verifieer aannames oor die verskaffer en databehoud voor die reis.<sup>[[13]](#references)</sup>

**Opsporing:** diensverskafferrekords en RF-ligging; onderneming se USB-/PCI-/MDM-inventaris en opnames van ongemagtigde warmkolle; tydsberekening van bestemmings/tonnels.

## <span class="translation-source-anchor" id="satellite-internet-and-satellite-downlink-abuse"></span>Satellietinternet en misbruik van satellietafskakels

**Werking:** normale diens gebruik ’n geregistreerde terminaal/verskaffer. Met ouer eensydige DVB-S-misbruik kon ’n ontvanger binne ’n straal ongeënkripteerde afskakelverkeer waarneem wat aan ’n wettige intekenaar gerig is, terwyl ’n ander roete vir uitgaande versoeke gebruik is.

**Voordele:** wye dekking; onafhanklike laaste kilometer; historiese eensydige misbruik kon C2 verkeerdelik aan ’n intekenaar se geografiese ligging toeskryf.

**Nadele:** toerusting-/RF-/verskafferrekords; vertraging en dekking; moderne tweerigtingstelsels verskil; uitgaande roete en asimmetriese roetering bly bewyse.

**Prosedure:** registreer vir wettige toegang ’n terminaal wat jy besit en tonnel verkeer soos vereis. Om historiese Turla-gedrag na te boots, speel sintetiese eensydige pakkie-opnames in ’n RF-vrye laboratorium af en toets of ontleders ’n antwoord bespeur aan ’n gasheer wat geen versoek gestuur het nie; moenie regstreekse satellietverkeer onderskep nie.<sup>[[14]](#references)</sup>

**Opsporing:** telemetrie van verskaffer/terminaal, RF-rigtingbepaling, onmoontlike/asimmetriese vloei, teenstrydighede in RTT/roetering en wanwarekonfigurasie.

## <span class="translation-source-anchor" id="residentialmobile-proxy-or-consented-proxyware"></span>Residensiële/mobiele instaanbediener of instaanbedienersagteware met toestemming

**Werking:** ’n terugverbinding-poort ken verbruikersbreëband-/mobiele uitgangspunte toe, hetsy klewerig of roterend. Die aanbod kan op toestemming berus, op misleidende wyse saamgebondel wees of kwaadwillig wees.

**Voordele:** hoë spoed; geografiese keuse; verbruikers-ASN omseil sommige gasheerblokke; groot poele.

**Nadele:** herkoms/toestemming en regsrisiko; makelaar sien die kliënt; besmette uitgangspunte benadeel slagoffers; rotasie skep afwykings; duur en onbetroubaar.

**Prosedure:** gebruik vir nabootsing slegs gedokumenteerde agente wat deur die organisasie besit word en waarvoor ingeligte toestemming verkry is: (1) skryf toetspunte in; (2) inventariseer eienaars/IP’s; (3) stel ’n poort op; (4) wissel tussen klewerige/per-versoek-modusse; (5) stuur slegs na ’n teiken wat jy besit; (6) vergelyk poort-/uitgangspunt-/teikenlogboeke; (7) verwyder elke agent.

**Opsporing:** onmoontlike reis; stabiele blaaier/rekening ondanks vinnige IP-/ASN-veranderinge; terugverbindingprotokolle; proses-/netwerkspore van instaanbedienersagteware en verhoudings tussen makelaars/beheerders.

## <span class="translation-source-anchor" id="orb-botnet-and-compromised-edge-device-relays"></span>ORB-, botnet- en gekompromitteerde randtoestel-aflosse

**Werking:** gehuurde of gekompromitteerde roeteerders/IoT-toestelle/bedieners vorm toegangs-, deurgangs- en uitgangsrolle wat as ’n vloot geadministreer word. Verskeie APT-kliënte kan dit deel.

**Voordele:** geleende reputasie/geografiese ligging; kortstondige uitgangspunte; veerkragtige meerhop-netwerk; swak direkte verband tussen akteur en IP.

**Nadele:** kriminele viktimisering; patroonspore van inplantings/beheerders en vloot; beslaglegging op tussengangers; wisselvallige werkverrigting; diensrekords van operateurs/kliënte.

**Prosedure:** moenie ooit werklike toestelle kompromitteer nie. Gebruik [Laboratorium 1](authorized-adversary-emulation-labs.md#lab-1-owned-orb-and-redirector-chain): (1) skep geïsoleerde toegangs-/deurgangs-/teikennetwerke; (2) koppel afloshouers met twee netwerkverbindings wat jy besit; (3) stuur slegs een toetspoort aan; (4) stuur ’n onskadelike versoek; (5) verifieer dat die teiken slegs die uitgangspunt sien; (6) wissel die uitgangspunt; (7) breek alle benoemde bates af.<sup>[[15]](#references)</sup>

**Opsporing:** volg topologie, poorte/dienste, beheerderverhoudings, inplantingvingerafdrukke en noduslewensiklus; sentraliseer telemetrie oor randkonfigurasie/-vloei/-integriteit; moenie uitgangs-IP met die akteur gelykstel nie.

## <span class="translation-source-anchor" id="cdn-redirector-domain-fronting-and-domainless-fronting"></span>CDN-aanstuurbediener, domeinfronting en domeinlose fronting

**Werking:** ’n publieke edge stuur slegs verkeer aan wat by ’n grammatika pas; fronting plaas ’n onskuldige buitenste SNI en ’n ander innerlike HTTP-gesag, of ’n leë SNI, wanneer die tussenganger dit toelaat.

**Voordele:** verberg/beskerm die agterkant; vinnige wêreldwye edge; laat die bestemming saamsmelt met ’n gedeelde diens; vinnige oorskakeling.

**Nadele:** CDN sien alle roetering en huurders; baie verskaffers verbied fronting oor huurders heen; SNI-/Host-/proses-/vloeivingerafdrukke en rekeningartefakte; hergebruik van konfigurasies groepeer veldtogte.

**Prosedure:** reproduseer dit slegs op ’n eie omgekeerde instaanbediener met [Laboratorium 2](authorized-adversary-emulation-labs.md#lab-2-snihost-mismatch-and-redirector-logging): skep ’n plaaslike sertifikaat/edge, roeteer een Host wat nie ooreenstem nie na ’n eie teiken, teken SNI en Host aan, stuur normale/nie-ooreenstemmende versoeke, en verwyder dan die houers.<sup>[[16]](#references)</sup>

**Opsporing:** vergelyk SNI/ECH/Host/`:authority` by die eindpunt of terminerende edge; verbind die aanvangsproses, huurder/oorsprong, versoekgrammatika en vloeiritme.

## <span class="translation-source-anchor" id="dynamic-dns-dga-fast-flux-and-double-flux"></span>Dinamiese DNS, DGA, fast flux en double flux

**Werking:** DDNS dateer ’n stabiele naam op; DGA lei veranderende kandidaatname af; fast flux roteer diensadresse met ’n lae TTL; double flux roteer ook naambedieners.

**Voordele:** veerkragtige ontdekking; vinnige vervanging van infrastruktuur; beskerm die beheerder agter baie nodusse.

**Nadele:** DNS skep gesentraliseerde telemetrie; entropie/NXDOMAIN/omwenteling; lae TTL en breë ASN-patrone; registrasie en gesaghebbende infrastruktuur bly bestaan.

**Prosedure:** gebruik [Laboratorium 3](authorized-adversary-emulation-labs.md#lab-3-fast-flux-dns-telemetry): bedien ’n eie sone wat RFC 5737-adresse met ’n TTL van vyf sekondes teruggee, vra dit herhaaldelik aan, verander die sintetiese epog en bekragtig die ontledings. Moet nooit toetsrekords na derde partye laat wys nie.<sup>[[17]](#references)</sup>

**Opsporing:** unieke antwoorde/ASN’s oor ’n glyvenster, mediaan-TTL, geografie, veranderinge by gesaghebbende bedieners, DGA-NXDOMAIN-/leksikale-/tydgroepe en daaropvolgende prosesaktiwiteit; sluit wettige CDN’s met konteks uit.

## <span class="translation-source-anchor" id="legitimate-web-service-dead-drop-resolver-and-one-way-tasking"></span>Wettige webdiens, dooiepos-resolver en eenrigtingtaakstuur

**Werking:** ’n openbare plasing, bewaarplek, dokument, objek of toevoer bevat ’n geënkodeerde huidige eindpunt of taak. Die kliënt kan resultate oor ’n ander kanaal terugstuur.

**Voordele:** toegelate diens met ’n hoë reputasie; TLS; eindpuntrotasie sonder om die binêre lêer te verander; asimmetriese taakstuur bemoeilik eenvoudige vloeikorrelering.

**Nadele:** stabiele objek-/rekening-/API-identifiseerders; verskafferrekords; eindpunt-dekodeer-/opvolgreeks; inhoud kan beslag gelê of verander word.

**Prosedure:** gebruik [Laboratorium 5](authorized-adversary-emulation-labs.md#lab-5-dead-drop-resolver-sequence): huisves ’n geënkodeerde wyser op een eie houer, haal dit op/dekodeer dit vanaf ’n kortstondige kliënt, kontak ’n tweede eie diens, bewaar albei logs en breek dan alles af.

**Opsporing:** korreleer ’n ongewone proses → lees van ’n stabiele objek → dekodering → nuwe bestemming; bereken die hash van/behou die inhoud en hou volledige objekpaaie, nie net die domein nie.

## <span class="translation-source-anchor" id="serverless-ephemeral-container-and-cloud-nat-egress"></span>Bedienerloos, kortstondige houer en uitgaande verkeer via wolk-NAT

**Werking:** funksies/kortstondige take loop agter ’n verskaffer se NAT of ’n front; die logiese diens bly stabiel terwyl instansies en adresse roteer.

**Voordele:** vinnige ontplooiing en vernietiging; gedeelde uitgaande verkeer op verskafferskaal; min plaaslike skyfspasie; elastiese streekroetering.

**Nadele:** huurder-, rol-, API-, beeld-, geheim-, aanroep-, fakturerings- en front-tot-oorsprong-logs is blywend; koue-aanvang- en platformvingerafdrukke; verskafferbeleid.

**Prosedure:** (1) gebruik ’n oefenhuurder wat deur die organisasie besit word; (2) ontplooi ’n onskadelike funksie wat slegs ’n eie eindpunt aanvra; (3) teken projek/rol/beeld/konfigurasie aan; (4) roep dit oor verskeie instansies aan; (5) vergelyk teiken-IP’s met oudit-/versoek-ID’s; (6) toets logbewaring; (7) verwyder die funksie, rolle en geheime.

**Opsporing:** wolkoudits-/aanroeplogs, ongewone rolskepping, gedeelde uitgaande verkeer plus stabiele versoekgrammatika, hergebruik van beelde/lae en geheime, en korrelasie tussen front en oorsprong.

## <span class="translation-source-anchor" id="authorized-on-site-drop"></span>Gemagtigde plasing op die perseel

**Werking:** ’n Geïnventariseerde klein rekenaar gebruik plaaslike bedrade/Wi-Fi- en uitgaande VPN-/sellulêre verbinding, en tree as ’n plaaslike bron op.

**Voordele:** realistiese toetsing vanuit ’n interne oorsprong; hoë spoed; kan NAC, fisiese inventaris en uitgaande beheermaatreëls toets.

**Nadele:** fisiese ontdekking/diefstal; bewyse soos reeksnommer/MAC/USB/DHCP/PoE/RF en kameras; verlies kan geloofsbriewe blootlê.

**Prosedure:** volg [Gemagtigde veldnodusse wat vaslegging weerstaan](capture-resilient-authorized-field-nodes.md): (1) verkry presiese skriftelike toestemming vir plasing; (2) teken reeksnommer, MAC, foto, ligging en herwinningstyd aan; (3) gebruik ’n ondertekende minimale beeld en wederkerige geloofsbriewe met ’n kort geldigheidstyd; (4) beperk bestemmings/vermoëns tot dié vir uitgaande verbindings; (5) voeg kwarantyn en bandwydtebeperkings aan die bedienerkant by; (6) toets SOC-sigbaarheid en reaksie op verlies; (7) haal die toestel terug, bewaar vereiste bewyse en maak dit dan skoon volgens die ooreengekome lewensiklusbeleid. Moet dit nooit in ’n plek wegsteek waar mense nie toestemming gegee het nie.

**Opsporing:** NAC/802.1X, skakelaarpoort/PoE/DHCP, USB-inventaris, RF-opname, herhalende tonnel, ontvangs-/kameratoesig en fisiese inspeksie.

## <span class="translation-source-anchor" id="nearest-neighbor-wireless-pivot"></span>Draadlose sprong via ’n nabygeleë toestel

**Werking:** ’n Aanvaller beheer ’n gasheer binne radioafstand van die teiken en gebruik dan die teiken se Wi-Fi-geloofsbriewe om die grens op afstand oor te steek. APT28 het nabygeleë gekompromitteerde organisasies op hierdie manier gebruik.<sup>[[18]](#references)</sup>

**Voordele:** geen reis deur die operateur nie; die teiken sien ’n plaaslike radiobron; omseil beheermaatreëls wat slegs op internettoegang toegepas word.

**Nadele:** vereis ’n nabygeleë gekompromitteerde of besitte gasheer met twee radio’s en geldige toegang; RADIUS-/NAC-/AP- en buur-eindpuntbewyse; sein-/toestelanomalieë.

**Prosedure:** herhaal dit slegs met die [Lab 4 met twee AP’s wat jy besit](authorized-adversary-emulation-labs.md#lab-4-nearest-neighbor-wireless-pivot): koppel ’n besitte sprongtoestel aan die buur- en teikenlab se SSID’s, stuur slegs een diens deur, versamel die logs van albei AP’s en die sprongtoestel, aktiveer dan EAP-TLS/toestelposisie en bevestig dat die tweede poging misluk.

**Opsporing:** korreleer RADIUS-identiteit, bestuurde sertifikaat/toestelposisie, toestel wat vir die eerste keer gesien word, AP-rand/sein, gelyktydige aanmelding en fisiese teenwoordigheid; ondersoek nabygeleë eindpunte vir gelyktydige radio’s, deurstuur en tonnels.

## <span class="translation-source-anchor" id="community-mesh-delay-tolerant-and-offline-store-and-forward"></span>Gemeenskapsnetwerk, vertragingstolerante netwerk en vanlyn berg-en-stuur

**Werking:** verkeer beweeg deur plaaslike eweknieë, asinchroniese poorte, verwyderbare media of geskeduleerde rye, eerder as deur een interaktiewe internetsessie.

**Voordele:** werk tydens onderbrekings/sensuur; vertraagde/gebondelde aflewering maak eenvoudige tydsontleding minder doeltreffend; geen gesentraliseerde laaste skakel vir plaaslike kommunikasie nie.

**Nadele:** hoë vertraging; klein anonimiteitsgroep; bewarings-/fisiese metadata; kwaadwillige eweknieë; data bereik uiteindelik ’n poort wat dit kan waarneem.

**Prosedure:** (1) bou ’n geïsoleerde, besitte drietonnetjie-netwerk of lêerwaglys; (2) enkripteer/verifieer inhoud end-tot-end; (3) verwyder direkte internetroetes vanaf die oorsprong; (4) stuur ’n onskadelike lêer ná ’n beheerde vertraging deur; (5) verifieer dat slegs die poort die besitte bestemming kontak; (6) vergelyk bewaringstye/tydstempels; (7) bewaar vereiste bewyse en maak tydelike media/rye dan skoon tydens die goedgekeurde afsluiting.

**Opsporing:** lêer-/prosesaktiwiteit op eindpunte, eweknie-radioverbindings, oudit van verwyderbare media, periodisiteit van rye/poorte en inhoudsidentifiseerders. Langer korrelasievensters vervang ontleding van interaktiewe verkeersvloei.

## <span class="translation-source-anchor" id="turn-relay-and-forced-relay-webrtc"></span>TURN-aflos en WebRTC met afgedwonge aflos

**Werking:** Traversal Using Relays around NAT (TURN) ken ’n openbare aflosadres toe en dra UDP-, TCP- of TLS-verkeer tussen ’n kliënt en eweknieë. ’n ICE-beleid kan aflosgebruik afdwing in plaas daarvan om ’n direkte kandidaat bloot te lê. TURN los bereikbaarheid op, nie algemene anonimiteit nie: die bediener staaf die kliënt en neem kennis van toewysings, eweknieë, tyd en volume.<sup>[[19]](#references)</sup>

**Voordele:** wyd geïmplementeer; hanteer beperkende NAT; ondersteun mobiele WebRTC; die eweknie ontvang nie die kliënt se direkte vervoeradres wanneer ’n slegs-aflosbeleid korrek toegepas word nie.

**Nadele:** die TURN-operateur sien albei aangrensende kante; toepassingsidentiteit, mediavingerafdruk en seinverkeer bly sigbaar; aflos-alleen kos bandwydte en voeg latensie by; verkeerde konfigurasie kan steeds gasheer- of bedienerrefleksiewe kandidate versamel.

**Prosedure:** (1) ontplooi ’n organisasiebeheerde TURN-diens met TLS en kortlewende aanmeldbesonderhede; (2) beperk gebiede, eweknieë, poorte, kwotas en vervaltye; (3) stel die toetstoepassing op aflos-alleen-ICE; (4) bel ’n eweknie wat jy besit; (5) inspekteer `getStats()` en pakkievaslegging om te bevestig dat slegs afloskandidate media vervoer het; (6) laat die aflos misluk en bevestig dat daar geen direkte terugval is nie; (7) bewaar toewysingslogboeke vir die opdrag.

**Opsporing:** seinverkeer, blaaierproses en TURN-toewysings koppel die sessie aan die aflos; netwerke neem volgehoue verkeer na TURN-poorte of TLS-eindpunte waar; die eweknie sien die toegewysde aflos. **Gevange node:** toepassingstoestand en kortlewende TURN-aanmeldbesonderhede kan die gebied en ontmoetingsdiens blootlê. Beperk blootstelling met kortlewende aanmeldbesonderhede per toestel en hou operateurstawing slegs by die beheerder.

## <span class="translation-source-anchor" id="outbound-only-rendezvous-or-reverse-overlay"></span>Uitgaande-alleen-ontmoeting of omgekeerde oorlegnetwerk

**Werking:** ’n node agter NAT begin ’n geverifieerde verbinding met ’n organisasiebeheerde tussenganger. Die operateur staaf afsonderlik by die tussenganger, wat ’n beperkte bestuurskanaal magtig; inkomende poortaanstuur of ’n direkte roete van die operateur na die node is nie nodig nie.

**Voordele:** stabiel agter NAT en op beperkende laaste myle; sentrale herroeping en ouditering; adresveranderings van veldnodes vereis nie dat die operateur hulle opspoor nie; skei operateuridentiteit netjies van die node-aanmeldbesonderhede.

**Nadele:** die tussenganger word ’n waardevolle korrelasiepunt; periodieke lewensboodskappe is herkenbaar; ’n breë tonnel kan ’n onveilige springpunt word; as die tussenganger wegval, eindig bestuur.

**Prosedure:** volg [Gemagtigde veldnodes wat bestand is teen vaslegging](capture-resilient-authorized-field-nodes.md#step-4-stable-outbound-rendezvous): reik een identiteitsbewys vir die toestel met beperkte omvang uit, laat slegs ’n eie tussenganger en goedgekeurde bestuursdiens toe, gebruik ’n geverifieerde lewensboodskap, dwing roetering af wat by mislukking gesluit bly, toets adresveranderings en herstel ná herlaai, en herroep die identiteitsbewys tydens die verliesoefening. WireGuard dokumenteer ’n aanhoudende lewensboodskap elke 25 sekondes as ’n breedweg nuttige NAT-interval wanneer dit werklik nodig is.<sup>[[20]](#references)</sup>

**Opsporing:** tussenganger- en identiteitsverskafferlogboeke koppel albei kante; die toegangsnetwerk sien ’n herhaalde geënkripteerde bestemming en patroon; eindpuntinventaris toon die oorlegnetwerkagent. **Gevange node:** aanvaar dat sy toestelsleutel, tussengangernaam, tonneladresse en gekaste taakdata blootgelê is. Dit mag geen operateurprivate sleutel, persoonlike rekening of herbruikbare beheerdertoken bevat nie.

## <span class="translation-source-anchor" id="pull-mailbox-message-queue-or-object-store-rendezvous"></span>Ontmoeting via ’n trekposbus, boodskapry of objekstoor

**Werking:** ’n veldwerklading raadpleeg ’n geverifieerde posbus vir ondertekende, vooraf goedgekeurde take en plaas beperkte resultate. Die operateur skryf na die ry via ’n afsonderlike beheervlak; daar is geen interaktiewe sok tussen hulle nie.

**Voordele:** verdra onderbroke skakels; ontkoppel tydsberekening en adressering; kwotas en skemas kan vermoëns beperk; maklike sentrale ouditering en herroeping.

**Nadele:** raadpleegfrekwensie en stabiele objek- of rynaamvingerafdrukke identifiseer die stelsel; verskafferlogboeke koppel die produsent en verbruiker; vertraagde beheer; vasgelegde data in die ry kan die oefening blootlê.

**Prosedure:** (1) skep een opdragry en een toestelidentiteit; (2) definieer ’n ondertekende skema vir onskadelike, uitdruklik afgebakende take; (3) stel boodskap-TTL, maksimum resultaatgrootte en tempo in; (4) laat die node slegs uit sy eie ry lees en slegs na sy eie resultaatvoorvoegsel skryf; (5) toets vanlyn ophoping, duplikaataflewering en herroeping; (6) sentraliseer onveranderlike toegangslogboeke; (7) skrap die ry nadat daar aan die bewaringsvereistes voldoen is.

**Opsporing:** soek na periodieke API-oproepe deur ’n ongewone proses, stabiele emmer-/objek-/tou-paaie, identiese gebruikersagent- of TLS-gedrag, en ’n volgorde van aflaai gevolg deur ’n nuwe verbinding. **Vasgelegde nodus:** plaaslike kasgeheue kan hangende take en objekname openbaar; hou die kasgeheue geënkripteer, beperk en wegdoenbaar, terwyl gesaghebbende beheerderlogboeke behoue bly.

## <span class="translation-source-anchor" id="dual-uplink-failover-and-connection-migration"></span>Oorskakeling tussen dubbele uplinks en verbindingsmigrasie

**Meganisme:** ’n goedgekeurde veldnodus het twee onafhanklike uplinks—soos Ethernet/Wi-Fi by die lokaal en sellulêre verbinding van die organisasie—en behou sy beheersessie deur ’n oorlegnetwerk of boodskapmakelaar terwyl roetes verander. Dit is beskikbaarheidson ingenieurswese, nie anonimiteit nie.

**Voordele:** weerstaan die uitval van een verskaffer, toegangspunt of gevangeportaal; ondersteun beplande instandhouding; maak vinnige isolering van ’n verdagte pad moontlik.

**Nadele:** twee verskaffers skep twee ligging-/rekeningrekords; gelyktydige gebruik maak korrelasie makliker; roete- en DNS-lekkasies tydens oorskakeling; bewyse van sellulêre ko-lokalisering bly bestaan.

**Prosedure:** (1) registreer albei koppelvlakke en verskaffers wat deur die organisasie besit word; (2) stel deterministiese roeteprioriteite en gesondheidskontroles vir besitte eindpunte in; (3) bind DNS en bestuur aan die oorlegnetwerk; (4) verhoed dat die sekondêre pad inkomende verkeer aanvaar; (5) ontkoppel elke pad en bevestig sessieherstel, bronbeleid en geen direkte toegang tot bestemmings nie; (6) waarsku oor onbeplande padveranderinge; (7) dokumenteer datagebruik en swerfbeperkings.

**Opsporing:** korreleer dieselfde toestelsertifikaat, versoekgrammatika en tydsberekening oor ASN’e heen; plaaslike inventaris toon albei radio’s; diensverskaffers/lokale hou hul eie rekords. **Vasgelegde nodus:** albei SIM-/toestelidentifiseerders en bekende SSID’s kan sigbaar wees; gebruik organisasiebates en plaas of koppel die nodus nooit saam met persoonlike toestelle nie.

## <span class="translation-source-anchor" id="organization-private-apn-or-managed-cellular-tunnel"></span>Organisasie se private APN of bestuurde sellulêre tonnel

**Meganisme:** ’n private APN van ’n diensverskaffer plaas ingeskrewe SIM’s in ’n privaat gerouteerde domein of tonnel verkeer na ’n ondernemingspoort. Dit skei die toestel van die openbare mobiele internet, maar verberg dit nie vir die diensverskaffer of kontrakterende organisasie nie.

**Voordele:** stabiele private adressering; inskrywing en verkeersbeleid op diensverskaffervlak; vermy blootstelling aan inkomende verkeer vanaf die openbare internet; nuttig vir gemagtigde afgeleë toestelle.

**Nadele:** toeskrywing aan intekenaar, IMSI/IMEI, sel en fakturering is sterk; lang aanlooptyd vir verkryging en hoë koste; onderbreking van diensverskaffer/poort; nie anoniem vir die operateur nie.

**Prosedure:** (1) sluit die APN-kontrak in die naam van die beoordelende organisasie; (2) witlys slegs geregistreerde SIM’s en poortvoorvoegsels; (3) voeg wedersydse verifikasie op die toepassingslaag by; (4) beperk die APN-roete tot die rendezvous- en opdateringsdienste; (5) toets SIM-verwydering, swerwing, toegang tot die openbare internet en herroeping; (6) monitor diensverskaffer- en poortrekords; (7) kanselleer of plaas elke SIM aan die einde van die werk in kwarantyn.

**Opsporing:** diensverskafferinventaris en seltelemetrie, APN-poortvloeie, SIM/IMEI-wanpassing en ondernemingsbate-rekords. **Vasgelegde nodus:** die SIM en modem identifiseer die kontrak selfs wanneer berging geënkripteer is; veerkragtigheid teen vaslegging beteken dus vinnige opskorting en beperkte magtiging, nie ontkenbaarheid nie.

## <span class="translation-source-anchor" id="long-range-point-to-point-wireless-bridge"></span>Langafstand-punt-tot-punt-draadlose brug

**Meganisme:** rigting-Wi-Fi of ’n ander gelisensieerde/ongelisensieerde punt-tot-punt-radio verbind twee goedgekeurde persele waarvan die eienaars toestemming gegee het, met internetuitgang by die afgeleë perseel. Dit kan die skynbare IP-ligging verander sonder om ’n kommersiële instaanbediener te gebruik.

**Voordele:** hoë deurset; onafhanklik van tussenganger-bedrade diensverskaffers; beheer oor RF en roetering; nuttig om segmentering en monitering van afgeleë persele te toets.

**Nadele:** siglyn-, spektrum-, verhuurder- en regulatoriese beperkings; kenmerkende RF-uitstralings en hardeware; albei eindpunte is fisiese bewyse; weer, krag en belyning beïnvloed stabiliteit.

**Prosedure:** (1) verkry skriftelike toestemming vir albei persele en bevestig spektrum-/kragreëls; (2) ondersoek die pad sonder om buite goedgekeurde parameters uit te saai; (3) gebruik geverifieerde enkripsie en ’n bestuurs-VLAN; (4) beperk die brug tot ’n rendezvous- of toetsubnet wat jou organisasie besit; (5) toets oorskakeling, belyning, kragherstel en RF-beperking; (6) merk en inventariseer albei radio’s; (7) verwyder hulle en bevestig dat die konfigurasie ná die oefening teruggestel is.

**Opsporing:** RF-opnames, spektrumanalise, inspeksie van dak/perseel, brug-MAC/OUI, bestuursverkeer en uitgaande logboeke van die afgeleë perseel. **Vasgelegde nodus:** die konfigurasie openbaar die eweknie en bestuursdomein; gebruik unieke oefenlopiegeloofsbriewe, geen persoonlike bestuursrekeninge nie, en herroep ewekniesleutels vinnig.

## <span class="translation-source-anchor" id="consented-cooperative-or-community-exit"></span>Toestemmende koöperatiewe of gemeenskapsuitgang

**Werking:** vrywilligers of vennootorganisasies bestuur relays met kennisname van ’n gepubliseerde beleid. Verkeer verlaat die netwerk via ’n gedeelde gemeenskapspoel, terwyl die koördineringslaag misbruik en herroeping hanteer.

**Voordele:** uiteenlopende netwerke wat nie wolkgebaseer is nie; uitdruklike toestemming is veiliger as proxyware; gedeelde bestuur kan vertroue versprei; nuttig vir navorsing en studies oor sensuurbestandheid.

**Nadele:** klein poele en ledeboeke verminder anonimiteit; uitgangsoperateurs ontvang klagtes en kan verkeersmetadata waarneem; kwaadwillige deelnemers, wisselende beskikbaarheid en verskille in jurisdiksie.

**Prosedure:** (1) publiseer ’n beleid vir aanvaarbare gebruik en aantekening; (2) verkry elke operateur se ingeligte, uitdruklike toestemming; (3) reik ’n unieke relay-identiteit uit en beperk bestemmings/tempo’s; (4) voorsien ’n proses vir die hantering van misbruik en herroeping met een handeling; (5) stuur tydens toetsing slegs gemagtigde verkeer na eindpunte wat jy besit; (6) meet wisseling en blootstelling aan korrelasie; (7) verwyder die relay op ’n skoon manier wanneer toestemming eindig.

**Opsporing:** lidmaatskap-/beheerlaagrekords, relay-sertifikate, algemene sagtewarevingerafdrukke en uitgangsgedrag identifiseer die poel. **Gevange node:** relay-opstelling kan die koöperasie identifiseer, maar behoort nie kliëntidentiteite te bevat nie; hou rekords wat kliënte aan sessies koppel by die gemagtigde beheerder, met toegangsbeheer.

## <span class="translation-source-anchor" id="ipv6-temporary-addresses-and-prefix-rotation"></span>IPv6-tydelike adresse en voorvoegselrotasie

**Werking:** IPv6-privaatheidsuitbreidings skep tydelike koppelvlak-identifiseerders sodat ’n stabiele adres nie vir elke uitgaande verbinding hergebruik word nie. Veranderinge aan die verskaffer se voorvoegsel kan verdere rotasie bied, maar die toegewysde voorvoegsel, intekenaarrekord en hoërlaagvingerafdruk bly.<sup>[[21]](#references)</sup>

**Voordele:** verminder passiewe langtermynnasporing met ’n stabiele koppelvlak-identifiseerder; ingebou in algemene bedryfstelsels; geen relay-oorhoofse koste nie.

**Nadele:** bied nie bronanonimiteit nie; die ISP en plaaslike netwerk ken steeds die voorvoegsel/toestel; DNS, rekeninge en blaaierstatus koppel sessies; adreswisseling bemoeilik toelaatlyste en aantekening.

**Prosedure:** (1) ondersoek die huidige stabiele en tydelike adresse op ’n kliënt wat jy besit; (2) aktiveer die bedryfstelsel se ondersteunde verstekinstelling vir privaatheidsadresse eerder as nabootsing deur derde partye; (3) versoek herhaaldelik ’n IPv6-eindpunt wat jy besit, oor verskillende adreslewensduurtydperke heen; (4) bevestig dat inkomende dienste slegs aan die bedoelde stabiele adresse gekoppel is; (5) bewaar DHCPv6/RA/buurrekords en presiese eindpuntlogboeke; (6) toets VPN-/brandmuurgedrag vir elke IPv6-adres.

**Opsporing:** korreleer die toegewysde voorvoegsel, laag-2-identiteit, buurontdekking, rekening- en eindpunttelesie eerder as om een adres as een toestel te beskou. **Gevange node:** netwerkprofiele en koppelvlak-identifiseerders bly oor; tydelike adressering verhoed een passiewe identifiseerder, nie forensiese toeskrywing nie.

## <span class="translation-source-anchor" id="tor-pluggable-transports-snowflake-webtunnel-obfs4-and-meek"></span>Tor-inpropbare vervoermetodes: Snowflake, WebTunnel, obfs4 en meek

**Werking:** ’n inpropbare vervoermetode verander hoe die eerste Tor-verbinding lyk of hoe dit ’n brug bereik. Snowflake gebruik kortstondige WebRTC-instaanbedieners wat deur vrywilligers bestuur word; WebTunnel lyk soos gewone HTTPS; obfs4 weerstaan eenvoudige protokolidentifikasie en aktiewe ondersoek; en meek stuur verkeer deur ondersteunde webinfrastruktuur. Dit is vervoermetodes om sensuur te omseil en by Tor aan te sluit, nie bykomende end-tot-end-anonimiteitslae nie.<sup>[[22]](#references)</sup>

**Voordele:** nuttig wanneer direkte Tor-verbindings of bekende relays geblokkeer word; Snowflake vermy ’n stabiele, openbare brugadres; geïntegreer in onderhoude Tor-kliënte; die bestemming sien steeds die gewone Tor-eienskappe.

**Nadele:** swakker of wisselende werkverrigting; die makelaar/voorkant/brug en plaaslike netwerk sien verskillende metadata; vervoervingerafdrukke en blokkering bly moontlik; ’n instaanbediener wat deur vrywilligers bestuur word, vervang nie Tor nie en behoort nie met toepassingsgewone teks vertrou te word nie.

**Prosedure:** (1) installeer en verifieer die amptelike Tor Browser of ’n ondersteunde Tor-kliënt; (2) kies die ingeboude vervoermetode onder Verbinding/Brûe; (3) koppel slegs aan ’n diagnostiese bladsy wat jy besit; (4) bevestig dat die bladsy ’n Tor-uitgang sien, nie die Snowflake-/WebTunnel-eweknie nie; (5) vergelyk die aanvangsproses en werkverrigting; (6) laat die vervoermetode misluk en bevestig dat die kliënt nie ongemerk direk koppel nie; (7) keer ná die toets terug na die standaard, ondersteunde opstelling.

**Opsporing:** ’n sensuurtoepasser kan toelaatlyste vir bestemmings, TLS-/WebRTC-gedrag, makelaarontdekking en verkeersvloei-ontleding kombineer; eindpunte wys Tor- en vervoerkonfigurasie. **OPSEC bestand teen vaslegging:** gebruik die standaardkliënt, moet nooit persoonlike blaaierstatus daarin kopieer nie, en aanvaar dat brug-/makelaargeskiedenis herwin kan word. **Monitering:** hou Tor-aanvangslogboeke, onverwagte direkte DNS-/verbindingspogings en waarnemings van die beheerder se kant op bladsye wat jy besit dop; mislukking van die vervoermetode bewys nie dat dit ontdek is nie.

## <span class="translation-source-anchor" id="refraction-networking-or-decoy-routing"></span>Refraction-netwerkvorming of lokroetering

**Meganika:** ’n samewerkende netwerkoperateur bespeur ’n geheime sein in verkeer wat oënskynlik aan ’n toegelate lokteiken gerig is, en herlei die vloei na ’n omseilingsinstaanbediener. Ontplooiing vereis infrastruktuur op die netwerkroete; ’n kliënt kan dit nie bloot skep deur ’n onskuldige webwerf te kies nie.<sup>[[23]](#references)</sup>

**Voordele:** dit kan vir ’n sensor moeilik wees om die oënskynlike bestemming te blokkeer sonder bykomende skade; geen openbare brugadres hoef versprei te word nie; ’n nuttige navorsingsmodel vir omseiling met hulp op die netwerkroete.

**Nadele:** deelname deur gespesialiseerde internetdiensverskaffers/vervoernetwerke is nodig; ontplooibaarheid en werkverrigting hang van roetering af; die kliënt-na-lokteiken-vloei en aktiwiteit aan die instaanbedienerkant bly sigbaar; ’n wêreldwye of samewerkende waarnemer kan tydsberekening korreleer.

**Prosedure:** moenie seine deur netwerke stuur wat nie betrokke is nie. Herhaal die argitektuur in ’n geïsoleerde laboratorium: (1) skep naamruimtes vir ’n eie kliënt, roeteerder, lokteiken en instaanbediener; (2) gebruik ’n onskadelike toetsversoek met ’n merker; (3) laat die eie roeteerder slegs daardie merker na die instaanbediener herlei; (4) teken voor-/na-roetering-tuples en versoek-ID’s aan; (5) vergelyk gewone en gemerkte vloeie; (6) toets vals positiewe en verwydering; (7) vernietig die laboratoriumroetes.

**Opsporing:** gemagtigde netwerkoperateurs kan roeteringsafwykings, ongewone kliënt-hello-/merker-gedrag en verskille tussen lokteiken- en agterkantvloeie ondersoek. **OPSEC wat vangs kan weerstaan:** ’n navorsingskliënt behoort slegs toetssleutels en dokumentasieadresse te bevat. **Monitering:** vergelyk ondertekende besluite van die laboratoriumroeteerder met aankomste by die instaanbediener; moenie produksievervoerverskaffers ondersoek om vas te stel of hulle seinverkeer opgespoor het nie.

## <span class="translation-source-anchor" id="content-addressed-gateway-or-cached-peer-retrieval"></span>Inhoudgeadresseerde poort of herwinning vanaf ’n kasgenoot

**Meganika:** ’n HTTP-poort herwin ’n IPFS-inhoudidentifiseerder (CID), moontlik vanuit sy kas of vanaf eweknieë, en stuur die verifieerbare inhoud aan die kliënt terug. Die oorspronklike uitgewer sien moontlik die poort of ander eweknieë eerder as die eindleser; die poort sien die leser se IP-adres en die aangevraagde CID. Inheemse eweknie-na-eweknie-herwinning stel die kliënt aan eweknieë en DHT-/roeteringsdeelnemers bloot.<sup>[[24]](#references)</sup>

**Voordele:** kasgeheues kan die uitgewer en leser van mekaar skei; onveranderlike inhoud kan met ’n hash geverifieer word; gerepliseerde data oorleef die verlies van een gasheer; HTTP-kliënte het nie ’n inheemse eweknie-stapel nodig nie.

**Nadele:** openbare CID’s en poortlogboeke onthul belangstellings; die tydsberekening van die eerste herwinning kan uitgewer en leser korreleer; kwaadwillige webinhoud en gevare van dieselfde oorsprong met padstyl; openbare poorte word op ’n beste-poging-grondslag bedryf en misbruik word verbied.

**Prosedure:** (1) publiseer ’n onskadelike toetslêer na ’n eie private IPFS-swarm of eie poort; (2) teken die CID aan; (3) herwin dit deur ’n afsonderlike eie HTTP-poort met subdomeinisolasie; (4) verifieer die grepe teen die CID; (5) herhaal nadat dit gekas is; (6) vergelyk die uitgewer-, eweknie- en poortlogboeke; (7) verwyder die vaspenning en toetsinhoud wanneer die bewaartydperk eindig.

**Opsporing:** poorte teken bron/CID aan; DHT- en eweknieverbindings onthul herwinning; eindpuntgeskiedenis en lêerhashes identifiseer inhoud. **OPSEC wat vangs kan weerstaan:** stoor geen private publiseringsleutel op ’n veldkliënt wat slegs-lees is nie, en enkripteer sensitiewe inhoud voordat dit inhoudgeadresseer word. **Monitering:** stel waarskuwings in vir onverwagte vaspenning, veranderinge in die eweknie-stel, CID-versoeke buite die toelaatlys of kennisgewings oor poortrekeninge.

## <span class="translation-source-anchor" id="private-information-retrieval-service"></span>Privaat inligtingherwinningsdiens

**Meganika:** Private Inligtingherwinning (PIR) laat ’n kliënt toe om een rekord uit ’n databasis te herwin terwyl die gekose indeks kriptografies vir die bediener verborge bly, volgens ’n gespesifiseerde bedreigingsmodel met een of meer bedieners. Dit beskerm navraagkeuse vir ’n afgebakende datastel; dit is nie algemene webtoegang of IP-anonimiteit nie.<sup>[[25]](#references)</sup>

**Voordele:** sterk toepassingspesifieke privaatheid van navrae; ’n meetbare lekmodel; nuttig vir sleutelkatalogusse, bloklyste of klein openbare databasisse; kan die behoefte verminder om presiese soekterme bekend te maak.

**Nadele:** ekstra verwerkings- en bandwydtekoste; die bediener leer die verbindingstyd en IP-adres ken, tensy ’n aflosbediener gebruik word; datastelweergawes, reaksiegroottes en toepassingstoestand kan gebruikers in groepe verdeel; die volwassenheid van implementerings wissel.

**Prosedure:** (1) ontplooi ’n geouditeerde PIR-implementering teen ’n sintetiese databasis wat jy besit; (2) publiseer die datastelweergaw en parameters; (3) haal verskeie indekse op met identiese versoekgroottes; (4) verifieer die korrektheid plaaslik; (5) vergelyk bedienerlogboeke en bevestig dat die indeks ontbreek; (6) toets kwaadwillige/afgekapte antwoorde en weergawemismatches; (7) dokumenteer die presiese privaatheidsaanname eerder as om dit anonieme blaai te noem.

**Opsporing:** netwerke sien diensgebruik en volume; eindpunttelemetrie onthul die kliënt en die gebruik van die finale rekord; ’n gekompromitteerde bediener kan datastelle of tydsberekening manipuleer. **OPSEC bestand teen vaslegging:** hou slegs openbare databasisparameters en ’n beperkte kas op die kliënt. **Monitering:** valideer ondertekende datastelwortels, vaste versoekvorms, veranderinge in foutkoerse en rotasies van bedienersleutels.

## <span class="translation-source-anchor" id="constrained-server-side-fetcher-preview-or-rendering-service"></span>Beperkte bedienerkant-aflaaier, voorskou- of weergawegewingsdiens

**Meganika:** ’n afgeleë diens laai ’n URL af of lewer dit weer en stuur ’n skermskoot, metadata of gesaniteerde inhoud terug. Die bestemming sien die aflaaier se adres; die diens sien die versoeker, URL en resultaat. Misbruik van bots vir skakelvoorskoue, sekuriteitskandeerders of derdeparty-URL-aflaaiers is nie gemagtigde instaanbedienergebruik nie.

**Voordele:** isoleer aktiewe inhoud van die werkstasie; die bestemming ontvang ’n beheerde aflaaier-vingerafdruk; kan lêertipe-, grootte-, bestemming- en weergawegrense afdwing; weggooibare uitvoeringsomgewing.

**Nadele:** die diens ken die volledige versoek; rekening-/API-/faktureringrekords; SSRF- en data-eksfiltrasierisiko; skrifte, verifikasie en interaktiewe werwe werk moontlik nie; unieke URL’s koppel versoeker en aflaai.

**Prosedure:** (1) ontplooi ’n organisasiebeheerde aflaaier met ’n streng toelaatlys van toetsdomeine wat jy besit; (2) blokkeer private, skakelplaaslike, metadata- en herleidingsadresse wat na niegoedgekeurde adresse wys; (3) beperk metodes, herleidings, grepe en weergawetyd; (4) verwyder geloofsbriewe/koekies; (5) dien ’n URL in wat jy besit; (6) vergelyk versoeker-, aflaaier- en teikenlogboeke; (7) vernietig die weergawe-instansie en behou die sentrale oudit volgens beleid.

**Opsporing:** die teiken sien die diens se ASN/vingerafdruk; verskaffer- en beheerderlogboeke koppel die versoeker aan die URL; eindpuntprosesse/API-oproepe toon die indiening. **OPSEC bestand teen vaslegging:** gebruik een kortstondige projekbewysstuk sonder magtiging vir arbitrêre bestemmings. **Monitering:** waarsku oor afkeurings deur die toelaatlys, herleidingsoortredings, aflaaie sonder ’n beheerdertaak-ID en kennisgewings oor verskaffermisbruik.

## <span class="translation-source-anchor" id="anycast-rendezvous-pool"></span>Anycast-ontmoetingspoel

**Meganika:** verskeie organisasiebeheerde nodusse kondig een stabiele diensadres aan of tree daarvoor op, en roetering kies ’n nabygeleë instansie. Anycast verbeter beskikbaarheid en verberg ’n individuele agterkant van die kliënt, maar die operateur beheer steeds alle instansies en die diensadres bly stabiel.<sup>[[26]](#references)</sup>

**Voordele:** veerkragtige streekstoegang; geen herkonfigurasie in die veld wanneer een instansie faal nie; DDoS-/lasverspreiding; sentrale beleid kan sessies tussen bekende nodusse verskuif.

**Nadele:** BGP/CDN- en verskafferrekords identifiseer die organisasie; padveranderinge kan sessies met toestand verbreek; monitering verskil volgens die kliënt se ligging; ’n enkele stabiele adres is maklik om te blokkeer of in ’n reputasiegroep te plaas.

**Prosedure:** gebruik ’n verskafferondersteunde organisasieprojek of ’n geïsoleerde roeteringslaboratorium: (1) ontplooi twee identiese geverifieerde gesondheidseindpunte; (2) stel een gedokumenteerde diensadres beskikbaar; (3) hou sessietoestand by die makelaar eerder as by ’n randnodus; (4) trek een nodus terug en verifieer herverbinding; (5) toets sertifikaat-, beleids- en logboekkonsekwentheid; (6) waarsku oor ongemagtigde oorsprong/streek; (7) verwyder advertensies en geloofsbriewe tydens afsluiting.

**Opsporing:** BGP/RPKI/geskiedenis, verskaffer-huurderskap, sertifikate en identiese diensgedrag identifiseer die poel. **OPSEC bestand teen vaslegging:** ’n randnodus hou slegs streekdiensidentiteit en geen operateur- of vlootinskrywingsleutel nie. **Monitering:** toets elke streek vanaf gemagtigde monitors, vergelyk die roete-oorsprong en konfigurasiedigest, en hanteer ’n onverwagte oorsprong as ’n insident.

## <span class="translation-source-anchor" id="quic-migration-and-multipath-tcp-continuity"></span>QUIC-migrasie en Multipath TCP-kontinuïteit

**Meganika:** QUIC-verbindings-ID’s kan ’n kliëntsessie aan die gang hou tydens NAT-herbinding of adresveranderinge; Multipath TCP kan een betroubare greepstroom oor verskeie substrome dra. Dit verbeter kontinuïteit tydens oorgange tussen Wi-Fi en sellulêre netwerke, maar stel ou en nuwe paaie aan dieselfde eweknie bloot en kan korrelasie tussen paaie vergemaklik.<sup>[[27]](#references)</sup>

**Voordele:** vinniger herstel tydens veranderinge aan die opskakel; die toepassingsessie hoef nie herbegin te word nie; MPTCP kan veerkragtigheid en deurset kombineer; nuttig vir goedgekeurde veldeindpunte.

**Nadele:** bied nie anonimiteit nie; die eweknie sien migrasie/subvloeie; verbindingsidentifiseerders en gelyktydige verkeer verbind paaie; ondersteuning deur middelbokse/diensverskaffers wissel; duplikaatverskafferrekords vergroot blootstelling.

**Prosedure:** (1) aktiveer die ondersteunde vervoerprotokol slegs tussen ’n veldkliënt in eie besit en ’n rendezvous-eindpunt; (2) verifieer die toepassing onafhanklik van IP; (3) begin ’n beperkte oordrag op goedgekeurde Wi-Fi; (4) skakel oor na die organisasie se sellulêre netwerk; (5) bevestig padvalidering, data-integriteit en dat daar geen terugval na onversleutelde/verkeer direk na die bestemming is nie; (6) toets ledige tydverstreking en terugkeer; (7) bewaar makelaarrekords van elke padaanpassing.

**Opsporing:** die eweknie neem adresmigrasie of MPTCP-subvloeie direk waar; toegangsverskaffers sien hul deel; verbindings-ID’s, TLS-identiteit en tydsberekening koppel die twee. **OPSEC wat bestand is teen beslaglegging:** stoor slegs sessiemateriaal wat aan die toestel gekoppel is, en laat hervatbare toestand vinnig verval. **Monitering:** waarsku oor onmoontlike padveranderinge, gelyktydige niegoedgekeurde netwerke, migrasiestorms en hervatting ná kwarantyn.

## <span class="translation-source-anchor" id="managed-cicd-or-ephemeral-automation-runner-egress"></span>Uitgaande verkeer van bestuurde CI/CD- of kortstondige outomatiseringslopers

**Werking:** ’n werkvloei wat deur die organisasie besit word, voer ’n beperkte netwerktoets op ’n gehuisveste loper uit. Die bestemming sien ’n wolkloperadres, terwyl die platform die bewaarplek, akteur, werkvloei, token, logboek en fakturering aan ’n bron toeskryf. Dit is afgeleë uitvoering met verantwoordbare uitgaande verkeer, nie anonimiteit teenoor die verskaffer nie.<sup>[[28]](#references)</sup>

**Voordele:** weggooibare, skoon omgewing; herhaalbare werktakdefinisie; geen inkomende verbinding nie; nuttig vir geografies verspreide beskikbaarheidstoetse; sterk beheerderoudit.

**Nadele:** die platform en organisasie kan die inisieerder identifiseer; ruim werkvloeitokens en onbetroubare trekversoeke is gevaarlik; gedeelde IP-reputasie; logs/artefakte kan geheime of teikendata behou.

**Prosedure:** (1) skep ’n private organisasiebewaarplek en omgewing vir die assessering; (2) laat slegs handmatig goedgekeurde, vaste en onskadelike take teen eindpunte in eie besit toe; (3) gebruik minimale, leesalleen-werkvloeitoestemmings en geen produksiegeheime nie; (4) voer die toets uit; (5) vergelyk werkvloei-, verskaffer- en teikenrekords; (6) verifieer dat artefakte geen geloofsbriewe bevat nie; (7) skrap die omgewingstoken en bewaar die vereiste ouditrekords.

**Opsporing:** verskafferoudits en werkvloeilogs gee direkte toeskrywing; teikens identifiseer loper-ASN’e/-reekse en stabiele versoekstrukture. **OPSEC wat bestand is teen beslaglegging:** plaas nooit geheime vir veldtoestelle, ondertekening, beursies of wolkadministrateurs in loperveranderlikes nie. **Monitering:** vereis tak-/omgewingsgoedkeuring en waarsku oor werkvloeiveranderinge, uitvoering vanaf vurke, toegang tot geheime en onverwagte bestemmings.

## <span class="translation-source-anchor" id="non-ip-local-first-hop-to-an-owned-gateway"></span>Nie-IP plaaslike eerste skakel na ’n poort in eie besit

**Werking:** Bluetooth-maasnetwerk, Wi-Fi Aware/Direct, laekrag-radio of ’n seriële/optiese skakel dra beperkte boodskappe van ’n nabygeleë sensor na ’n internetpoort wat deur die eienaar goedgekeur is. Die veldtoestel self het geen internetroete nie; die poort is die enigste uitgaande verbinding. Radioreikwydte en protokolbeperkings maak dit ’n telemetrie-/stoor-en-deurstuur-ontwerp, nie interaktiewe anonieme internet nie.

**Voordele:** verwyder ’n internetstapel en geloofsbriewe van die kleinste veldtoestel; lae kragverbruik; die poort sentraliseer beleid; kan tydelike gebiede sonder dekking oorbrug.

**Nadele:** RF-/fisiese opsporing, paring en toestelidentifiseerders; beperkte bandwydte en reikwydte; die poort koppel steeds alle boodskappe; spektrum- en enkripsiebeperkings wissel; beslaglegging kan data blootstel wat in ’n tou wag.

**Prosedure:** (1) verkry terrein- en spektrumgoedkeuring; (2) paar een sensor in eie besit met een poort in eie besit deur unieke sleutels te gebruik; (3) definieer ondertekende boodskaptipes van vaste grootte, TTL en tempo; (4) gee die sensor geen verstek-IP-roete nie; (5) laat die poort slegs na ’n versamelaar in eie besit aanstuur; (6) toets herspeel, verlies aan reikwydte en poortonderbreking; (7) registreer en haal albei toestelle terug.

**Opsporing:** RF-opname, koppelingsdatabasis, fisiese inspeksie en proses-/vloeiloglêers van die poort openbaar die roete. **OPSEC wat bestand is teen vaslegging:** die sensor bevat slegs sy paarsgewyse sleutel en ’n beperkte, geënkripteerde tou; nooit operateur-, Wi-Fi-, sellulêre of beheerderbewyse nie. **Monitering:** waarsku oor nuwe eweknieë, terugrol van reekse, sleutelfoute, ongewone RF-tempo en boodskappe wat deur ’n ongeregistreerde poort aankom.

## <span class="translation-source-anchor" id="capturecompromise-exposure-matrix"></span>Matriks van blootstelling by vaslegging/kompromittering

Hierdie tabel pas ’n toets vir weerstand teen vaslegging op elke familie hierbo toe. “Minimaliseer” beteken om geheime en die omvang van skade op gemagtigde bates te verminder; dit beteken nooit om bewyse uit te wis of ’n ondersoek te ontduik nie.

| Tegniekfamilie | Wat ’n vasgelegde eindpunt/aflos kan openbaar | Minimum gemagtigde beheermaatreël |
|---|---|---|
| NAT/CGNAT, openbare Wi-Fi, reisroeteerder | bekende netwerke, DHCP-/portaalgeskiedenis, MAC-adresse, tonnel-eweknie | afsonderlike organisasietoestel; private MAC waar dit ondersteun word; geen persoonlike rekeninge nie; inventaris van beheerders |
| VPN, VPS, HTTP/SOCKS/SSH, veelvuldige skakels | verskaffer/gasheername, sleutels, roetes, logs en aangrensende skakel | een identiteit per opdrag; kort TTL; beperkte roetes; herroeping aan die makelaar se kant; geen hoofsleutels nie |
| OHTTP/ODoH, MASQUE, aflos met verdeelde verskaffers | aflos-/poortkonfigurasie, toepassingsidentifiseerders en gekasde versoeke | minimaliseer loonvrag-identifiseerders; maak goedgekeurde konfigurasie vas; beperkte kas; streng geen direkte terugval nie |
| Tor, brug, onion-diens, I2P, mixnet, GNUnet | geïnstalleerde sagteware, brug-/onion-materiaal, plaaslike toestand en ewekniegeskiedenis | standaardkliënt; afsonderlike dienssleutels; minimale geënkripteerde toestand; roteer die gekompromitteerde diensidentiteit |
| Afgeleë blaaier/VDI/springgasheer | werkruimtetoken, knipbord/lêers en afgeleë huurder | weerstandige MFA teen uitvissing by die poort; oordragkanale afgeskakel; vinnige herroeping van sessies |
| Sellulêr, satelliet, private APN | SIM/eSIM, IMEI/terminaalidentiteit, verskaffer en benaderde ligging | organisasiekontrak; geen persoonlike mede-ligging; eng APN-/oorlegbeleid; diensverskaffer-opskortingsdraaiboek |
| Residensiële/koöperatiewe instaanbediener, ORB-laboratorium | agentidentiteit, beheerder/volgende hop, gekasde verkeer | slegs nodusse met toestemming/waarvan jy eienaar is; ondertekende agent; geloofsbrief per nodus; deelnemerkartering wat deur die beheerder gehou word |
| CDN/fronting, fast flux, bedienerloos | huurder/oorsprong/opstelling, API-tokens, ontplooiings- en faktureringsverwysings | toegewyde projek; rol met die minste voorregte; kortlewende ontplooiingstoken; ouditdata van diensverskaffer word sentraal bewaar |
| Dooie-posbus, optrek-posbus, berg-en-aanstuur | voorwerpname, tou, gekasde take/resultate en bewaringdata | ondertekende, begrensde take; TTL; geënkripteerde kas; afsonderlike vervaardigeridentiteit; onveranderlike bedienerlogboeke |
| Drop, naastebuur, langafstandbrug | reeksnommer/radio/SSID/eweknie, toestelsleutel, artefakte van fisiese plasing | skriftelike plasing; unieke toestelidentiteit; geen operateurgeheim nie; telemetrie oor peutering/toestand; herroep en herwin |
| TURN, omgekeerde oorleg, dubbele uplink | ryk/makelaar, toestelgeloofsbrief, eweknie-/roete- en uplinkprofiele | uitgaande-diens met beperkte omvang; kortlewende toestelgeloofsbrief; onafhanklike operateuraanmelding; paaie wat by mislukking gesluit bly |
| tydelike IPv6-adressering | profiele, voorvoegselgeskiedenis en eindpunt-/toepassingstoestand | beskou dit slegs as teenopsporing; behou netwerklogboeke; kombineer met kompartementalisering van eindpunte |
| Inpropbare vervoer-/refaksielaboratorium | brug-/makelaar-/lokinstellings, Tor-toestand en navorsingsleutels | standaardkliënt of geïsoleerde laboratorium; geen persoonlike blaaierstatus nie; geen produksieseinering nie |
| IPFS/PIR/fetcher | versoekte CID-/navraagkliënt, gekaste inhoud, poort- of dienstoken | geënkripteerde, begrensde kas; slegs publieke parameters; kortlewende token vir ’n toegelate diens |
| Anycast/QUIC/MPTCP | diensknope, verbindings-ID's, hervatbare toestand en elke bekende roete | slegs streeksidentiteit; kort hervattingstydperk; sentrale herroeping van roetesessies |
| Bestuurde CI/CD-loper | bewaarplek, werkvloei, verskaffertoken, logs en artefakte | werkvloei met die minste nodige voorregte; geen produksie-/veld-/beursiegeheime nie; omgewingsgoedkeuring |
| Nie-IP plaaslike skakel | radiopaar, paarsgewyse sleutel, boodskappe in die tou en poortidentiteit | unieke paarsgewyse sleutel; vaste boodskapskema; geen Wi-Fi-/sellulêre-/operateurbewyse nie |

## <span class="translation-source-anchor" id="monitoring-possible-discovery-for-every-access-family"></span>Monitering van moontlike ontdekking vir elke toegangsfamilie

Geen kliëntkanttoets bewys dat ’n ondersoeker of verdediger kyk nie. Monitor veranderinge in stelsels wat die opdrag besit, bevestig dit met die beheerder/kliënt en staak eerder as om waarnemers te ondersoek. Die rye hieronder dek elke tegniek hierbo; kombineer dit met die [veldnoodalarmtoestande en reaksiedraaiboek](capture-resilient-authorized-field-nodes.md#monitoring-for-discovery-loss-or-compromise).

| Tegnieke wat gedek word | Veilige seine aan die beheerkant | Kwarantyn-/staakvoorwaarde |
|---|---|---|
| NAT/CGNAT, openbare/gas-Wi-Fi, reisroeteerder, sellulêr/eSIM, satelliet, private APN | huurkontrak/portaal/draersessie, openbare tuple, verandering van BSSID/sel/roete, kennisgewing van verskaffer | netwerk/SIM/toestel wat nie goedgekeur is nie, onverklaarde verskuiwing of eskalasie deur verskaffer/SOC |
| VPN/VPS, HTTP/SOCKS/SSH, meerstapverbinding, residensiële/koöperatiewe instaanbediener | eweknie-verifikasie, tonneltoestand, roete-/DNS-lekkasies, nuwe admin-/API-gebeurtenis, klagte | duplikaat/gesteelde geloofsbrief, onbekende administrateur, direkte terugval of uitgaande verkeer buite die omvang |
| OHTTP/ODoH/ECH, MASQUE, aflos met geskeide verskaffers, TURN | toewysing van aflos/poort, sleutel-/konfigurasieweergawe, direkte verbinding wat nie ondersteun word nie, fout-/herspeeltempo | sleutelwanpassing, direkte terugval, onbekende realm/eweknie of kennisgewing van verskaffer oor misbruik |
| Tor Browser, brûe, Snowflake/WebTunnel/obfs4/meek, VPN±Tor, onion-diens | selflaaitoestand, kringfout, onion-beskrywer-/diensgesondheid en eie kanariebladsy | kruising met persoonlike rekening, onverwagte nie-Tor-verbinding of gekompromitteerde dienssleutel |
| I2P, mixnet, GNUnet, mesh/stoor-en-aanstuur, plaaslike sprong sonder IP | eweknie-stel, tououderdom/-volgorde, aankoms by poort, radio-assosiasie en inhoudshuts | onbekende eweknie/poort, volgorde-terugrol, ongemagtigde inhoud of ontbrekende bewaringsrekord |
| Afgeleë blaaier/VDI/spronggasheer, CI/CD-loper, bedienerloos | IdP-sessie, werkvloei-/beeld-/konfigurasieverandering, nuwe tokengebruik, artefak/uitvoer en wolkoudit | onbekende aanmelding/werkvloeiredigering, geheimlesing, onverwagte bestemming of eskalasie van projekrol |
| ORB-laboratorium, vinnige vloei/DGA, CDN/fronting, dooiepos/trekposbus | voorraadinventaris van eie nodusse, DNS-/rand-/objektoegang, beheerdergrafiek, taakhandtekening en TTL | onbekende nodus/oorsprong/objekskrywer, ongetekende/herhaalde taak, topologie-ontsnapping uit laboratorium |
| Drop/naastebuur/langafstandbrug/uitgaande oorlegnetwerk/dubbele uplink | getekende hartklop, selflaai-/konfigurasiehuts, omhulseltoestand, AP-/skakelaarkonteks, duplikaatidentiteit | verskuifde/oopgemaakte nodus, onverwagte selflaai/huts/pad, gebruik van lokmiddel of terreinaanmelding |
| tydelike IPv6-adresse, QUIC-migrasie, MPTCP | gedelegeerde voorvoegsel, verbindings-ID/subvloei, padvalidering en makelaarsessie | onmoontlike migrasie, gelyktydige paaie sonder goedkeuring of sessie-hervatting ná herroeping |
| IPFS/kas, PIR, beperkte haalprogram | CID/navraagvorm/wortelweergawe, verandering van eweknie/poort, herleiding/toelatingslys-weiering | onverwagte penning/navraag/bestemming, ongetekende datastelwortel of kennisgewing van verskaffermisbruik |
| laboratorium vir refraksie/lokroetering, anycast-ontmoetingspunt | eie afleidingsbesluit, aankoms by instaanbediener, BGP/RPKI-oorsprong, streekkonfigurasie-opsomming | sein vanaf produksiepad, onbekende roete-oorsprong, streek-/konfigurasie-teenstrydigheid |

## <span class="translation-source-anchor" id="choosing-and-testing-a-path"></span>’n Pad kies en toets

1. Benoem die waarnemer wat verwyder moet word en die data wat versteek moet word.
2. Kies die eenvoudigste familie wat dit verwyder.
3. Teken waarnemers by die bron, ingang, deurvoer, uitgang, DNS, rekening en betaling aan.
4. Gebruik ’n afsonderlike eindpunt-/toepassingsidentiteit.
5. Verifieer IPv4, IPv6, DNS, WebRTC-/toepassingsomseiling en die bestemmingsaansig.
6. Laat elke sprong faal en bevestig dat die fouttoestand geslote is.
7. Vergelyk logboeke by elke komponent wat jy beheer.
8. Teken oorblywende tydsberekening, verskaffer-, eindpunt- en fisiese skakels aan.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [EFF — Kies die VPN wat reg is vir jou](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [RFC 9458 — Onbewuste HTTP](https://www.rfc-editor.org/rfc/rfc9458.html)
- [3] [RFC 9298 — Proxying UDP in HTTP](https://www.rfc-editor.org/rfc/rfc9298.html) en [RFC 9484 — Proxying IP in HTTP](https://www.rfc-editor.org/rfc/rfc9484.html)
- [4] [Tor Project — Tor-beskerming](https://support.torproject.org/about-tor/introduction/protections/) en [Inleiding tot die Tor-spesifikasie](https://spec.torproject.org/intro/)
- [5] [Tor Project — Deblokkeer Tor](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [6] [Tor Project — Gebruik Tor Browser met ’n VPN](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [7] [Tor Project — Oorsig van uiedienste](https://community.torproject.org/onion-services/overview/)
- [8] [I2P — Bedreigingsmodel](https://www.i2p.net/en/docs/overview/threat-model/)
- [9] [Katzenpost — Bedreigingsmodel](https://katzenpost.network/docs/threat_model/)
- [10] [GNUnet — Anonieme lêerdeling](https://docs.gnunet.org/master/users/fs.html) en [GNUnet VPN-beperkings](https://docs.gnunet.org/latest/users/vpn.html)
- [11] [RFC 9230 — Oblivious DoH](https://www.rfc-editor.org/rfc/rfc9230.html) en [RFC 9849 — Geënkripteerde kliënthello](https://www.rfc-editor.org/rfc/rfc9849.html)
- [12] [Apple Platform Security — iCloud Private Relay-sekuriteit](https://support.apple.com/guide/security/secad8ce3233/web)
- [13] [GSMA — Verpligte SIM-registrasie](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [Kaspersky Securelist — Turla-satelliet](https://securelist.com/satellite-turla-apt-command-and-control-in-the-sky/72081/)
- [15] [Google Cloud/Mandiant — China-verwante spioenasie-akteurs gebruik ORB-netwerke](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [16] [MITRE ATT&CK — Domeinfronting (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [17] [MITRE ATT&CK — Vinnige Flux-DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [18] [Volexity — Die naastebuuraanval](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [19] [RFC 8656 — Deurgang met behulp van relais om NAT (TURN)](https://www.rfc-editor.org/rfc/rfc8656.html)
- [20] [WireGuard — Vinnige begin: Volharding van NAT- en brandmuurtraversering](https://www.wireguard.com/quickstart/)
- [21] [RFC 8981 — Uitbreidings vir tydelike adresse vir staatlose adresoutokonfigurasie in IPv6](https://www.rfc-editor.org/rfc/rfc8981.html)
- [22] [Tor Project — Inpropbare vervoermetodes en brûe](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/) en [Snowflake gebruik](https://support.torproject.org/anti-censorship/how-can-i-use-snowflake/)
- [23] [Refraction Networking — projek- en ontplooiingsnavorsing](https://refraction.network/) en [Refraction Networking in die praktyk bedryf](https://refraction.network/papers/deployment-pets20.pdf)
- [24] [IPFS — HTTP-poortbegrippe en versoeklewensiklus](https://docs.ipfs.tech/concepts/ipfs-gateway/)
- [25] [IETF PEARG — Oorsig van private inligtingherwinning](https://datatracker.ietf.org/meeting/121/materials/slides-121-pearg-call-me-by-my-name-simple-practical-private-information-retrieval-for-keyword-queries-00)
- [26] [RFC 4786 — Bedryf van enigeuitsaaidienste](https://www.rfc-editor.org/rfc/rfc4786.html)
- [27] [RFC 9000 — QUIC-verbindingmigrasie](https://www.rfc-editor.org/rfc/rfc9000.html) en [RFC 8684 — Multipath TCP](https://www.rfc-editor.org/rfc/rfc8684.html)
- [28] [GitHub — Verwysing vir GitHub-gehoste uitvoerders](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
{{#include ../banners/hacktricks-training.md}}
