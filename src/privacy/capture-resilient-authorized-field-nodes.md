# <span class="translation-source-anchor" id="capture-resilient-authorized-field-nodes"></span>Vaslegging-weerstandige gemagtigde veldnodusse

{{#include ../banners/hacktricks-training.md}}

’n Raspberry Pi, mini-rekenaar, reisroeteerder of sellulêre toestel op die perseel kan ’n gemagtigde rooispan ’n volhoubare uitkykpunt bied. Dit is ook ’n waarskynlike punt van ontdekking, diefstal en toeskrywing. Die regte ontwerpdoelwit is dus **stabiele, beheerde toegang met min gesag op die veldnodus**, nie ’n onopspoorbare implantaat nie.

Hierdie gids is slegs van toepassing op toerusting wat met die skriftelike magtiging van die perseeleienaar geplaas word. ’n Koffiewinkel, buurman, hotel of gedeelde gebou val nie binne die omvang bloot omdat sy netwerk bereikbaar is nie. Moenie hardeware in ’n venue plaas sonder toestemming nie, ’n gevangeportaal omseil nie, iemand anders se geloofsbriewe gebruik nie, met monitering inmeng nie, of probeer om bewyse uit te wis nadat die toestel ontdek is nie.

{% hint style="warning" %}
Daar is geen betroubare instelling vir “laat geen spore nie”. Rekords van radiokoppeling, DHCP/NAT, diensverskaffers, kameras, aankope, toestelle, verskaffers, beheerders en bestemmings kan die toestel oorleef. ’n Verantwoordbare rooispan verwyder eerder **persoonlike en onverwante geheime** van die nodus, behou beskermde toeskrywingsinligting aan die beheerderkant en maak dit goedkoop om ’n vaslegging in te perk.
{% endhint %}

## <span class="translation-source-anchor" id="pros-and-cons"></span>Voor- en nadele

**Voordele:** ’n realistiese interne of teiken-aangrensende bron; stabiele hoëspoedtoetsing; bekragtig NAC, uitgaande verkeer, fisiese inventaris en SOC-dekking; kan voortgaan wanneer operateuradresse verander; toegang binne perke kan sentraal herroep word.

**Nadele:** fisiese plasing skep sterk bewyse; verlies kan toestelbewyse, netwerkprofiele en versamelde data blootlê; herhaalde beheerverkeer kan opgespoor word; krag, portale en radioveranderinge benadeel betroubaarheid; ’n breë tonnel kan ’n onbeheerde springpunt word.

## <span class="translation-source-anchor" id="threat-model-and-design-invariants"></span>Bedreigingsmodel en ontwerp-invariante

Aanvaar dat iemand wat die toestel vind, die berging kan verwyder, firmware kan ondersoek, elke geheim wat deur sagteware gehou word kan kopieer, latere netwerkgedrag kan waarneem en die toestel aan die kliënt of wetstoepassing kan oorhandig. Volskyf-enkripsie beskerm ’n afgeskakelde toestel slegs binne sy vermelde bedreigingsmodel; ’n lopende, ontsluite nodus en sleutels wat na geheue vrygestel is, is verskillende gevalle.

| Invariant | Praktiese gevolg |
|---|---|
| Geen direkte identiteit tussen operateur en nodus nie | Die operateur meld by die organisasie se poort aan; die nodus het ’n ander toestelidentiteit |
| Geen materiaal van ’n persoonlike werkstasie nie | Geen persoonlike SSH-sleutel, blaaierprofiel, e-pos, wagwoordbestuurder, foonparing of wolk-CLI-kas nie |
| Geen meestersleutel van die beheerder nie | Een nodus kan nie ’n ander een registreer, beleid verander of ander opdragte se data dekripteer nie |
| Slegs uitgaande verkeer en beperk | Die veldnetwerk aanvaar geen bestuursluisteraar nie; die nodus bereik slegs benoemde rendezvous-, opdaterings- en tydsdienste |
| Kortlewende, afgebakende magtiging | Elke geloofsbrief is gekoppel aan een toestel, gehoor, diens en vervaldatum, en het ’n onmiddellike herroepingsroete |
| Minimale plaaslike data | Resultate word na die beheerder gestroom; kasgeheues is geënkripteer, beperk volgens grootte en TTL, en nie gesaghebbend nie |
| Beheerder-aanspreeklikheid bly behoue ná vaslegging | Bate-na-opdrag-kartering, goedkeurings, operateurtoegang en opdragte word sentraal gestoor en toegangbeheer toegepas |
| Verlies staak die werk | Ontdekking of ’n onverklaarde toestandsverandering lei tot staking, herroeping, kennisgewing en bewaring van bewyse—nie afstandvernietiging nie |

NIST se IoT-basislyn groepeer toestelidentifikasie, konfigurasie, databeskerming, logiese toegang, veilige sagteware-opdatering en bewustheid van kuberveiligheidstoestand as kernvermoëns. Dit beskou toestandsbewustheid en gebeurtenisrekords buite die toestel spesifiek as ondersteuning vir kompromie-ondersoek.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reference-architecture"></span>Verwysingsargitektuur

```text
operator workstation
  |  phishing-resistant MFA; named user; no field-device key
  v
organization access gateway ----> immutable audit / alerting
  |  per-engagement authorization          ^
  v                                        |
rendezvous/broker <==== outbound mTLS or WireGuard ==== field node
  |                                                     |-- approved site Wi-Fi/Ethernet
  +---- allowlisted owned test services                 +-- organization cellular fallback
```

Die poort moet weet watter benoemde operateur toegang tot watter benoemde toestel verkry het. Die veldnodus benodig slegs ’n toestelkredensiaal vir die rendezvous. Dit kry nooit die operateur se bronadres of verifikasiegeheim te wete nie, en die operateur kopieer nooit ’n private bestuursleutel daarheen nie. Dit verminder die persoonlike koppeling wat **uit die veldberging** herwin kan word, sonder om aanspreeklikheid vir die oefening te vernietig.

Vir ’n groter vloot kan ’n werklading-identiteitstelsel kortlewende X.509-identiteite uitreik en sleutels outomaties roteer. SPIFFE beveel X.509 SVID’s aan waar moontlik en beskryf hoe kort leeftye en gereelde rotasie blootstelling aan sleutelkompromittering beperk.<sup>[[2]](#references)</sup> ’n Klein span kan dieselfde eienskappe toepas met ’n private CA en outomatiese sertifikate per toestel; SPIRE hoef nie geïnstalleer te word bloot om aan die patroon te voldoen nie.

## <span class="translation-source-anchor" id="step-1-authorize-and-register-the-placement"></span>Stap 1: magtig en registreer die plasing

1. Teken die eienaar, ligging, presiese toegelate plasingsone, toegelate netwerke, assesseringsvenster, toegelate bestemmings/aksies en noodkontakte aan.
2. Teken die model, reeksnommer, bergingreeksnommer, bedrade/draadlose MAC-adresse, modem-IMEI/eSIM of SIM-ICCID, kragtoevoer en ’n huidige foto aan.
3. Gee die toestel ’n nie-persoonlike opdragidentifiseerder, byvoorbeeld `E2026-014-DROP03`. Moenie ’n kliëntnaam in uitsaai-gasheername of SSID’s enkodeer nie.
4. Lig die oefeningbeheerder en die kleinste noodsaaklike groep vir fisiese sekuriteit/SOC-ontwarring in oor wat “verlore”, “verskuif” en “ontdek” vir hierdie toets beteken.
5. Kom vooraf ooreen wie dit mag terughaal en hoe ’n vinder dit kan aanmeld. ’n Veiligheidsetiket kan sensitiewe kliëntbesonderhede weglaat, terwyl dit ’n beheerde terugbelmoontlikheid bied.
6. Stel ’n outomatiese vervaldatum vir magtiging in. Verbinding wat voortduur nadat die omvang geëindig het, mag nie die toestemming verleng nie.

## <span class="translation-source-anchor" id="step-2-build-a-minimal-recoverable-image"></span>Stap 2: bou ’n minimale herstelbare beeld

Gebruik ’n ondersteunde bedryfstelselbeeld, verifieer die handtekening/kontrolesom via die verskaffer se gedokumenteerde kanaal, installeer sekuriteitsopdaterings en hou ’n herhaalbare boumanifest. Verkies ’n leesalleen- of onveranderlike basis met ’n klein skryfbare datapartisie waar die sagteware dit toelaat.

1. Verwyder verstekrekeninge, demonstrasiedienste, samestellers en pakkette wat nie vir die gemagtigde werklading nodig is nie.
2. Deaktiveer die plaaslike GUI, Bluetooth, ontdekkingsprotokolle, lêerdeling, Wi-Fi P2P en inkomende administrasie, tensy die oefening een daarvan uitdruklik vereis.
3. Aktiveer veilige selflaai en gemete selflaai/TPM-gesteunde sleutelvrystelling indien die hardeware dit werklik ondersteun; moenie beweer dat ’n Raspberry Pi-konfigurasie gemete selflaai van ’n rekenaarklas het sonder om die presiese model te valideer nie.
4. Enkripteer plaaslike skryfbare toestand en stel ’n streng maksimumgrootte en behoudstydperk in. Enkripsie is ’n beheermaatreël vir vertraging/indamming, nie ’n bewys dat ’n lopende nodus niks verklap nie.
5. Stuur belangrike logboeke van die toestel af. Beperk plaaslike joernale om te voorkom dat berging uitgeput raak, maar moenie logboekuitwissing of anti-forensiese verwydering instel nie.
6. Stoor die beeldmanifest, pakketweergawes, konfigurasie-hash en herstelinstruksies by die beheerder.
7. Herinstalleer die beeld op ’n spaartoestel vanaf die manifest en voer dieselfde gesondheidstoets uit. ’n Ontwerp wat net deur die bouer daarvan herstel kan word, is nie veldgereed nie.

## <span class="translation-source-anchor" id="step-3-issue-identities-with-one-way-trust"></span>Stap 3: reik identiteite met eenrigtingvertroue uit

Skep drie verskillende identiteite:

- ’n **toestelidentiteit**, wat slegs deur die rendezvous vir hierdie toestel aanvaar word;
- ’n **operateuridentiteit**, wat deur die organisasiepoort aanvaar word en met uitvissingbestande MFA beskerm word; en
- ’n **beheerder-/ontplooiingsidentiteit**, wat gebruik word om goedgekeurde take of konfigurasie te onderteken en buite die operateur en veldnodus gehou word.

Die nodus moet die publieke sleutel hê wat nodig is om ondertekende take te verifieer, nooit die ondertekeningsleutel nie. ’n Gekompromitteerde toestelbewysstuk mag nie by wolkkonsoles, bronkodebewaarplekke, betaalrekeninge, ander nodusse of kliëntproduksie aanmeld nie.

Gebruik kort sertifikaatgeldigheidsperiodes waar outomatiese hernuwing betroubaar is. Wanneer ’n langlewende WireGuard-sleutel om operasionele redes nodig is, behandel die publieke sleutel daarvan as die herroepingsmerker en beperk dit met ’n ewekniespesifieke tonneladres, brandmuurbeleid en makelaarmagtiging. Hou ’n getoetste beheerderaksie gereed wat daardie eweknie onmiddellik verwyder.

## <span class="translation-source-anchor" id="step-4-stable-outbound-rendezvous"></span>Stap 4: stabiele uitgaande rendezvous

Die volgende patroon vir ’n laboratorium wat jy besit, bied stabiele bestuur deur NAT sonder om ’n inkomende diens bloot te stel. Dit is gewone WireGuard-netwerkwerk, nie ’n geheime omgekeerde dop nie. Gebruik dokumentasie-adresse en vervang hulle slegs met eindpunte wat deur die organisasie besit word.

Ken by die organisasie-rendezvous `10.77.0.1/32` toe; ken `10.77.0.20/32` aan die veldnodus toe. Die poort se eweknie-inskrywing moet slegs die nodus se enkele adres aanvaar:

```ini
# rendezvous: /etc/wireguard/wg-field.conf (relevant peer only)
[Peer]
PublicKey = <DROP03_PUBLIC_KEY>
AllowedIPs = 10.77.0.20/32
```

Die nodus koppel uitwaarts aan die rendezvous en behou die NAT-kartering slegs wanneer dit nodig is:

```ini
# field node: /etc/wireguard/wg-field.conf
[Interface]
Address = 10.77.0.20/32
PrivateKey = <DROP03_PRIVATE_KEY>

[Peer]
PublicKey = <RENDEZVOUS_PUBLIC_KEY>
Endpoint = vpn.redteam.example:51820
AllowedIPs = 10.77.0.1/32
PersistentKeepalive = 25
```

WireGuard dokumenteer 25 sekondes as ’n sinvolle keepalive-interval oor baie NAT-/brandmuurimplementasies wanneer volgehoue verbinding nodig is; dit is verkieslik om dit afgeskakel te laat wanneer dit nie nodig is nie.<sup>[[3]](#references)</sup> `AllowedIPs = 10.77.0.1/32` maak dit doelbewus ’n bestuursroete, nie ’n verstekroete-omleiding nie.

Pas dan beheermaatreëls buite WireGuard toe:

1. Los `vpn.redteam.example` op via die goedgekeurde DNS-selflaairoete en teken die verwagte organisasie-eindpunt in ontplooiingsrekords aan.
2. Laat op die nodus uitgaande DHCP/RA, vereiste DNS/NTP, die rendezvous-eindpunt en die minimum goedgekeurde opdateringsroete toe. Blokkeer ongevraagde inkomende verkeer op elke uplink.
3. Laat op die rendezvous toe dat `10.77.0.20` slegs die makelaar-/gesondheidsdiens bereik wat vir die oefening nodig is. Stuur dit nie algemeen na ’n kliëntnetwerk aan nie.
4. Plaas interaktiewe operateurtoegang agter die organisasie se poort. Vermy dit om SSH vanaf die nodus oor die tonnel bloot te stel as ’n ondertekende koptak-koppelvlak voldoende is vir die beoordeling.
5. Stel die diensbestuurder so in dat die tonnel ná netwerkverbinding begin, ná ’n fout herbegin met begrensde wagtye tussen pogings, en ’n waarskuwing uitstuur ná herhaalde foute. ’n Herbeginlus mag nie die lokaal oorlaai of die onderliggende fout verberg nie.
6. Verifieer die eweknie se jongste handdruk, maar moenie “handdruk bestaan” as bewys gebruik dat die toestel nie gekompromitteer is nie.

TURN kan aflos-alleen-bereikbaarheid bied vir ’n doelgeboude WebRTC-beheervlak, en ’n boodskapry kan onderbroke diens verdra. TURN gee ’n kliënt uitdruklik ’n openbare aflosadres agter NAT; die bediener bly ’n waarnemer.<sup>[[4]](#references)</sup> Kies een beheerargitektuur eerder as om tonnels op mekaar te stapel sonder ’n verklaarde waarnemer- of betroubaarheidsvoordeel.

## <span class="translation-source-anchor" id="step-5-uplink-stability-without-personal-links"></span>Stap 5: stabiele uplink sonder persoonlike skakels

Vir ’n gemagtigde lokaalnodus, verkies hierdie volgorde:

1. bedraad of ’n toegewyde toets-VLAN wat deur die kliënt verskaf word;
2. ’n Wi-Fi-profiel vir ondernemings-/gastegebruik wat deur die eienaar goedgekeur is;
3. ’n sellulêre/privaat-APN-terugvalopsie waarvoor die organisasie ’n kontrak het.

Moet dit nooit met ’n persoonlike foonwarmkol, tuis-SSID, persoonlike eSIM, persoonlike Apple-/Google-rekening of ’n Wi-Fi-profiel wat vanaf ’n daaglikse skootrekenaar uitgevoer is, voorsien nie. Dit is presies die artefakte waarby ’n vaslegging sal aansluit.

Vir elke goedgekeurde uplink:

- teken die SSID/BSSID of skakelaar/VLAN en verwagte gedrag van die gevangeportaal aan;
- stel ’n deterministiese prioriteit en ’n gesondheidstoets na ’n beheerde eindpunt in;
- laat failover slegs die onderliggende netwerk verander; die toestel- en operateuridentiteite bly by die makelaar;
- verseker dat DNS-, IPv6- en toepassingverkeer nie tydens die oorgang die rendezvous omseil nie;
- stuur ’n waarskuwing oor ’n onbekende SSID/BSSID, SIM-verandering, nuwe verstekpoort, verandering van openbare IP/ASN of gelyktydige uplinks;
- toets kragverlies, DHCP-hernuwing, AP-herbegin, verandering van openbare IP, 24 uur se ledigheid, tonnelverlies en herstel van primêre na sekondêre en terug na primêre verbinding voor ontplooiing.

Privaat MAC-adressering kan terloopse nasporing tussen netwerke verminder, maar ’n stabiele MAC per netwerk is dikwels nodig vir gemagtigde NAC. Teken aan wat die gekose bedryfstelsel werklik doen en moenie om die eienaar se toegangsbeheer draai nie.

## <span class="translation-source-anchor" id="step-6-constrain-work-and-data"></span>Stap 6: beperk werk en data

’n Veilige veldnodus behoort nie arbitrêre dopteks vanaf ’n posbus te aanvaar nie. Definieer ondertekende werktipes soos `health`, `fetch-owned-url`, `capture-approved-interface-for-60s` of ’n ander aksie wat uitdruklik in die reëls van betrokkenheid genoem word. Valideer bestemming, duur, tempo, uitvoergrootte en omvang weer op die nodus.

1. Gee elke taak ’n unieke ID, toestelgehoor, uitreikingstyd, vervaldatum, omvangverwysing en maksimum uitvoer.
2. Onderteken dit met die beheerder-/ontplooiingsidentiteit.
3. Verwerp onbekende velde, take wat verval het of herhaal word, en take vir ’n ander toestel.
4. Stroom resultate na ’n beheerde versamelaar; enkripteer enige onvermydelike plaaslike spool en stel ’n TTL daarvoor.
5. Teken die aanvaar-/verwerpte taak-ID en resultaat-hash by die beheerder aan. Moenie sensitiewe opdragparameters in ’n openbare moniteringskanaal plaas nie.
6. Staak verwerking wanneer magtiging verval, identiteitsrotasie misluk of die beheerder die toestel as in kwarantyn merk.

## <span class="translation-source-anchor" id="monitoring-for-discovery-loss-or-compromise"></span>Monitering vir ontdekking, verlies of kompromittering

Monitering kan die beheerder inlig dat die waargenome toestand verander het. Dit kan nie betroubaar bewys dat “ondersoekers die toestel gevind het” nie, en om respondente te probeer monitor of hul stelsels te ondersoek, sou die perke van ’n gemagtigde assessering oorskry.

### <span class="translation-source-anchor" id="collect-off-device-state"></span>Versamel toestand buite die toestel

Stuur ’n ondertekende, lae-volume gesondheidsrekord met ’n ewekansige maar begrensde operasionele interval na die beheerder. Sluit slegs in wat die beheerder nodig het:

- toestel-ID, selflaai-ID/-teller en monotone looptyd;
- konfigurasie-/beeld-hash en sagtewareweergawe;
- reeksnommer van toestelsertifikaat en hernuwingsstatus;
- opskakelklas, koppelvlak, BSSID- of skakelaarkonteks soos gemagtig, verstekpoort-hash en openbare IP/ASN soos deur ’n beheerde diens waargeneem;
- ouderdom van tonnelhanddruk, pakkettellers en tou-diepte;
- omhulsel-skakelaar- of hardeware-peutertoestand indien die eienaar die sensor goedgekeur het;
- skyfdruk, temperatuur, raming van klokafwyking en laaste suksesvolle taak-ID;
- ’n volgordenommer en handtekening om herhaling of gapings aan die lig te bring.

Stoor poortverifikasie, beleidsbesluite, operateurtoegang, taakinlewering, resultaat-hashes, verskaffer-ouditgebeure en waarskuwings sentraal. CISA beveel aan dat logs gesentraliseer word, teen uitvee beskerm word, normale aktiwiteit as basislyn vasgestel word en kontakpersone vir insidentreaksie aangewys word.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discoverycompromise-indicators"></span>Aanwysers van ontdekking/kompromittering

| Sein | Moontlike verklarings | Beheerderaksie |
|---|---|---|
| Hartklop ontbreek | krag-/netwerkonderbreking, portaalverandering, skade, doelbewuste blokkering of verwydering | bevestig die verskaffer-/terreintoestand; moenie via ’n niegoedgekeurde roete herkoppel nie |
| Selflaaiteller het onverwags verander | kragonderbreking, ineenstorting, verwydering of onderhoud | plaas take in kwarantyn; vergelyk tyd en terreingebeure |
| Konfigurasie-/beeld-hash het verander | opdateringsfout, bergingsfout of peuterwerk | staak werk; herroep indien dit nie ’n deur die beheerder goedgekeurde weergawe is nie |
| Nuwe opskakel/BSSID/poort/ASN | AP-vervanging, swerfgedrag, verskuifde toestel of onderskepping | vergelyk met die goedgekeurde voorraad; plaas ’n onverklaarde oorgang in kwarantyn |
| Herhaalde afgekeurde taak/handtekening | korrupsie, herhaling of ongemagtigde beheerder | staak verwerking en ondersoek poort-/beheerderlogboeke |
| Toestelbewysmiddel is twee keer of via onversoenbare roetes gebruik | gekloonde sleutel, hergebruik van momentopname of netwerkoorgang | herroep onmiddellik; bewaar albei sessierekords |
| Onverwagte plaaslike aanmelding, koppelvlak, proses of voorreggebeurtenis | onderhoud of kompromittering | isoleer deur middel van makelaarbeleid; bewaar bewyse |
| Oorgang in omhulselskakelaar/-toestand | diens, beweging of ontdekking | stel die genoemde terrein-kontak in kennis; moenie ’n vernietigende aksie uitvoer nie |
| Verskafferkennisgewing oor misbruik/rekeningnavraag of SOC-waarskuwing | opsporing, verkeerde konfigurasie of verkeer buite die omvang | staak aktiwiteit en begin die proses vir dekonfliktering/voorvalhantering |
| Sentinel-aanmeldbesonderheid gebruik | iemand het ’n lokgeheim sonder voorregte gelees wat uniek aan hierdie nodus is | herroep die werklike toestelidentiteit en bewaar die waarskuwing-spoor |

’n Sentinel-aanmeldbesonderheid mag **geen toegang** verleen nie, mag slegs ’n waarskuwingsdiens wat deur die organisasie besit word, oproep, en moet in die reëls van betrokkenheid bekend gemaak word. Dit is ’n lokdraad vir ongemagtigde lees, nie ’n baken om enigiemand op te spoor wat die toerusting gevind het nie.

### <span class="translation-source-anchor" id="alert-thresholds"></span>Waarskuwingsdrempels

Gebruik toestandsgebaseerde reëls, nie een dramatiese “gevang”-alarm nie:

- **waarskuwing:** een gemiste interval, normale adresverandering of groeiende tou;
- **verswak:** drie opeenvolgende gemiste intervalle, hernuwingsvertraging, verlies van primêre skakel of herhaalde herbegin;
- **kwarantyn:** niegoedgekeurde hash-/selflaai-/skakelverandering, duplikaat-aanmeldbesonderheid, gebruik van die sentinel of onverwagte bevoorregte gebeurtenis;
- **bevestigde ontdekking/verlies:** terrein-/beheerderverslag, fisiese voorraadverskil, toestelherwinning deur ’n onbeplande party of bekragtigde eskalasie na die verskaffer/SOC.

Toets waarskuwingsaflewering deur ’n kanaal wat onafhanklik van die veldnodus is. Vermy dit om sensitiewe kliënt-/toestelbesonderhede na persoonlike boodskapdienste of verbruikersstootkennisgewingsrekeninge te stuur.

## <span class="translation-source-anchor" id="suspected-discovery-or-capture-runbook"></span>Draaiboek vir vermoedelike ontdekking of beslaglegging

1. **Staak:** skort nuwe take en operateursessies op. Moenie ’n “kyk of ons dopgehou word”-toets stuur nie.
2. **Kwarantyn:** stel die makelaar so in dat dit die toestelidentiteit en sy roetes weier, terwyl bestaande logs behoue bly.
3. **Herroep:** herroep die toestelsertifikaat/-sleutel, toutoken, bywerkingsbewys en enige diensbewys vir ’n enkeldoel. Skort die organisasie se SIM op wanneer fisiese verlies waarskynlik is.
4. **Bewaar:** neem momentopnames van beheerder-, poort-, verskaffer- en waarskuwingsrekords; teken betroubare tyd aan, wie opgetree het en die laaste bekende konfigurasie. Moenie die nodus uitvee of op afstand skoonvee nie.
5. **Stel in kennis:** kontak die oefeningsbeheerder, die kliënt se voorvalkontak en die regs-/privaatheidskontakte wat in die magtiging omskryf word. As ’n derde party dit gevind het, volg die vooraf ooreengekome herwinningsproses.
6. **Evalueer:** aanvaar dat elke geheim en gekas resultaat op die nodus blootgestel is. Lys presies waartoe elke geheim toegang kon verleen en of dit ná die verdagte gebeurtenis gebruik is.
7. **Beperk verdere impak:** roteer die betrokke diensbewyse, maak hangende take ongeldig en ondersoek logs van teikens/verskaffers in eie besit vir onverwagte gedrag.
8. **Herstel veilig:** haal dit slegs deur ’n gemagtigde persoon terug; neem foto’s/pak dit in, teken bewaring aan en verkry forensiese bewyse soos die kliënt voorskryf.
9. **Hervat met ’n nuwe identiteit:** moet nooit die vasgelegde geloofsbriewe stilweg weer aktiveer nie. Herbou vanaf die bekende manifes, herstel die beheerfout en verkry uitdruklike goedkeuring.

NIST se huidige leiding oor insidentreaksie integreer voorbereiding, opsporing, reaksie en herstel in organisasiewye kuberveiligheidsrisikobestuur; bewaar eers die data sodat die kliënt kan vasstel wat gebeur het en die toepaslike reaksie kan kies.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="capture-drill-before-deployment"></span>Vasleggingsoefening voor ontplooiing

Gee ’n afsonderlike beoordelaar ’n ontsluite toetstoestel of ’n kopie van die berging en vra hulle om die volgende te lys:

1. toestel-/terrein-/opdragidentifiseerders;
2. operateurname, persoonlike rekeninge, tuis-/werkstasie-netwerke en herstelkontakte;
3. beheerder-/makelaarbestemmings en geloofsbriewe;
4. kliëntnetwerkprofiele en kasresultate;
5. ander toestelle/projekte wat met elke geheim bereikbaar is;
6. waarde- of betalingsgeloofsbriewe;
7. wat die beheerder kan herroep en hoe vinnig;
8. watter aktiwiteit steeds aan iemand toegeskryf kan word op grond van sentrale logs.

Slaagsyfer: geen persoonlike rekeninge/werkstasie-sleutels nie; geen gesag oor verskeie opdragte of inskrywings nie; geen betalingsgeloofsbriewe nie; ’n beperkte, geënkripteerde kas; een gedokumenteerde herroepingsaksie vir die toestel; volledige aanspreeklikheid aan die beheerderskant. Behandel enige onverwagte persoonlike skakel of laterale vermoë as ’n vrystellingsversperring.

## <span class="translation-source-anchor" id="closeout"></span>Afsluiting

1. Stop take en deaktiveer die makelaarroete wanneer die omvang eindig.
2. Haal die presiese voorraad op en versoen dit; meld enigiets wat ontbreek.
3. Bewaar logs/resultate en, indien nodig, ’n forensiese beeld volgens die opdrag se bewaringsplan.
4. Herroep toestel-, SIM-, tou-, opdaterings- en diensidentiteite, selfs wanneer die hardeware teruggekry is.
5. Eers ná bewaring/aanvaarding, maak media skoon of vernietig dit volgens die eienaar se goedgekeurde proses vir dataverwydering, en teken die voltooiing aan. Dit is lewensiklusbestuur, nie verswyging nie.
6. Verwyder terrein-NAC/DHCP-besprekings, makelaarroetes, DNS, wolkrolle, waarskuwingsreëls en tydelike kontakte.
7. Dokumenteer waargenome opsporing, gemiste telemetrie, tyd tot kwarantyn en elke artefak wat deur vaslegging blootgelê is.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [NIST — Katalogus van kuberveiligheidsvermoëns vir IoT-toestelle](https://pages.nist.gov/IoT-Device-Cybersecurity-Requirement-Catalogs/) en [NIST — Bewustheid van kuberveiligheidsgebeure](https://pages.nist.gov/FederalProfile-8259A/technical/event/)
- [2] [SPIFFE — Konsepte en kortlewende werkladingsidentiteite](https://spiffe.io/docs/latest/spiffe/concepts/)
- [3] [WireGuard — Vinnige begin: aanhoudende keepalive](https://www.wireguard.com/quickstart/)
- [4] [RFC 8656 — Deurgang met relêers rondom NAT (TURN)](https://www.rfc-editor.org/rfc/rfc8656.html)
- [5] [CISA — Gebruik van logging op besigheidstelsels](https://www.cisa.gov/audiences/small-and-medium-businesses/secure-your-business/use-logging-on-business-systems)
- [6] [NIST SP 800-61 Rev. 3 — Aanbevelings en oorwegings vir insidentreaksie](https://csrc.nist.gov/pubs/sp/800/61/r3/final)
{{#include ../banners/hacktricks-training.md}}
