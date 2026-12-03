# Sub-GHz-RF

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="garage-doors"></span>Garagedeure

Garagedeur-afstandbeheerders gebruik verskeie streek- en produkspesifieke sub-GHz-frekwensietoewysings. Frekwensies soos 300, 310, 315, 390 en 433.92 MHz kom voor, maar daar is geen universele “300–190 MHz”-garagedeurband nie. Identifiseer die teiken se etiket, reguleringsgebied en waargenome sein voordat jy uitsaai.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="car-doors"></span>Motordeure

Baie motorsleutelafstandbeheerders gebruik **315 MHz of 433.92 MHz**, met streekregulasies en voertuigontwerp wat die keuse beïnvloed. Frekwensie alleen beteken nie dat 433 MHz ’n groter reikafstand as 315 MHz het nie: uitsaaikrag, antennadoeltreffendheid, modulasie, ontvangersensitiwiteit, voortplanting en plaaslike regulasies speel almal ’n rol. Europa gebruik gewoonlik 433.92 MHz, terwyl 315 MHz algemeen in Noord-Amerika en Japan gebruik word.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="brute-force-attack"></span>**Bruteforsingsaanval**

<figure><img src="../../images/image (1084).png" alt=""><figcaption></figcaption></figure>

In die gedemonstreerde stelsel met ’n vaste kode verminder die stuur van elke kode een keer eerder as vyf keer die geskatte tyd tot ses minute:

<figure><img src="../../images/image (622).png" alt=""><figcaption></figcaption></figure>

As die wagtyd van 2 ms tussen seine verwyder word, duur dié demonstrasie ongeveer drie minute.

Die gebruik van ’n De Bruijn-volgorde om kandidaatbisstringe te oorvleuel, verminder die gedemonstreerde aanval tot ongeveer agt sekondes wanneer die ontvanger die aaneenlopende volgorde aanvaar sonder ’n vereiste aanloopreeks of raamterugstelling.<sup>[[3]](#references)</sup>

<figure><img src="../../images/image (583).png" alt=""><figcaption></figcaption></figure>

OpenSesame implementeer hierdie aanval teen versoenbare stelsels met vaste kodes.<sup>[[5]](#references)</sup>

Deur **’n aanloopreeks te vereis, word die De Bruijn-volgorde** -optimalisering vermy, en **rolkodes sal hierdie aanval voorkom** (mits die kode lank genoeg is om nie met bruteforsing gekraak te kan word nie).

## <span class="translation-source-anchor" id="sub-ghz-attack"></span>Sub-GHz-aanval

Om hierdie seine met Flipper Zero aan te val, kyk na:


{{#ref}}
flipper-zero/fz-sub-ghz.md
{{#endref}}

## <span class="translation-source-anchor" id="rolling-codes-protection"></span>Beskerming met rolkodes

Outomatiese garagedeuropeners gebruik gewoonlik ’n draadlose afstandbeheer om die garagedeur oop en toe te maak. Die afstandbeheer **stuur ’n radiofrekwensie- (RF-)sein** na die garagedeuropener, wat die motor aktiveer om die deur oop of toe te maak.

Dit is moontlik om ’n toestel, bekend as ’n kodevanger, te gebruik om die RF-sein te onderskep en op te neem vir latere gebruik. Dit staan bekend as ’n **terugspeelaanval**. Om hierdie tipe aanval te voorkom, gebruik baie moderne garagedeuropeners ’n veiliger enkripsiemetode, bekend as ’n **rolkodestelsel** .

Die **RF-sein word gewoonlik met ’n rolkode uitgestuur**, wat beteken dat die kode met elke gebruik verander. Dit maak dit **moeilik** vir iemand om die sein te **onderskep** en dit te **gebruik** om **ongemagtigde** toegang tot die motorhuis te verkry.

In ’n rolkodestelsel deel die afstandbeheer en die garagedeuropener ’n **algoritme** wat elke keer wanneer die afstandbeheer gebruik word, ’n **nuwe kode genereer** . Die garagedeuropener sal slegs op die **korrekte kode** reageer, wat dit baie moeiliker maak vir iemand om ongemagtigde toegang tot die motorhuis te verkry deur bloot ’n kode vas te vang.

### <span class="translation-source-anchor" id="missing-link-attack"></span>**Ontbrekende skakel-aanval**

Basies luister jy vir die knoppie en **vang die sein op terwyl die afstandbeheerder buite bereik** van die toestel is (byvoorbeeld die motor of motorhuis). Daarna beweeg jy na die toestel en **gebruik die vasgelegde kode om dit oop te maak**.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="full-link-jamming-attack"></span>Volledige skakel-stooraanval

> [!CAUTION]
> Opsetlike RF-inmenging is in baie regsgebiede onwettig en kan veiligheidkritieke stelsels ontwrig. Voer stooringstoetse slegs in ’n afgeskermde, gemagtigde laboratorium en volgens die toepaslike radioregulasies uit.<sup>[[6]](#references)</sup>

’n Aanvaller kan **die sein naby die voertuig of ontvanger stoor** sodat die ontvanger nie die kode kan dekodeer nie, die geblokkeerde uitsending afsonderlik vaslê, ophou stoor en dan die vasgelegde kode weer uitstuur.<sup>[[2]](#references)</sup>

Die slagoffer sal op ’n stadium die **sleutels gebruik om die motor te sluit**, maar teen daardie tyd sal die aanval **genoeg “sluitdeur”-kodes opgeneem** hê wat hopelik weer gestuur kan word om die deur oop te maak (’n **frekwensieverandering kan nodig wees** aangesien daar motors is wat dieselfde kodes gebruik om oop en toe te sluit, maar vir albei opdragte op verskillende frekwensies luister).

> [!WARNING]
> **Storing werk**, maar dit is opvallend: as die **persoon wat die motor sluit bloot die deure toets** om seker te maak hulle is gesluit, sal hulle agterkom dat die motor ontsluit is. Daarbenewens kan hulle, as hulle van sulke aanvalle bewus is, selfs opmerk dat die deure nooit die sluit-**geluid** gemaak het nie, of dat die motor se **ligte** nooit geflits het toe hulle die “sluit”-knoppie gedruk het nie.

### <span class="translation-source-anchor" id="code-grabbing-attack--aka-rolljam-"></span>**Kodevangaanval (oftewel ‘RollJam’)**

Dit is ’n meer **diskrete stoortegniek**. Die aanvaller sal die sein stoor, sodat die slagoffer nie die deur kan sluit wanneer hulle probeer nie, maar die aanvaller sal **hierdie kode opneem**. Dan sal die slagoffer **weer probeer om die motor te sluit** deur die knoppie te druk, en die motor sal **hierdie tweede kode opneem**.<sup>[[2]](#references)</sup><sup>[[4]](#references)</sup>\
Onmiddellik daarna kan die **aanvaller die eerste kode uitstuur** , waarna die **motor sal sluit** (die slagoffer sal dink dat die tweede druk die motor gesluit het). Daarna sal die aanvaller die **tweede gesteelde kode kan uitstuur om** die motor oop te maak (met die veronderstelling dat ’n **“motor sluit”-kode ook gebruik kan word om dit oop te maak**). ’n Frekwensieverandering kan nodig wees (aangesien daar motors is wat dieselfde kodes gebruik om oop en toe te sluit, maar vir albei opdragte op verskillende frekwensies luister).

Een RollJam-implementering buit die ontvanger se bandwydte uit: die stoorsein word naby genoeg aan die afstandbeheerder se draerfrekwensie uitgesaai om die voertuig se breër ontvanger ongevoelig te maak, terwyl die aanvaller se nouer ontvanger op die afstandbeheerder ingestel bly en steeds die sein kan opneem. Die presiese frekwensie-afwyking en bandwydte hang van die teikentoerusting af.<sup>[[2]](#references)</sup>

> [!WARNING]
> Let daarop dat die **rolkode ’n gedeelte** van die totale gestuurde kode uitmaak. Dit wil sê, die gestuurde kode is ’n **24-bis-sleutel** waarvan die eerste **12 bis die rolkode is**, die **volgende 8 die opdrag is** (soos sluit of ontsluit), en die laaste 4 die **kontrolesom** is. Voertuie wat hierdie tipe stelsel gebruik, is ook vanselfsprekend kwesbaar, aangesien die aanvaller bloot die rolkodegedeelte hoef te vervang om **enige rolkode op albei frekwensies te kan gebruik**.

> [!CAUTION]
> Let daarop dat as die slagoffer ’n derde kode stuur terwyl die aanvaller die eerste een uitstuur, die eerste en tweede kode ongeldig gemaak sal word.

### <span class="translation-source-anchor" id="alarm-sounding-jamming-attack"></span>Alarmaktiverende stooraanval

Tydens ’n toets teen ’n bykomende rolkodestelsel wat op ’n motor geïnstalleer is, het **die stuur van dieselfde kode twee keer** onmiddellik **die alarm geaktiveer** en die immobiliseerder geaktiveer, wat ’n unieke geleentheid vir **diensweiering** gebied het. Ironies genoeg kon die alarm en immobiliseerder **gedeaktiveer word** deur die **afstandbeheerder** **te druk**, wat ’n aanvaller in staat stel om **voortdurend ’n DoS-aanval uit te voer**. Of meng hierdie aanval met die **vorige een om meer kodes te verkry** , aangesien die slagoffer die aanval so gou moontlik wil stop.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Flipper Zero-dokumentasie – Sub-GHz-frekwensies per streek](https://docs.flipper.net/zero/sub-ghz/frequencies)
- [2] [Om rollende-kodestelsels te omseil – Andrew Mohawk](https://www.andrewmohawk.com/2016/02/05/bypassing-rolling-code-systems/)
- [3] [Samy Kamkar – DEF CON 23: Ry dit asof jy dit gekap het (OpenSesame)](https://samy.pl/defcon2015/)
- [4] [Hoe om ’n motor te kap – RollJam-heruitvoering met YARD Stick One / RTL-SDR](https://hackaday.io/project/164566-how-to-hack-a-car/details)
- [5] [OpenSesame-bronkode](https://github.com/samyk/opensesame)
- [6] [FCC-afdwingingsadvies – Afdwinging teen steurtoestelle](https://www.fcc.gov/document/jammer-enforcement)

{{#include ../../banners/hacktricks-training.md}}
