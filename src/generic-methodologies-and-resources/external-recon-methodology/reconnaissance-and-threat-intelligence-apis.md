# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API-ji za izviđanje i obaveštajne podatke o pretnjama

{{#include ../../banners/hacktricks-training.md}}

Ove usluge podržavaju radne tokove za izviđanje, procenu reputacije, provere povreda podataka ili obogaćivanje podataka. Njihovi API-ji, kvote, cene i dozvoljene namene često se menjaju; pre slanja identifikatora korisnika ili osetljivih podataka proverite aktuelnu dokumentaciju dobavljača i ovlašćenje za angažman. Za niz koraka za otkrivanje imovine pogledajte [Metodologiju spoljnog izviđanja](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Projekat Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Proverite da li je IP adresa povezana sa sumnjivom ili zlonamernom aktivnošću. Za pristup može biti potreban nalog ili API ključ.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Proverite da li su IP adresa, korisničko ime ili imejl adresa povezani sa automatizovanom registracijom naloga ili drugom prijavljenom aktivnošću botova.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Pronađite i proverite profesionalne imejl adrese i obrasce kontakata povezane s domenom. Proverite aktuelni paket za ograničenja broja zahteva i dozvoljene namene.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Pretražite indikatore obaveštajnih podataka o pretnjama i aktivnosti povezane sa IP adresama i domenima.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Obogatite imejl adresu, domen ili kompaniju dostupnim poslovnim/profilnim podacima. Pokrivenost, pristup i ograničenja privatnosti zavise od aktuelnog proizvoda i paketa.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Utvrdite koje su tehnologije zabeležene na veb-sajtovima i pribavite istorijske podatke ili podatke o povezanosti, ako to izabrani paket dozvoljava.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Proverite da li je IP adresa povezana sa sumnjivom ili zlonamernom aktivnošću. Proverite aktuelne API pakete i ograničenja.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Potražite kategorizaciju i obaveštajne podatke o pretnjama koje pruža FortiGuard za domene, URL-ove ili IP adrese. Dostupnost se razlikuje u zavisnosti od usluge.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Proverite da li je IP adresa na spisku zbog prijavljene neželjene pošte.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Pribavite reputaciju domena na osnovu zajednice korisnika usluge i drugih signala.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Pribavite geolokaciju, ASN, organizaciju i povezane metapodatke za IP adresu. Proverite kvote u okviru aktuelnog paketa.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Ova platforma pruža informacije o DNS-u i infrastrukturi, kao što su istorijska razrešavanja, domeni povezani sa IP adresama ili serverima imena i povezani zapisi. Istorijski DNS može da otkrije raniju izvornu adresu, ali ne omogućava pouzdano zaobilaženje CDN-a i neophodno je proveriti rezultate.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Dopunite informacije o adresi e-pošte, domenu ili nazivu kompanije dostupnim identitetskim i poslovnim atributima. Ličnim podacima rukujte u skladu sa ovlašćenjima i zahtevima privatnosti.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (prelazak sa zastarele usluge) <sup>[[14]](#references)</sup>

Mogućnosti RiskIQ-ovog servisa PassiveTotal prešle su u Microsoft Defender Threat Intelligence. Pristup proizvodu, API-ji i zadržane funkcionalnosti su se promenili, zato koristite aktuelnu Microsoftovu dokumentaciju, a ne pretpostavke zasnovane na zastarelom PassiveTotal-u.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Pretražite domene, IP adrese, adrese e-pošte i indeksirane istorijske podatke ili procurele podatke, u skladu sa kontrolama pristupa usluge.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-Force razmena](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Pretražite IP adrese i druge indikatore da biste pronašli podatke o obaveštajnim podacima o pretnjama i reputaciji.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Pretražite IP adrese ili opsege da biste pronašli zabeležene aktivnosti skeniranja interneta i uobičajene aktivnosti servisa. Proverite aktuelne uslove probnog i besplatnog pristupa za zajednicu.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Preuzmite informacije o skeniranju interneta i servisima za IP adresu, host ili upit za pretragu. Pristup API-ju zavisi od paketa naloga.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Pretražite skupove podataka o hostovima, sertifikatima, domenima i internet servisima; njegov model podataka i obuhvat razlikuju se od Shodanovih.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Pretraga skladišnih segmenata GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Pretražite indeks provajdera sa javno uočenim objektima i skladišnim segmentima u oblaku pomoću ključne reči.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Pretražite indeksirane podatke iz narušavanja bezbednosti za adrese e-pošte, korisnička imena, domene i povezane zapise. Koristite samo uz ovlašćenje i izbegavajte nepotrebno izlaganje podataka iz narušavanja bezbednosti.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Pretražite indeksirani sadržaj sa paste sajtova i pronađite pojavljivanja adrese e-pošte ili drugog pojma. Pre integracije proverite da li je usluga i dalje dostupna.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Dohvatite reputaciju i signale rizika za adresu e-pošte.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (istorijski) <sup>[[24]](#references)</sup>

Ranije se reklamirao kao servis za pretragu procurelih podataka o e-pošti i lozinkama. Smatrajte ovaj servis visokorizičnom uslugom treće strane i pre upotrebe proverite njegovu dostupnost, zakonitost i da li imate ovlašćenje.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (obustavljen) <sup>[[25]](#references)</sup>

Nudio je podatke o skeniranju interneta, izloženosti i obaveštajnim podacima o pretnjama za IP adrese i povezanu infrastrukturu. Njegov sajt sada preusmerava na obaveštenje o prelasku na Coalition, a API odbija zahteve, pa ga smatrajte nedostupnim.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Да ли сам био компромитован](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Proverite da li se adresa e-pošte ili verifikovani domen pojavljuju u poznatim kršenjima bezbednosti podataka. Zasebni servis Pwned Passwords proverava heševe lozinki na osnovu prefiksa; on **ne** otkriva lozinke u čitljivom obliku.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Да ли сам откупљен?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Проверите да ли се адреса е-поште, број телефона, корисничко име или домен појављују у подацима о цурењу услед рансомвера, евиденцијама крадљиваца података или повредама података. За API је потребан лични токен који добијате уз плаћени план, а шаље се као `Authorization: Bearer <token>`.

## [Breach House](https://breach.house/) <sup>[[34]](#references)</sup>

Претражујте објаве о рансомверу и повредама података прикупљене са сајтова за цурење података, уз извор и датум откривања сваке објаве. Приступ API-ју је укључен у Professional план; токен се уноси у `Authorization: Bearer <token>` или у заглавље `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Dohvatite podatke o geolokaciji IP adrese, data-centru, ASN-u, proksiju/VPN-u i srodne dodatne podatke. Ograničenja zavise od aktuelnog paketa.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Geolokacija IP adresa i obogaćivanje podacima usmereno na OSINT, sa odabranim podacima. Proverite aktuelne uslove za komercijalnu upotrebu.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Potražite domen (registrara, datume registracije i isteka, servere imena, IP adresu hostinga i zemlju) ili IP adresu (druge domene koji se na njoj hostuju) i proverite da li se domen ili IP adresa nalaze na njihovim besplatnim listama kompromitovanih domena: fišing domeni i domeni sa preusmerenim zlonamernim softverom, kao i adrese koje su napale njihove honeypot senzore u poslednjih 48 sati. Za pretrage na vebu i API za proveru kompromitovanosti nije potreban nalog; za API pristup pretragama potreban je plaćeni paket.


[DNSDumpster](https://dnsdumpster.com/) pruža rezultate DNS izviđanja.<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) pruža obaveštajne podatke o sajtovima, hostingu i internet infrastrukturi.<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) pruža interfejs za otkrivanje poddomena na mreži.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Projekat Honey Pot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [АПИ за AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Mreža poverenja](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender обавештајни подаци о претњама](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force razmena](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Kornelovo istraživanje — Protokoli za proveru kompromitovanih akreditiva (uključuje GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [API Have I Been Pwned](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [NMMapper alat za pronalaženje poddomena](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI API документација](https://netapi.com/help/api/)
- [33] [Да ли сам био предмет откупнине? API](https://haveibeenransom.com/howapi)
- [34] [Документација за Breach House API](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
