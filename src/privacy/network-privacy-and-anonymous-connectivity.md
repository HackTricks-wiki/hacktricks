# <span class="translation-source-anchor" id="network-privacy--anonymous-connectivity"></span>Мрежна приватност и анонимно повезивање

{{#include ../banners/hacktricks-training.md}}

Мрежна приватност је одлука о усмеравању, а не потпуни идентитет. Изаберите путању тако што ћете се запитати ко не би требало да може да повеже **извор**, **одредиште**, **садржај** и **време**.

За стандардизовани преглед — `Pros`, `Cons`, поступак `Procedure` и `Detection` за сваку врсту приступне путање — почните од [каталога техника за анонимни приступ интернету](anonymous-internet-access-techniques.md). Ова страница детаљније описује уобичајене опције које се могу применити.

## <span class="translation-source-anchor" id="what-each-observer-can-usually-see"></span>Шта сваки посматрач обично може да види

| Путања | Локална мрежа / интернет провајдер | Посредник | Одредиште | Главно ограничење | Релативна брзина |
|---|---|---|---|---|---|
| Директан HTTPS | Извор, метаподаци о одредишту, време/обим | Пружалац услуге хостинга/CDN види везу | Изворна IP адреса, подаци прегледача/апликације | Нема приватности изворне IP адресе | Најбрже |
| Комерцијални VPN | Извор је повезан са VPN-ом; уобичајени метаподаци о одредишту нису видљиви | VPN види извор и метаподатке о одредишту | Излазна IP адреса VPN-а | Један пружалац услуге постаје тачка за повезивање активности | Обично брзо |
| VPN/VPS под сопственим управљањем | Извор је повезан са VPS-ом | Evidencija hostinga/naloga/plaćanja/kontrolne ravni | Izlazna IP adresa VPS-a | Lako se povezuje sa iznajmljenim serverom/nalogom | Obično brzo |
| Tor pregledač | Izvor se povezao na Tor/most; vremenski obrasci/obim saobraćaja | Svaki relej vidi samo ograničen deo | Tor izlazni čvor, podaci pregledača | Sporije; rizici povezani sa nalozima/krajnjim tačkama/korelacijom | Moderate/slow |
| Tails/Whonix | Sličan Tor put, uz strože granice rutiranja | Ista ograničenja Tor-a | Tor izlazni čvor/podaci aplikacije | Operativne greške i dalje ostaju, kao i rizici povezani sa hostingom/hardverom | Moderate/slow |
| Javni Wi-Fi za goste + HTTPS | Objekat vidi lokalni uređaj/vremenske obrasce i odredišta | Internet provajder objekta vidi metapodatke | Javna IP adresa za goste | Fizička lokacija/portal za prijavu/korelacija uređaja | Fast/variable |
| Mobilni hotspot | Mobilni operater vidi pretplatnika/uređaj/lokaciju i odredišta | VPN/Tor, ako se koristi | Izlazna IP adresa mobilnog operatera, VPN-a ili Tor-a | Mobilna pretplata i lokacija predstavljaju trajne identifikatore | Fast/variable |
| Mreža za mešanje saobraćaja | Pristupna mreža vidi korišćenje mixneta; vreme i obim saobraćaja | Više čvorova za mešanje | Gateway/egress | Ekosistem u razvoju; cena u vidu latencije i propusnog opsega | Najsporije |

HTTPS štiti sadržaj u prenosu, ali ne i sve metapodatke. EFF napominje da domen, vreme i veličina saobraćaja mogu ostati vidljivi posrednicima čak i kada su putanje stranica, akreditivi i poruke šifrovani.<sup>[[1]](#references)</sup>

Šifrovani prekrivni sloj nije automatski i mreža za anonimnost: direktni vršnjaci u Yggdrasilu mogu da vide IP adrese jedni drugih.<sup>[[20]](#references)</sup> Njegovo [prosleđivanje u korisničkom prostoru i SOCKS transport](../generic-hacking/tunneling-and-port-forwarding.md#yggdrasil-userspace-overlay-with-yggstack) predstavljaju opciju za tunelovanje, a ne sloj za anonimizaciju izvora.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="vpns-fast-privacy-with-concentrated-trust"></span>VPN-ovi: brza privatnost uz koncentrisano poverenje

VPN je koristan za skrivanje odredišnih metapodataka od pristupnog ISP-a, zaštitu prvog skoka na nepouzdanoj mreži, korišćenje stabilne izlazne adrese za angažman ili pristup privatnoj mreži. On **ne** čini korisnika anonimnim. VPN vidi izvornu vezu i može da posmatra odredišne metapodatke; nalozi, kolačići, GPS, otisci uređaja i podaci o plaćanju ostaju.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="provider-evaluation-checklist"></span>Kontrolna lista za procenu pružaoca usluge

1. **Vlasništvo i jurisdikcija:** utvrdite pravno lice, matičnu kompaniju, zemlje poslovanja, podizvođače infrastrukture i važeće pravne postupke.
2. **Prikupljeni podaci:** razlikujte podatke o nalogu i naplati, izvornu IP adresu, vremenske oznake veze, propusni opseg, telemetriju o rušenjima, DNS upite i evidencije odredišta. „Nema evidencije o pregledanju“ ne znači „nema podataka“.
3. **Čuvanje i brisanje:** proverite tačne rokove i da li se isti raspored primenjuje na rezervne kopije, sisteme za sprečavanje prevara i obrađivače podataka.
4. **Dokazi:** prednost dajte javnim revizijama sa navedenim obimom, datumom, nalazima i merama za otklanjanje nedostataka; klijentima čiji se rad može reprodukovati ili čiji je kod otvoren; izveštajima o transparentnosti; i dokumentovanim incidentima.
5. **Protokol i klijent:** održavani WireGuard, OpenVPN ili drugi provereni protokol; automatska ažuriranja; rukovanje DNS-om i IPv6; prekidač za isključivanje veze; i testovi curenja za svaku platformu.
6. **Poslovni model:** saznajte kako se finansira besplatna ili subvencionisana usluga. Samo prisustvo u prodavnici aplikacija nije dokaz pouzdanog poslovanja.
7. **Način plaćanja:** alternativni način plaćanja može da smanji količinu podataka o plaćanju koju VPN-u otkrivate, ali ne uklanja izvornu IP adresu zabeleženu pri svakoj vezi.

### <span class="translation-source-anchor" id="configure-and-verify-a-vpn"></span>Konfigurisanje i provera VPN-a

1. Instalirajte potpisani klijent pružaoca usluge/organizacije iz zvaničnog izvora.
2. Izaberite **puni tunel** , osim ako dokumentovana ruta mora da ga zaobiđe. Tunelovanje po izboru stvara mogućnosti za korelaciju i curenje podataka.
3. Uključite režim „uvek uključeno“ i podrazumevano blokiranje saobraćaja i blokirajte saobraćaj tokom ponovnog povezivanja.
4. Usmeravajte DNS kroz tunel i testirajte i IPv4 i IPv6. Onemogućite protokol samo ako se ne može bezbedno tunelovati i ako prihvatate gubitak funkcionalnosti.
5. Testirajte stanje mirovanja i buđenja, promenu mreže, prijavu na zarobljeni portal, pad tunela i povezivanje preko pristupne tačke. NCSC upozorava da na nekim platformama povezani klijenti mogu zaobići VPN na telefonu.<sup>[[2]](#references)</sup>
6. Koristite testnu krajnju tačku pod kontrolom organizacije da biste zabeležili uočene IPv4 i IPv6 adrese, DNS razrešavač i vreme uspostavljanja veze. Ne izlažite osetljiv angažman nasumičnim sajtovima za „testiranje curenja”.
7. Ponovite testiranje nakon promena klijenta, operativnog sistema, mreže ili pravila.

### <span class="translation-source-anchor" id="hostile-lan-routing-bypasses"></span>Zaobilaženje rutiranja u neprijateljskoj lokalnoj mreži

VPN može i dalje vidljivo da bude „povezan”, dok ga odabrani paketi zaobilaze jer operativni sistem bira rutu **pre nego što** VPN šifruje paket. TunnelCrack je pokazao dva načina zloupotrebe uobičajenih izuzetaka za rutiranje: **LocalNet** čini da izgleda kao da je odredište na internetu u direktno povezanoj podmreži, dok **ServerIP** lažira razrešavanje adrese VPN mrežnog prolaza, tako da ciljna adresa dobija izuzetak za nešifrovanu mrežu koji je potreban VPN transportu. Ovo su propusti klijenta/rutiranja, a ne probijanje zaštite WireGuard-a, OpenVPN-a, IPsec-a ili TLS-a; sadržaj HTTPS-a ostaje šifrovan od kraja do kraja, ali lokalni posmatrač može da utvrdi metapodatke o odredištu i vremenu, kao i sve nešifrovane podatke protokola.<sup>[[18]](#references)</sup>

TunnelVision primenjuje isti primitiv pre šifrovanja putem DHCP opcije 121. Zlonamerni ili kompromitovani DHCP server može da instalira rutu bez klasa koja je specifičnija od podrazumevane rute VPN-a, čime se za proizvoljni host ili opseg bira fizički interfejs. Kontrolni kanal VPN-a može ostati aktivan, pa se prekidač za blokiranje koji se pokreće samo pri prekidu tunela možda neće aktivirati, a pojedinačna javna provera „curenja IP adrese” može propustiti selektivna zaobilaženja.<sup>[[19]](#references)</sup>

Prekidač za blokiranje zasnovan na filtriranju paketa, koji na fizičkom interfejsu dozvoljava samo DHCP i autentifikovani VPN transport, trebalo bi da obezbedi podrazumevano bezbedno ponašanje pri otkazu. Ipak, ciljano ubacivanje ruta i dalje može da stvori sporedni kanal za selektivno uskraćivanje usluge. Za Linux radna opterećenja sa visokim posledicama, prednost dajte snažnijem obrascu [mrežnog imenskog prostora sa rutama](advanced-network-privacy-architectures.md#enforce-the-route-per-workload), u kojem aplikacioni imenski prostor nema fizički interfejs ni podrazumevanu rutu ka nešifrovanoj mreži.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="owned-lab-verification"></span>Provera u laboratoriji pod vašom kontrolom

Testirajte tačno određeni klijent/operativni sistem/verziju na pristupnoj tački, DHCP serveru, VPN krajnjoj tački i odredištu koje su pod vašom kontrolom. Tvrdnje o celom proizvodu brzo zastarevaju jer se rutiranje i implementacije filtriranja paketa razlikuju po platformama. Prikupite snimke sa same krajnje tačke, kao i sa testnog servera — veb-sajt koji prikazuje izlaznu IP adresu sam po sebi ne dokazuje da se saobraćaj ka svakom odredištu odvija kroz tunel.<sup>[[18]](#references)[[19]](#references)</sup>

1. Povežite VPN, zabeležite adresu VPN servera i sačuvajte sve IPv4/IPv6 tabele rutiranja i pravila rutiranja prema pravilima. U Windows-u koristite `route print`; u macOS-u `netstat -rn`; u Linux-u koristite komande u nastavku.
2. Proverite izabranu rutu za nekoliko odredišnih IP adresa koje su pod vašom kontrolom. Sledeći skok/interfejs mora biti tunel, osim dokumentovane krajnje tačke VPN transporta.
3. Za TunnelVision obnovite zakup na kontrolisanoj DHCP mreži i instalirajte rutu opcije 121 **samo za testno odredište koje je pod vašom kontrolom**. Test je uspešan ako se saobraćaj i dalje tunelira ili blokira — nikada ne sme biti poslat kao saobraćaj ka odredištu preko fizičkog interfejsa.
4. Za LocalNet dodelite klijentu podmrežu javnih adresa namenjenu samo za dokumentaciju i laboratorijsko testiranje, kao što je `203.0.113.0/24`, i smestite odredište pod vašom kontrolom u nju. Proverite da li omogućavanje pristupa LAN-u dovodi do toga da odredišta koja pripadaju internetu zaobilaze tunel.
5. Za ServerIP, pre povezivanja VPN-a, podesite kontrolisani DNS da razreši ime hosta VPN-a u odredište pod vašom kontrolom, dok laboratorijski mrežni prolaz prosleđuje VPN transport do stvarne VPN krajnje tačke pod vašom kontrolom. Klijent ne sme da izuzima nepovezan saobraćaj aplikacija ka lažiranoj adresi.
6. Ponovite testiranje dok je „pristup lokalnoj mreži” i omogućen i onemogućen, nakon ponovnog povezivanja, mirovanja/buđenja, promene mreže i pada VPN procesa. Testirajte IPv4, IPv6 i DNS nezavisno.
7. Pregledajte snimak sa fizičkog interfejsa. U njemu bi trebalo da budu DHCP i šifrovani paketi ka VPN serveru, a ne paketi upućeni direktno ka testnom odredištu pod vašom kontrolom. Takođe potvrdite da odbijeno zaobilaženje ne može neprimetno da se aktivira kao rezervna opcija nakon upita korisniku ili popravke veze.

```bash
# Run route monitoring and capture in separate terminals.
TEST_IP=203.0.113.10 # replace with the owned test endpoint
ip -4 route show table all
ip -6 route show table all
ip route get "$TEST_IP"
ip monitor route
sudo tcpdump -ni any "host $TEST_IP"
```

## <span class="translation-source-anchor" id="tor-browser-stronger-web-unlinkability"></span>Tor Browser: snažnija nepovezivost na vebu

Tor gradi vezu kroz više releja, tako da nijedan pojedinačni relej obično ne zna i izvor i odredište. Odredište vidi Tor izlazni čvor, a ne IP adresu korisnika; lokalna mreža obično vidi Tor vezu.<sup>[[3]](#references)</sup> Tor je osmišljen za TCP aplikacije sa malim kašnjenjem, pa je sporiji i ne može da garantuje zaštitu od napadača koji može da koreliše obe strane.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="safe-tor-browser-workflow"></span>Bezbedno korišćenje Tor Browser-a

1. Preuzimajte Tor Browser samo sa sajta Tor Project-a ili sa zvaničnog ogledala i, kada je moguće, proverite potpis.
2. Koristite **Tor Browser**, a ne običan pregledač usmeren na Tor SOCKS port. Obični pregledači mogu da otkriju DNS/WebRTC podatke i identifikacione podatke.<sup>[[5]](#references)</sup>
3. Zadržite podrazumevanu veličinu, fontove, ekstenzije i podešavanja privatnosti. Dodatni dodaci mogu učiniti pregledač prepoznatljivijim.<sup>[[6]](#references)</sup>
4. Izaberite nivo bezbednosti **Bezbedniji** ili **Najbezbedniji** kada je prihvatljivo da neke funkcije ne rade.
5. Koristite most kada je direktan pristup Tor mreži blokiran ili kada bi uobičajene IP adrese releja bile previše vidljive lokalno. Mostovi otežavaju lako prepoznavanje; ne uklanjaju analizu saobraćaja.<sup>[[7]](#references)</sup>
6. Nemojte se prijavljivati na nalog koji otkriva vaš identitet, davati podatke koji vas identifikuju niti otvarati preuzete aktivne dokumente u spoljnoj aplikaciji povezanoj na mrežu.
7. Koristite zasebnu sesiju/kontekst za svaki identitet. „Novi krug“ nije isto što i brisanje identiteta pregledača/aplikacije; koristite **Novi identitet** ili, po potrebi, ponovo pokrenite izolovano okruženje.
8. Dajte prednost HTTPS-u sa autentifikacijom ili onion servisu sa autentifikacijom. Tor izlazni čvor može da vidi nešifrovan HTTP saobraćaj.

### <span class="translation-source-anchor" id="tor-plus-vpn"></span>Tor i VPN

Njihovo kombinovanje nije automatski bezbednije. VPN pre Tor-a može da sakrije direktne veze sa Tor relejima od internet provajdera, dok VPN vidi izvor; Tor pre VPN-a daje VPN-u stabilan uvid u aktivnost nakon Tor-a i može da smanji skup anonimnosti. Pogrešna konfiguracija može izazvati curenje podataka. Tor Project preporučuje takve kombinacije samo naprednim korisnicima sa izričito definisanim modelom pretnji.<sup>[[8]](#references)</sup>

## <span class="translation-source-anchor" id="public-and-guest-wi-fi"></span>Javne Wi-Fi mreže i mreže za goste

Zahvaljujući savremenom HTTPS-u, pasivni posmatrači obično ne mogu da čitaju pravilno šifrovan veb-sadržaj, ali Wi-Fi za goste ne pruža anonimnost. Objekat može da beleži vreme povezivanja, identifikatore uređaja, podatke sa portala za goste, odredišta i DHCP detalje; kamere, kupovine, prevoz i fizičko posmatranje mogu da identifikuju korisnika. Lažna pristupna tačka sa sličnim imenom takođe može da prikupi podatke za prijavu na portal ili da izmeni nešifrovan saobraćaj.<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="lawful-guest-network-workflow"></span>Bezbedno korišćenje mreže za goste

1. Koristite samo mrežu ponuđenu gostima ili mrežu za koju je vlasnik dao izričitu dozvolu. Zatražite od osoblja tačan SSID i postupak za portal.
2. Ažurirajte krajnji uređaj i putni ruter pre dolaska. Isključite deljenje datoteka/štampača, otkrivanje uređaja u dolaznom smeru, automatsko povezivanje i pretraživanje zapamćenih mreža.
3. Uključite privatnu/nasumičnu Wi-Fi adresu operativnog sistema. Aktuelni Apple sistemi mogu da koriste adrese koje se menjaju na otvorenim/slabo zaštićenim mrežama; nasumične adrese u savremenom Androidu obično su trajne za svaki SSID. Time se smanjuje samo jedan lokalni identifikator.<sup>[[10]](#references)</sup><sup>[[11]](#references)</sup>
4. Dajte prednost putnom ruteru kojim upravlja organizacija ili uređaju-posredniku sa niskim nivoom poverenja između privilegovane radne stanice i mreže za goste. Time se centralizuju pravila zaštitnog zida/VPN-a, ali se ruter ne skriva od objekta.<sup>[[12]](#references)</sup>
5. Završite captive portal isključivo preko predviđenog uređaja ili pregledača niskog nivoa poverenja. Nikada ne unosite lične akreditive niti akreditive koje ponovo koristite u kontekstu koji bi navodno trebalo da bude anoniman. Zatvorite pregledač portala nakon uspostavljanja veze.
6. Pokrenite VPN sa punim tunelom ili Tor pre osetljivih aktivnosti i proverite da li veza bezbedno otkazuje ako tunel prestane da radi.
7. Zaboravite mrežu nakon upotrebe i pregledajte pravila portala o nalogu i zadržavanju podataka.

{% hint style="danger" %}
Provaljivanje u Wi‑Fi mrežu komšije, zaobilaženje portala, korišćenje procurelih akreditiva za goste, kloniranje pristupa drugog gosta ili skrivanje Raspberry Pi uređaja u kafiću predstavljaju neovlašćene aktivnosti — a ne tehniku zaštite privatnosti. Bezbedne alternative su zakonita gostujuća mreža, lokacija koju je odobrio klijent ili dokumentovan čvor za ostavljanje uređaja, postavljen i preuzet uz pisanu saglasnost vlasnika nekretnine.
{% endhint %}

## <span class="translation-source-anchor" id="travel-routers"></span>Putni ruteri

Putni ruter može da izoluje radnu stanicu od zlonamernih lokalnih emitovanja, primenjuje pravila zaštitnog zida, obezbedi dosledan interni SSID i automatski ponovo uspostavi VPN vezu. On **nije** anoniman: uzvodna mreža vidi njegov radio-identitet i vremenski raspored saobraćaja, a VPN provajder vidi izvor tunela.

- Koristite podržani firmver OpenWrt-a/proizvođača i uklonite nekorišćene usluge.
- Upravljajte ruterom preko Etherneta ili namenskim SSID-jem za upravljanje sa jedinstvenom lozinkom.
- Isključite upravljanje sa WAN strane, UPnP, WPS, deljenje datoteka i neželjeni dolazni saobraćaj.
- Koristite nasumičnu/privatnu WAN MAC adresu samo tamo gde je to podržano i dozvoljeno.
- Primenite VPN pravila na ruteru, uključujući DNS i IPv6, i blokirajte odlazni saobraćaj ako tunel otkaže.
- Nemojte pretpostavljati da pristupna tačka telefona usmerava povezane uređaje kroz VPN na telefonu; proverite.

## <span class="translation-source-anchor" id="cellular-sims-and-esims"></span>Mobilna mreža, SIM i eSIM

Mobilna mreža je praktična, ali nije anonimna. Operateri čuvaju identifikatore pretplatnika i uređaja, kao i podatke o lokaciji izvedene iz povezivanja na mrežu; eSIM je i dalje mobilna pretplata. Prepaid ne znači pouzdano da registracija nije potrebna — zahtevi se razlikuju od zemlje do zemlje i menjaju se.<sup>[[13]](#references)</sup>

Operationally:

- Koristite zaseban, podržan uređaj da biste smanjili izloženost ličnih podataka, a ne da biste stvorili fiktivnog pretplatnika.
- Nemojte stalno nositi „zaseban“ uređaj uz lični telefon ako je zajednička lokacija uređaja deo modela pretnji.
- Isključite nekorišćene mobilne veze, Wi‑Fi, Bluetooth i pristup lokaciji; potpuno isključivanje uređaja predstavlja pouzdaniju radio-barijeru od prekidača u korisničkom interfejsu.
- Usmerite osetljiv saobraćaj kroz odobrenu VPN/Tor putanju, uz svest da operater i dalje zna lokaciju pretplate/uređaja i krajnju tačku tunela.
- Proverite važeća pravila registracije i zadržavanja podataka kod nacionalnog regulatora ili lokalnog pravnog savetnika; ne oslanjajte se na internet-spiskove „zemalja sa anonimnim SIM karticama“.

## <span class="translation-source-anchor" id="dns-and-tls-metadata"></span>DNS i TLS metapodaci

- **DoH/DoT/DoQ** šifruju DNS komunikaciju između klijenta i razrešivača, sprečavajući jednostavno lokalno čitanje ili menjanje, ali razrešivač i dalje vidi upite i identifikatore prenosa. Time se menja kome se veruje; ne obezbeđuje se anonimnost.<sup>[[14]](#references)</sup>
- **ODoH** dodaje proksi tako da razrešivač ne mora da sazna IP adresu klijenta, pod pretpostavkom da proksi i odredišni server ne sarađuju. Analiza saobraćaja izričito nije obuhvaćena.<sup>[[15]](#references)</sup>
- **Šifrovano zaglavlje klijenta TLS-a (ECH)** može da zaštiti unutrašnje ime servera u TLS rukovanju kada ga podržavaju klijent, DNS i server. Odredišna IP adresa, vreme, obim saobraćaja i krajnja tačka ostaju vidljivi.<sup>[[16]](#references)</sup>
- У правилно конфигурисаном VPN или Tor окружењу, DNS би требало да прати подржану путању тог окружења. Додавање засебног резолвера може створити новог посматрача или додатни фактор за идентификацију.

### <span class="translation-source-anchor" id="encrypted-dnsech-verification-workflow"></span>Поступак провере шифрованог DNS-а/ECH-а

1. Утврдите да ли DNS контролише VPN/Tor окружење, оперативни систем или апликација. Конфигуришите га у **једном** предвиђеном слоју, уместо да комбинујете неповезане резолвере.
2. Изаберите резолвер на основу његове објављене политике приватности и чувања података и укључите строги режим шифровања ако га платформа подржава. Опортунистичко пребацивање може неприметно да врати DNS у нешифровани режим.
3. Пошаљите упит за јединствен поддомен у оквиру ауторитативне тестне зоне коју контролишете; проверите да ли ауторитативни дневник бележи предвиђени рекурзивни резолвер.
4. Уз одговарајуће овлашћење, снимите само саобраћај тестног уређаја. Проверите да ли приступна мрежа не може да прочита нешифровани DNS, имајући у виду да може да види адресу шифрованог резолвера или тунела.
5. Тестирајте шифровани резолвер који је блокиран или недоступан. Успех значи понашање са затвореним отказом или документовано резервно понашање — а не случајно слање нешифрованог упита.
6. За ECH користите контролисани хост са омогућеним ECH-ом и прегледајте дијагностику клијента/сервера да бисте потврдили да је прихваћен **унутрашњи** ClientHello. Само нуђење HTTPS записа не доказује да је ECH успео.
7. Поновите проверу после промена мреже, портала за пријаву, ажурирања прегледача и поновних повезивања на VPN. Забележите која компонента управља DNS-ом/ECH-ом како каснији администратори не би направили заобилазни пут.

## <span class="translation-source-anchor" id="mixnets"></span>Микснети

Микснети као што су Nym или Katzenpost користе пакете фиксне величине, кашњење, промену редоследа и покривни саобраћај да би се одупрли корелацији на основу временског распореда. Ове особине коштају времена и пропусног опсега, а независни докази о примени у великом обиму су ограничени. Тренутне потрошачке микснете посматрајте као **нове опције са великим кашњењем**, а не као брже или загарантоване замене за Tor/VPN.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="evaluation-workflow"></span>Поступак процене

1. Утврдите да ли постоје клијент који се редовно одржава и тачно одређена подржана апликација; не усмеравајте произвољан саобраћај прегледача или система кроз недокументовани прокси.
2. Прочитајте актуелни модел претњи, укључујући претпоставке о улазним чворовима, микс-чворовима, мрежном пролазу, одредишту и њиховом удруживању.
3. Инсталирајте из званичног потписаног извора у засебном тестном окружењу и користите само безопасно одредиште које поседујете.
4. Измерите кашњење испоруке, ограничења величине порука, поузданост, поновно слање и понашање система када мрежни пролаз није доступан.
5. Прегледајте локални саобраћај и одредиште које поседујете да бисте потврдили предвиђену путању и извор. Проверите да ли одговори користе исти модел приватности.
6. Тестирајте гашење и отказ: апликација не сме неприметно да пређе на директан приступ интернету.
7. Не искључујте покривни саобраћај, не скраћујте кашњења и не бирајте необичне фиксне путање само ради брзине; такве промене могу да пониште наведени модел анонимности.
8. Третирајте га као експеримент док конкретна примена, независна анализа и оперативна поузданост не задовоље захтеве сразмерне могућим последицама.

## <span class="translation-source-anchor" id="network-preflight-checklist"></span>Контролна листа за проверу мреже

- [ ] Овлашћење обухвата приступну мрежу, циљ, датуме и изворну инфраструктуру.
- [ ] Крајња тачка не садржи неповезане идентитете нити активне сесије синхронизације.
- [ ] IPv4, IPv6, DNS и понашање при поновном повезивању у складу су са планом.
- [ ] Контролисано убацивање DHCP рута и рута локалне подмреже не може да преусмери тестни саобраћај на физички интерфејс.
- [ ] Одредиште види само очекивани излазни саобраћај.
- [ ] Понашање при коришћењу портала за пријаву и приступне тачке тестирано је без осетљивог саобраћаја.
- [ ] Дељење и откривање у локалној мрежи, као и аутоматско повезивање на мреже, онемогућени су.
- [ ] Табела посматрача и преостали ризик од повезивања саобраћаја прихваћени су.
- [ ] Смернице добављача, рокови чувања података и контакт за хитне случајеве су ажурирани.

За релеје са подељеним знањем, оптерећења чије се руте намећу, прикључиве транспорте, лук услуге, I2P и удаљене прегледаче за једнократну употребу, наставите на [Напредне архитектуре мрежне приватности](advanced-network-privacy-architectures.md).



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [EFF — Избор VPN-а који вам одговара](https://ssd.eff.org/module/choosing-vpn-thats-right-you)
- [2] [UK NCSC — Смернице за безбедност уређаја: виртуелне приватне мреже](https://www.ncsc.gov.uk/collection/device-security-guidance/infrastructure/virtual-private-networks)
- [3] [Tor Project — Заштита приватности и анонимности коју пружа Tor](https://support.torproject.org/about-tor/introduction/protections/)
- [4] [Tor Specifications — Кратак увод у Tor](https://spec.torproject.org/intro/)
- [5] [Tor Project — Коришћење Tor-а са другим прегледачима](https://support.torproject.org/tor-browser/security/using-tor-with-other-browsers/)
- [6] [Tor Project — Додаци и проширења у Tor Browser-у](https://support.torproject.org/tor-browser/features/plugins/)
- [7] [Tor Project — Деблокирање Tor-а](https://support.torproject.org/tor-browser/circumvention/unblocking-tor/)
- [8] [Tor Project — Коришћење Tor Browser-а са VPN-ом](https://support.torproject.org/tor-browser/general/vpn-with-tor/)
- [9] [FTC Consumer Advice — Да ли су јавне Wi-Fi мреже безбедне?](https://consumer.ftc.gov/articles/are-public-wi-fi-networks-safe-what-you-need-know)
- [10] [Apple Platform Security — Приватност Wi-Fi мрежа на Apple уређајима](https://support.apple.com/guide/security/wi-fi-privacy-with-apple-devices-sec31e483abf/web)
- [11] [Android Open Source Project — Примена рандомизације MAC адресе](https://source.android.com/docs/core/connect/wifi-mac-randomization)
- [12] [UK NCSC — Начела за безбедне радне станице са привилегованим приступом](https://www.ncsc.gov.uk/files/ncsc-principles-for-secure-privileged-access-workstations--paws-.pdf)
- [13] [GSMA — Обавезна регистрација SIM картица: перспективе политика и регулативе](https://www.gsma.com/solutions-and-impact/connectivity-for-good/mobile-for-development/programme/digital-identity/mandatory-sim-registration-policy-and-regulatory-perspectives-in-the-absence-of-data-protection-laws/)
- [14] [RFC 8932 — Препоруке за операторе услуга DNS приватности](https://www.rfc-editor.org/rfc/rfc8932.html)
- [15] [RFC 9230 — Обливиус DNS преко HTTPS-а](https://www.rfc-editor.org/rfc/rfc9230.html)
- [16] [RFC 9849 — TLS: šifrovani Client Hello](https://www.rfc-editor.org/rfc/rfc9849.html)
- [17] [Katzenpost — model pretnji](https://katzenpost.network/docs/threat_model/)
- [18] [Xue i dr. — Zaobilaženje tunela: otkrivanje saobraćaja VPN klijenata zloupotrebom tabela rutiranja](https://www.usenix.org/system/files/usenixsecurity23-xue.pdf)
- [19] [Leviathan Security — TunnelVision: kako napadači mogu da razotkriju VPN-ove zasnovane na rutiranju i izazovu potpuno curenje VPN saobraćaja](https://www.leviathansecurity.com/blog/tunnelvision)
- [20] [Česta pitanja o Yggdrasilu: Da li je Yggdrasil anoniman?](https://yggdrasil-network.github.io/faq.html#is-yggdrasil-anonymous)
- [21] [README za Yggstack](https://github.com/yggdrasil-network/yggstack)
{{#include ../banners/hacktricks-training.md}}
