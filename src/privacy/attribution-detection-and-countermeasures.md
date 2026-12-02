# <span class="translation-source-anchor" id="attribution-detection-and-countermeasures"></span>Pripisivanje, detekcija i protivmere

{{#include ../banners/hacktricks-training.md}}

Infrastruktura za izbegavanje pripisivanja osmišljena je tako da se pojedinačni indikatori mogu lako zameniti. Odbrana treba da sačuva sirove dokaze, modeluje odnose i traži ponašanje koje opstaje i nakon promene IP adrese, domena ili identiteta.

## <span class="translation-source-anchor" id="evidence-hierarchy"></span>Hijerarhija dokaza

| Dokaz | Koristan za | Glavna ograda |
|---|---|---|
| Izvorna IP adresa/ASN/geolokacija | lociranje vidljivog izlaza i provajdera | izlaz može biti relej, NAT ili žrtva; geolokacija je približna |
| Pasivni DNS/registracija | istoriju infrastrukture i zajednički hosting | privatnost/redigovanje podataka i zajednički hosting stvaraju praznine |
| Otisak sertifikata/TLS/HTTP | grupisanje ponovljenih implementacija | uobičajeni softver i oponašanje stvaraju lažno pozitivne rezultate |
| Vremenski obrasci i obim protoka podataka | povezivanje faza releja i ponavljajućih signala | CDN/NAT i ograničena vidljivost umanjuju pouzdanost |
| Proces/identitet krajnje tačke | objašnjenje razloga uspostavljanja veze | nije dostupan na mrežnim uređajima/IoT uređajima; napadač može koristiti izvorne alate |
| Revizijski zapisi oblaka/CDN-a/API-ja | identifikovanje zakupca i kontrole nad infrastrukturom | periodi čuvanja podataka i pristup provajdera/zakonski pristup se razlikuju |
| Plaćanje/nalog/uređaj | povezivanje nabavke s osobom/subjektom | treba uzeti u obzir imenovane posrednike, kompromitovanje i zajedničke uređaje |
| Zaplenjeni implant/konfiguracija | otkrivanje ključeva, ravnopravnih čvorova, kontrolera i veza između izrada | važni su integritet prikupljanja i trenutak zaplene |
| Ljudski/fizički dokazi | povezivanje digitalnog događaja s mestom/operaterom | invazivni su, zavise od jurisdikcije i zahtevaju strogo rukovanje |

Nijedan red ne bi trebalo da bude osnova za pripisivanje državnom akteru s visokim stepenom pouzdanosti. Koristite konkurentske hipoteze i navedite koje bi zapažanje opovrglo svaku od njih.

## <span class="translation-source-anchor" id="minimum-telemetry"></span>Minimalna telemetrija

1. **DNS:** klijent, upit, tip, odgovori, TTL, kod odgovora, rezolver i vremenska oznaka.
2. **Mrežni protok:** izvor/odredište/port, početak/kraj, paketi/bajtovi, TCP zastavice i lokacija senzora.
3. **TLS/HTTP:** SNI kada je vidljiv, sertifikat, dogovoreni protokol, otisak klijenta/servera, metod, autoritet/kategorija putanje, status i broj bajtova. Zaštitite pune URL-ove koji sadrže osetljive podatke.
4. **Identitet:** rezultat autentifikacije, faktor/sertifikat/uređaj, izvor, aplikacija, ID sesije i procena rizika.
5. **Krajnja tačka:** proces koji je pokrenuo vezu, nadređeni proces, korisnik, potpis/sažetak binarne datoteke i odredište.
6. **Mrežni uređaj/granični uređaj:** razlika u konfiguraciji, prijava administratora, integritet procesa/datoteke/firmvera, interfejs i zapisi protoka.
7. **Oblak/SaaS/CDN:** akter, zakupac/projekat, radnja API-ja, izvor, objekat/resurs, token i rezultat.
8. **Bežična mreža/NAC:** stanica, oznaka nasumične MAC adrese, AP, jačina signala, EAP identitet/sertifikat, dodeljeni VLAN/IP i stanje bezbednosne usklađenosti.

Sinhronizujte satove, zadržite izvorne vremenske zone, dokumentujte granice NAT-a/proxy-ja i čuvajte dovoljno dugu istoriju da nadživi 31-dnevni ORB čvor.

## <span class="translation-source-anchor" id="izgradnja-attribution-graph-a"></span><span class="translation-source-anchor" id="build-an-attribution-graph"></span>Izrada grafa pripisivanja

Predstavite zapažanja kao tipizovane čvorove i ivice:

```text
[persona]--created-->[cloud account]--deployed-->[VPS]
    |                       |                     |
 recovery               login-from             TLS fingerprint
    |                       |                     |
[email]                [access relay]-------->[redirector]--seen-by-->[target]
```

Korisni čvorovi obuhvataju IP adresu, prefiks, ASN, domen, DNS nalog, sertifikat/ključ, otisak sličan JA3/JA4, HTTP gramatiku, hash datoteke/konfiguracije, cloud tenant, API token, imejl, personu, sredstvo plaćanja i fizički uređaj. Svaka veza mora da sadrži `first_seen`, `last_seen`, senzor/izvor, nivo pouzdanosti i oznaku da li je opažena ili izvedena.

Sama gustina grafa može da zavara: CDN ili sertifikacioni autoritet povezuje mnoge nepovezane aktere. Veću težinu dajte retkim odnosima pod kontrolom operatera — istom API nalogu, SSH ključu, listi dozvoljenih izvornih adresa, jedinstvenom telu odgovora ili kontrolnom protokolu — nego uobičajenom hostingu.

## <span class="translation-source-anchor" id="lov-na-orb-i-kompromitovane-rutere"></span><span class="translation-source-anchor" id="orb-and-compromised-router-hunting"></span>Potraga za ORB-ovima i kompromitovanim ruterima

### <span class="translation-source-anchor" id="na-osnovu-uočene-izlazne-tačke"></span><span class="translation-source-anchor" id="from-an-observed-exit"></span>Polazeći od opaženog izlaznog čvora

1. Utvrdite da li adresa pripada hostingu, rezidencijalnoj, mobilnoj, obrazovnoj ili poslovnoj mreži; nemojte odbacivati rezidencijalne izvore.
2. Za ograničeni vremenski period prikupite istorijske DNS podatke, informacije o uslugama/sertifikatima, otvorenim portovima i opaženom ponašanju pri skeniranju/eksploataciji.
3. Potražite čvorove koji dele retke otiske usluga, odredišta kontrolera, materijal sertifikata ili vreme rotacije.
4. Klasifikujte verovatne uloge: pristup, prolaz, izlaz/priprema ili administracija.
5. Proverite da li je isti skup koristilo više nepovezanih klastera upada; višestruki zakup slabi direktno pripisivanje akteru, ali jača hipotezu o ORB-u.
6. Pratite nove čvorove koji odgovaraju profilu uloge nakon što stare IP adrese nestanu.

### <span class="translation-source-anchor" id="kod-vlasnika-mreže"></span><span class="translation-source-anchor" id="at-the-network-owner"></span>Na strani vlasnika mreže

- Uključite upozorenja za novo upravljanje izloženim internetu i podrazumevanu/zastarelu autentifikaciju.
- Šaljite promene konfiguracije rutera/zaštitnog zida/VPN-a i autentifikaciju administratora van uređaja.
- Utvrdite osnovni obrazac odlaznih veza sa infrastrukture koja inače pokreće malo sesija.
- Otkrivajte nove procese proksija/osluškivanja, tunele, zakazane zadatke, promene firmvera i neočekivani DNS saobraćaj.
- Zamenite uređaje kojima je istekao životni vek; ponovno pokretanje kojim se uklanja zlonamerni softver iz volatilne memorije ne otklanja izloženost.
- Ograničite upravljanje na autentifikovanu administrativnu ravan i poznate izvore.

Mandiant preporučuje praćenje ORB infrastrukture kao promenljivog entiteta, jer blokiranje kratkotrajnih IP adresa ne obuhvata topologiju i životni ciklus.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fast-flux-i-dynamic-dns-analitika"></span><span class="translation-source-anchor" id="fast-flux-and-dynamic-dns-analytics"></span>Analitika brzog menjanja IP adresa i dinamičkog DNS-a

Grupišite podatke prema registrovanom domenu i kliznom vremenskom prozoru. Praktičan rezultat bodovanja može da objedini:

```text
score =
  2 * low_median_ttl
  + 2 * unique_answer_count
  + 2 * unique_asn_count
  + geographic_dispersion
  + nxdomain_or_answer_churn
  + first_seen_recently
  + suspicious_process_or_follow_on
```

Istražujte domene na osnovu više nezavisnih karakteristika, a ne jednog praga. Uporedite ih sa modelom dozvoljenih vrednosti za CDN/anti-DDoS i proverite rotaciju autoritativnih servera imena da biste razlikovali single flux od double flux-a. Za DGA, dodajte nalete NXDOMAIN odgovora po klijentu, raspodelu dužine/nizova znakova, sinhronizovane upite sa više hostova i proces koji ih generiše. MITRE-ove aktuelne smernice takođe naglašavaju česte promene, nizak TTL i korelaciju procesa i mreže.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="detekcija-domain-fronting-a"></span><span class="translation-source-anchor" id="domain-fronting-detection"></span>Otkrivanje domain fronting-a

Tamo gde preduzetnička krajnja tačka ili ovlašćena tačka inspekcije raspolaže obema identifikacijama, uporedite:

```text
TLS SNI / ECH state
HTTP/1 Host or HTTP/2 :authority
certificate SAN and CDN tenant/origin
initiating process and expected service
```

Povećajte pouzdanost kada SNI i authority pripadaju nepovezanim zakupcima, proces nije odobreni klijent, sesija je periodična/dugotrajna, a unutrašnje odredište je retko. Prazan SNI je podatak koji treba zabeležiti, a ne nešto što je automatski zlonamerno. ECH može sakriti SNI na mreži, pa dnevnici krajnje tačke, DNS-a i provajdera/CDN-a postaju važniji. MITRE dokumentuje i varijante sa nepodudarnim i praznim SNI-jem.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="detekcija-sekvence-dead-drop-resolvera"></span><span class="translation-source-anchor" id="dead-drop-resolver-sequence-detection"></span>Otkrivanje sekvence razrešavanja preko mrtvog sandučeta

Ponašanje sa visokim signalom je sekvenca, a ne blokirani domen:

```text
unusual process
  -> reads one stable public object/profile/post
  -> receives small encoded-looking content
  -> decodes/parses it
  -> contacts a new domain or address within a short interval
```

Pretražite celu flotu u potrazi za identičnim putanjama objekata, heševima odgovora, identifikatorima API-ja i odredištima do kojih vode naredni koraci. Sačuvajte preuzeti sadržaj jer ga akter može izmeniti ili izbrisati. Ograničite nepotrebne API-je servisa i zahtevajte da odobrene aplikacije koriste enterprise proxy-je, ali uzmite u obzir razvojne alate i automatizaciju. MITRE navodi GitHub, forume, dokumente i društvene/mrežne servise u stvarnim procedurama.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="grupisanje-redirector-a-i-ponovljivih-deployment-a"></span><span class="translation-source-anchor" id="redirector-and-reusable-deployment-clustering"></span>Grupisanje redirektora i ponovnih implementacija

Čak i kada se domeni i adrese menjaju, operateri često ponovo implementiraju istu automatizaciju. Grupisanje zasnivajte na kombinacijama sledećeg:

- polja sertifikata/ponovna upotreba ključa i vreme izdavanja;
- verzija TLS-a/redosled šifri i ekstenzija i ponašanje servera;
- identični HTTP status, redosled zaglavlja, ponašanje keša, ikona/telo i stranica sa greškom;
- neuobičajeni parovi portova i lanci preusmeravanja;
- obrazac DNS provajdera/imenski serveri i raspored TTL-a;
- vreme implementacije, vreme neprekidnog rada i period održavanja;
- izloženost izvornog servera pozadi ili identične liste dozvoljenih stavki.

Jedna generička Nginx stranica slab je dokaz. Nekoliko retkih, nezavisnih podudaranja uz vremenski kontinuitet može da opravda hipotezu o klasteru infrastrukture.

## <span class="translation-source-anchor" id="detekcija-residential-proxy-ja-i-nemogućih-sesija"></span><span class="translation-source-anchor" id="residential-proxy-and-impossible-session-detection"></span>Otkrivanje rezidencijalnih proksija i nemogućih sesija

Održavajte identitet sesije iznad IP sloja. Označite kombinacije kao što su:

- zemlja/ASN identifikovanog otiska prsta sesije/uređaja menja se brže nego što je to moguće pri putovanju;
- potrošačka IP adresa menja se pri svakom zahtevu, dok kolačići i identitet TLS-a/pregledača ostaju isti;
- latencija/vremenska zona/jezik navodnog lokalnog uređaja nisu u skladu sa izlaznom tačkom;
- adresa se smenjuje između nepovezanih populacija naloga ili pokazuje ponašanje backconnect proksija;
- privilegovana sesija se pojavljuje preko rezidencijalne veze bez sertifikata uređaja organizacije.

Carrier NAT, alati za pristupačnost, korporativni VPN-ovi i putovanja stvaraju bezazlene anomalije. Zahtevajte dodatnu proveru identiteta ili istragu, umesto nepovratnog blokiranja samo na osnovu oznaka „rezidencijalni proksi“.

## <span class="translation-source-anchor" id="detekcija-wireless-i-prikrivenih-uređaja"></span><span class="translation-source-anchor" id="wireless-and-covert-device-detection"></span>Otkrivanje bežičnih i skrivenih uređaja

Povežite RADIUS/NAC sa AP-ovima i fizičkim kontekstom:

1. pronađite prvi put viđene kombinacije nalog–uređaj–AP;
2. identifikujte akreditive korišćene bez upravljanog EAP sertifikata/provere stanja uređaja;
3. uporedite istovremene sesije sa prisustvom na osnovu značke i u zgradi;
4. proverite neuobičajeno slab/ivični signal i kretanje između AP-ova;
5. pretražite obližnje upravljane krajnje uređaje u potrazi za bežičnim skeniranjem, novoomogućenim mostom/interfejsom za NAT, virtuelnim adapterima ili tunelima;
6. popišite novu aktivnost switchporta, DHCP-a, USB mreže i PoE-a;
7. sprovedite odobreni RF/fizički pregled kada dokazi to opravdavaju.

Time se otkriva i putanja nalik APT28 preko najbližeg suseda i uređaj ostavljen tokom vežbe. MAC randomizaciju ne treba tretirati kao identitet niti kao dokaz krivice.

## <span class="translation-source-anchor" id="detekcija-financial-attribution"></span><span class="translation-source-anchor" id="financial-attribution-detection"></span>Otkrivanje finansijskog pripisivanja

- Sačuvajte tačne identifikatore lanca, tokena, adrese, transakcije i bloka.
- Pratite vrednost kroz kusur, lance ljuštenja, grananje/objedinjavanje, miksere, mostove i depozite kod servisa, uz označavanje heuristika.
- Povežite vreme, iznos umanjen za naknade, događaj ugovora, likvidnost i povlačenje na odredišnom lancu.
- Pribavite ili sačuvajte zakonito prikupljene evidencije berzi, mostova, trgovaca, naloga, uređaja i isporuke.
- Proveravajte aktuelne sankcionisane subjekte/adrese i izvedene entitete u okviru važećeg programa; nemojte se oslanjati na zastarelu statičku listu.
- Tretirajte korišćenje protokola za privatnost kao unos u procenu konteksta rizika, a ne kao dokaz protivpravnog postupanja.

Crvene zastavice FATF-a izričito zavise od konteksta: neuobičajen obrazac, iznos/učestalost, geografija, izvor sredstava i servisi koji poboljšavaju anonimnost postaju značajni kada se posmatraju zajedno.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="obmana-i-canary-mehanizmi"></span><span class="translation-source-anchor" id="deception-and-canaries"></span>Obmana i kanarinci

Branioci mogu da kreiraju signale visoke pouzdanosti, a da ne pokušavaju da deanonomizuju obične korisnike:

- jedinstveni akreditivi ili dokumenti koji nikada ne bi smeli da napuste jedan sistem;
- lažne administrativne krajnje tačke i mamci za deljenje;
- instrumentirani DNS nazivi ugrađeni isključivo u kontrolisane artefakte;
- kanarinski ključevi za oblak bez legitimne upotrebe;
- lažni Wi-Fi identitet koji nijedan upravljani uređaj nema.

Pažljivo ograničite i upravljajte obmanom. Kanarinac treba da otkrije zloupotrebu sopstvenog sredstva branioca, a ne da prikuplja nepovezan saobraćaj trećih strana.

## <span class="translation-source-anchor" id="prioriteti-countermeasure-a"></span><span class="translation-source-anchor" id="countermeasure-priorities"></span>Prioriteti protivmera

1. Uklonite rutere, VPN-ove i uređaje okrenute ka internetu koji više nisu podržani.
2. Zahtevajte MFA otpornu na fišing i sertifikate vezane za uređaj, uključujući pristup internoj mreži/bežičnoj mreži.
3. Centralizujte dovoljno nepromenljive evidencije identiteta, krajnjih uređaja, DNS-a, tokova, proksija, oblaka i mrežnih uređaja.
4. Ograničite upravljanje i izlazni saobraćaj; popišite svaki servis dostupan spolja.
5. Nadgledajte DNS, transparentnost sertifikata i konfiguraciju oblaka radi otkrivanja neovlašćenih sredstava.
6. Obezbedite uvid u SaaS na nivou procesa–mreže i objekata.
7. Uvežbavajte istrage preko više slojeva i koordinaciju sa susednim provajderima.
8. Pratite klastere infrastrukture i ponašanja, a ne samo liste blokiranih IP adresa.

## <span class="translation-source-anchor" id="analitička-disciplina"></span><span class="translation-source-anchor" id="analytical-discipline"></span>Analitička doslednost

Koristite izraze koji ukazuju na nivo pouzdanosti:

- **Uočeno:** zapis senzora/provajdera neposredno pokazuje vezu.
- **Snažno potkrepljeno:** više nezavisnih opažanja ukazuje na to više nego na alternativna objašnjenja.
- **Procena:** zaključivanje zasnovano na navedenim pretpostavkama i dokazima.
- **Nepoznato:** nedostatak uvida onemogućava donošenje zaključka.

Uvek zadržite najmanje dve hipoteze: infrastruktura kojom upravlja akter nasuprot kompromitovanom/deljenom posredniku; jedan akter nasuprot usluzi sa više korisnika; namerno izbegavanje nasuprot legitimnom ponašanju u vezi sa privatnošću/CDN-om. Sposobnost da se objasni neizvesnost deo je ispravnog otkrivanja.

## <span class="translation-source-anchor" id="литература"></span><span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Google Cloud/Mandiant — Špijunski akteri povezani s Kinom koriste ORB mreže](https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-espionage-orb-networks)
- [2] [MITRE ATT&CK — Brzo promenljivi DNS (T1568.001)](https://attack.mitre.org/techniques/T1568/001/)
- [3] [MITRE ATT&CK — Prikrivanje domena (T1090.004)](https://attack.mitre.org/techniques/T1090/004/)
- [4] [MITRE ATT&CK — Rezolver za mrtvu tačku (T1102.001)](https://attack.mitre.org/techniques/T1102/001/)
- [5] [FATF — Pokazatelji crvenih zastavica za virtuelnu imovinu](https://www.fatf-gafi.org/en/publications/Methodsandtrends/Virtual-assets-red-flag-indicators.html)
- [6] [CISA AA24-038A — Akteri iz NRK-a kompromituju sisteme i održavaju trajni pristup](https://www.cisa.gov/sites/default/files/2024-03/aa24-038a_csa_prc_state_sponsored_actors_compromise_us_critical_infrastructure_3.pdf)
- [7] [NSA — Smernice za poboljšanu vidljivost i ojačavanje infrastrukture za komunikacije](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/3982793/guidance-urges-visibility-and-device-hardening-against-prc-affiliated-threat-ac/)
{{#include ../banners/hacktricks-training.md}}
