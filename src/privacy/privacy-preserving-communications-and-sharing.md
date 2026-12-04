# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>Komunikacija i deljenje uz zaštitu privatnosti

{{#include ../banners/hacktricks-training.md}}

End-to-end enkripcija štiti sadržaj. Ona ne skriva automatski nalog, broj telefona, mrežu kontakata, IP adresu, token za push obaveštenja, pregled obaveštenja, vreme slanja, metapodatke datoteke niti ponašanje primaoca. Izaberite alat na osnovu metapodataka koje uklanja i posmatrača koje uvodi.

Kada je reč o curenju metapodataka specifičnom za aplikacije za razmenu poruka, [vreme potvrde prijema](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md) obuhvata aktivnost klijenta i zaključivanje o lokaciji u aplikacijama WhatsApp, Signal i Threema, dok je [iscrpljivanje WhatsApp prekey paketa](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md) zaseban serverski oracle za dopunu koji ne zahteva isporučene poruke.

## <span class="translation-source-anchor" id="compare-communication-models"></span>Uporedite modele komunikacije

| Tool/model | Korisno svojstvo | Preostali posmatrači i ograničenja |
|---|---|---|
| Signal | Razvijena E2EE zaštita; korisnička imena omogućavaju započinjanje kontakta bez deljenja broja; sealed sender smanjuje količinu metapodataka dostupnih servisu | Za registraciju je potreban broj telefona; servis, pružalac push usluge, kontakti i krajnje tačke zadržavaju neke podatke |
| SimpleX | Nema globalnog korisničkog identifikatora; redovi čekanja po kontaktu; opcioni Tor transport | Vreme prenosa/prevoz, push servis, pozivnice i krajnje tačke; noviji/manji ekosistem |
| Briar | Direktna sinhronizacija; Tor kada je na mreži; Bluetooth/Wi-Fi kada je van mreže; nema centralnog skladišta poruka | Kontakti i krajnje tačke; lokalni posmatrači radio-saobraćaja; prvenstveno za Android; obe strane moraju biti dostupne ili koristiti Mailbox |
| OnionShare | Direktno deljenje datoteka, prijem datoteka, ćaskanje i sajt preko privremene onion usluge; bez pružaoca skladišnog prostora | Računar pošiljaoca je usluga; svako ko ima vezu može da pristupi; vreme i krajnje tačke ostaju vidljivi |
| šifrovana datoteka `age` | Jednostavno šifrovanje ključem primaoca, nezavisno od transporta | Transport vidi pošiljaoca, primaoca, vreme i veličinu; nazivi datoteka, metapodaci arhive i krajnje tačke ostaju vidljivi |
| Obična e-pošta + TLS | Šifrovanje kanala između servera | Оба провајдера е-поште обично могу да читају содержaj и чувају метаподатке о рутирању и налогу |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal: приватно повезивање без откривања броја

Корисничка имена у апликацији Signal омогућавају започињање ћаскања без откривања телефонског броја корисника новом контакту, али је за регистрацију и даље потребан број телефона.<sup>[[1]](#references)</sup> Sealed sender пружа додатну заштиту метаподатака, али не штити од свих облика корелације IP адреса и времена комуникације.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>Tok rada

1. Инсталирајте Signal из званичне продавнице апликација/сајта пројекта и прво ажурирајте оперативни систем.
2. Региструјте се бројем који имате законско право да користите. Не користите изнајмљене СМС активације, број друге особе нити налог код провајдера прибављен лажним идентитетом.
3. У одељку **Подешавања → Приватност → Број телефона** подесите ко може да види број и ко може да пронађе налог помоћу броја, у складу са моделом претњи.
4. Направите корисничко име за проналажење нових контаката. Поделите тачну везу/QR код преко већ потврђеног канала; корисничка имена се могу мењати и нису исто што и име профила.
5. Искључите отпремање контаката/дозволе ако вам погодност не вреди повезивања података, а контакте додајте ручно тамо где платформа то подржава.
6. Отворите детаље контакта и упоредите безбедносни број/QR код преко другог канала или уживо, пре размене осетљивог садржаја.
7. Проверите повезане уређаје, закључавање регистрације/PIN, прегледе обавештења, безбедност екрана, прослеђивање позива, подразумевана подешавања за поруке које нестају и понашање резервних копија.
8. Пошаљите пробну поруку која не садржи осетљиве податке и упутите позив. Проверите трагове на закључаном екрану, рачунару, носивим уређајима и у обавештењима у облаку на обе стране.
9. Третирајте промењен безбедносни број или неочекивано повезан уређај као повод за истрагу, а не као обавештење које треба аутоматски одбацити.

Не повезујте псеудонимну фотографију профила, биографију, чланство у групи или распоред са контекстом апликације Signal који открива ваш идентитет.

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX: везе по контакту без глобалног идентификатора

SimpleX усмерава поруке кроз једносмерне редове и не додељује кориснички идентификатор који важи на целој мрежи. Ипак, његова политика описује сесије преноса, привремене податке на серверу, компромисе у вези са пусх обавештењима и одговорност крајњег уређаја.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>Tok rada

1. Преузмите ажурирану верзију клијента са званичне продавнице/сајта пројекта и проверите издавача. Користите засебан профил оперативног система/апликације када је важно да се идентитети не мешају.
2. Направите **локални** профил са именом и сликом за приказ који одговарају конкретном контексту. Ако избришете апликацију без резервне копије, можете изгубити профил и везе.
3. При првом покретању пажљиво изаберите начин обавештавања. Тренутна мобилна пусх обавештења могу да открију додатне метаподатке инфраструктури компанија Apple/Google.
4. Направите једнократну позивну везу за један контакт. Пошаљите је преко потврђеног канала; свако ко добије важећу позивницу може покушати да је искористи.
5. Након повезивања отворите детаље контакта и упоредите безбедносни код уживо или преко независног, провереног канала.<sup>[[4]](#references)</sup>
6. Користите инкогнито профил за сваку групу, ако је то подржано, уместо да исти профил користите у различитим, неповезаним групама.
7. Подесите Tor транспорт који клијент подржава ако не желите да локална мрежа/сервер виде директну IP адресу. Потврдите везу након промене; не намећите системски прокси који није подржан.
8. Pregledajte potvrde o isporuci, preglede linkova, pozive, automatska preuzimanja i izvoz/pravljenje rezervne kopije baze podataka. Svaka od ovih radnji menja metapodatke ili izloženost krajnje tačke.
9. Testirajte oporavak na rezervnom, izolovanom uređaju, bez pokretanja dupliranog aktivnog stanja profila; projekat upozorava da istovremeno pokretanje kopija može da poremeti razgovore.

Odsustvo globalnog identifikatora ne sprečava kontakt da identifikuje korisnika na osnovu sadržaja, ponovne upotrebe profila, isporuke pozivnice, vremena ili društvenog grafa.

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar: direktna komunikacija otporna na prekide

Briar se sinhronizuje direktno između uređaja — preko Tora kada je veza dostupna, a preko Bluetootha/Wi-Fi-ja tokom lokalnih prekida. Zvanični model pretnji pretpostavlja samo ograničeno protivničko nadgledanje radio-veza kratkog dometa, pa bežična lokalna veza nije nevidljiva.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>Tok rada

1. Instalirajte Briar iz zvaničnog izvora distribucije i proverite poreklo paketa. Koristite podržani Android uređaj sa najnovijim bezbednosnim ažuriranjima.
2. Kreirajte lokalni nalog sa jedinstvenim nadimkom prikladnim za dati kontekst i jakom lozinkom. Lozinku nije moguće resetovati; proverite da li možete da povratite tajnu za otključavanje.
3. Dodajte kontakte uživo, skeniranjem QR kodova jedni drugima kada je to moguće. Time potvrđujete identitet kontakta i izbegavate slanje linka kanalom koji bi mogao da se poveže s vama.
4. U podešavanjima povezivanja uključite samo potrebne načine prenosa: Tor/internet, Wi-Fi i/ili Bluetooth. Isključite lokalne radio-veze kada nisu potrebne.
5. Za asinhronu isporuku razmotrite Briar Mailbox na zasebnom uređaju koji je stalno priključen na napajanje; evidentirajte ga i fizički zaštitite kao server za poruke.
6. Pošaljite bezazlenu probnu poruku dok je internet dostupan, a zatim testirajte planirani način rada tokom prekida, uz isključen internet, na lokaciji za koju imate odobrenje.
7. Pregledajte Android rezervne kopije, preglede obaveštenja, snimke ekrana i izvezeni sadržaj. Lokalna šifrovana memorija je izložena kada je krajnja tačka otključana ili kompromitovana.
8. Uklonite izgubljene kontakte/uređaje i napustite ceo kontekst ako je fizički pristup uređaju ili lozinka naloga kompromitovana.

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare: direktan, privremen prenos

OnionShare pokreće onion servis na računaru pošiljaoca/primaoca; datoteke se ne otpremaju kod pružaoca usluge skladištenja, a saobraćaj je šifrovan od kraja do kraja unutar Tora.<sup>[[6]](#references)</sup> Potpunu onion URL adresu, koja omogućava pristup, morate zaštititi.

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>Radni tok za deljenje datoteka u grafičkom interfejsu

1. Instalirajte OnionShare iz njegovog zvaničnog, potpisanog paketa za distribuciju, a Tor Browser na strani primaoca.
2. Smestite **očišćene kopije** datoteka u namenski direktorijum za pripremu. Nemojte usmeravati OnionShare na lični početni direktorijum.
3. Otvorite **Deljenje datoteka**, dodajte samo pripremljene datoteke, ostavite uključenu zaštitu privatnim ključem/pristupom i za jednog primaoca ostavite uključenu opciju **Zaustavi deljenje nakon slanja datoteka** .
4. Pokrenite deljenje i pošaljite potpunu onion URL adresu preko već autentifikovanog E2EE kanala. Nemojte je lepiti u imejlove, sisteme za praćenje problema ili javna ćaskanja.
5. Primalac otvara URL adresu u Tor Browseru, proverava sa pošiljaocem da li su nazivi datoteka i veličine očekivani, pa preuzima datoteke.
6. Radi provere integriteta uporedite SHA-256 sažetak koji je prethodno dogovoren ili dostavljen zasebnim kanalom, ako je sama datoteka granica bezbednosti.
7. Potvrdite da je OnionShare prestao sa radom nakon preuzimanja; u suprotnom ga ručno zaustavite i zatvorite aplikaciju.
8. Izbrišite privremenu kopiju u skladu sa pravilima zadržavanja i pregledajte podešavanja OnionShare istorije/evidencije da biste proverili da li se nenamerno otkrivaju nazivi datoteka.

### <span class="translation-source-anchor" id="cli-workflow"></span>CLI tok rada

Zvanični CLI prihvata datoteke kao pozicione argumente i zaustavlja se nakon podrazumevanog jednog dovršenog deljenja. Na računaru sa instaliranim zvaničnim CLI-jem/Tor-om:

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

Bezbedno dostavite dobijenu punu URL adresu. Nemojte dodavati `--public`, `--no-autostop-sharing`, opširno evidentiranje naziva datoteka niti trajno čuvanje, osim ako model pretnji izričito ne zahteva izlaganje koje bi time nastalo.<sup>[[7]](#references)</sup>

Primljene dokumente smatrajte zlonamernim. Otvarajte ih u privremenoj virtuelnoj mašini/renderer-u u stilu Dangerzone-a, a ne na računaru povezanom s vašim identitetom.

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>Nezavisno šifrujte datoteku pomoću `age`

Šifrovanje nezavisno od načina prenosa korisno je kada provajder skladištenja/e-pošte može da vidi objekat. Ono ne skriva pošiljaoca, primaoca, veličinu, vreme ni naziv datoteke, osim ako se oni zasebno ne zaštite.

### <span class="translation-source-anchor" id="recipient-setup"></span>Podešavanje primaoca

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

Potvrdite javni niz primaoca putem drugog kanala. Zatim pošiljalac pokreće:

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

Primalac dešifruje datoteku na novu putanju:

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

Zvanični CLI upozorava da `-o` zamenjuje postojeću izlaznu datoteku, zato koristite nov direktorijum i proverite sažetak/kontent pre nego što je premestite.<sup>[[8]](#references)</sup> Nikada ne šaljite datoteku identiteta zajedno sa šifratom.

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>Ponovljiv tok rada za sanitizaciju datoteka

Uklanjanje metapodataka zavisi od formata. Sačuvajte šifrovani original ako su važni autentičnost, forenzika ili lanac čuvanja; radite na kopiji.

### <span class="translation-source-anchor" id="jpeg-example"></span>Primer za JPEG

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

Ovo je u skladu sa bezbednijim JPEG smernicama za ExifTool: nasumično uklanjanje svih oznaka može ukloniti i informacije o boji.<sup>[[9]](#references)</sup> Zatim vizuelno pregledajte piksele tražeći lica, odraze, ekrane, orijentire i jedinstvene obrasce oštećenja/šuma.

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Tok rada za Office/PDF

1. Čuvajte verziju za uređivanje šifrovanu i van mreže u kontekstu objavljivanja.
2. U aplikaciji za izradu uklonite komentare, praćene izmene, skrivene slajdove/radne listove, ugrađene datoteke, lične predloške i svojstva dokumenta.
3. Izvezite novi PDF iz namenski pripremljenog čistog profila; nemojte ga „štampati“ na štampaču u oblaku.
4. Pregledajte ga pomoću alata koji poznaju format i privremenog vizuelnog renderera:

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. Pretražite prikazani izlaz u potrazi za imenima, putanjama, adresama e-pošte i tekstom revizija. Rasterizacija može ukloniti aktivne strukture, ali narušava pristupačnost/pretraživanje i ne uklanja vidljivi sadržaj ni stil pisanja.
6. Izračunajte heš konačnog artefakta i prenesite **samo** tu kopiju kroz odeljak za objavljivanje.

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass: anonimno ovlašćivanje za dizajnere usluga

Privacy Pass razdvaja **izdavanje** tokena od njegovog **iskorišćavanja**. Poreklo može saznati da klijent poseduje token koji je odobrio izdavalac, a da pritom ne sazna za konkretnu interakciju klijenta prilikom izdavanja. Ponovna upotreba tokena, jedinstveni metapodaci, vreme ili dosluh mogu ponovo uspostaviti mogućnost povezivanja.<sup>[[10]](#references)</sup>

Obrazac za bezbednu primenu:

1. Definišite tvrdnju koju token dokazuje (na primer, ispunjavanje uslova za ograničenje stope zahteva), a ne skriveni globalni identitet.
2. Koristite standardizovanu arhitekturu i protokole za izdavanje; nemojte sami implementirati kriptografiju slepog potpisa.
3. Razdvojite administraciju izdavaoca/atestatora i izvora kada to zahteva željeno svojstvo.
4. Svedite javne/privatne metapodatke tokena na minimum i obezbedite dovoljno velike skupove anonimnosti.
5. Ako je podržano, izdajte tokene u serijama pre korišćenja, kako vreme izdavanja ne bi moglo jednostavno da se poveže s vremenom iskorišćavanja.
6. Iskoristite svaki token samo jednom, proverite izazov vezan za izvor i izbrišite stanje isteklih tokena.
7. Pazite da kolačići, beleženje IP adresa i nalozi u aplikaciji ne ponište neprimetno svojstvo privatnosti tokena.
8. Proverite da li se zapisnici izdavaoca i izvora mogu povezati u kontrolisanom događaju izdavanja i iskorišćavanja pomoću vremena, metapodataka ili jedinstvenih grešaka.

Privacy Pass je funkcija aplikacije, a ne nešto što korisnik može naknadno da doda proizvoljnom nalogu.

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>Kontrolna lista za proveru komunikacija

- [ ] Kontakt/pozivnica/ključ nezavisno su provereni.
- [ ] Poznato je kakva je izloženost broja telefona, korisničkog imena, profila, grupe i otpremanja kontakata.
- [ ] Navedeni su posmatrači direktne IP adrese, releja, Tor-a, provajdera push obaveštenja i lokalne radio-veze.
- [ ] Testirani su pregledi obaveštenja, nosivi uređaji, povezani računari i rezervne kopije.
- [ ] Datoteke su očišćene od metapodataka, po potrebi šifrovane i otvorene u privremenom okruženju.
- [ ] Oporavak funkcioniše bez povezivanja nepovezanih identiteta.
- [ ] Za zapisnike, istoriju i privremene usluge za deljenje utvrđeno je pravilo isključivanja/čuvanja.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Signal — privatnost broja telefona i korisnička imena](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — zapečaćeni pošiljalac](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — politika privatnosti i uslovi korišćenja](https://simplex.chat/privacy/) i [dizajn protokola](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — vodič za privatnost i bezbednost](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — kako funkcioniše](https://briarproject.org/how-it-works/) i [brzi početak](https://briarproject.org/quick-start/)
- [6] [OnionShare — bezbednosni dizajn](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — напредна употреба и CLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — званични CLI и упутство за употребу](https://github.com/FiloSottile/age)
- [9] [Честа питања о ExifTool-у — безбедно уклањање метаподатака](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — архитектура Privacy Pass-а](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — HTTP аутентификација](https://www.rfc-editor.org/rfc/rfc9577.html), и [RFC 9578 — протоколи за издавање](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
