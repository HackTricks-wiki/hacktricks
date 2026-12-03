# Cheat Engine

{{#include ../../banners/hacktricks-training.md}}

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) је користан програм за проналажење места у меморији игре која је покренута на којима се чувају важне вредности и њихову измену.\
Када га преузмете и покренете, пред вама ће се појавити **приказ** **упутства** за коришћење алатке. Ако желите да научите како се користи ова алатка, топло се препоручује да прођете кроз упутство.

## <span class="translation-source-anchor" id="what-are-you-searching"></span>Шта тражите?

![Cheat Engine — Шта тражите?: Шта тражите?](<../../images/image (762).png>)

Ова алатка је веома корисна за проналажење **места на коме се нека вредност** (обично број) **чува у меморији** програма.\
**Бројеви се обично** чувају у облику **4 бајта** , али их можете пронаћи и у форматима **double** или **float** , или можете тражити нешто што **није број**. Зато морате да изаберете **шта** желите да **тражите**:

![Cheat Engine — Шта тражите?: Бројеви се обично чувају у облику 4 бајта, али их можете пронаћи и у форматима double или float, или можете тражити нешто...](<../../images/image (324).png>)

Такође можете да изаберете **различите** врсте **претраге**:

![Cheat Engine — Шта тражите?: Такође можете да изаберете различите врсте претраге](<../../images/image (311).png>)

Такође можете да означите поље да бисте **зауставили игру током скенирања меморије**:

![Cheat Engine — Шта тражите?: Такође можете да означите поље да бисте зауставили игру током скенирања меморије](<../../images/image (1052).png>)

### <span class="translation-source-anchor" id="hotkeys"></span>Пречице на тастатури

У одељку _**Edit --> Settings --> Hotkeys**_ можете да подесите различите **пречице на тастатури** за различите намене, као што је **заустављање** **игре** (што је веома корисно ако у неком тренутку желите да скенирате меморију). Доступне су и друге опције:

![Шта тражите? — Пречице на тастатури: У одељку Edit -- Settings -- Hotkeys можете да подесите различите пречице на тастатури за различите намене, као што је заустављање игре (што је веома корисно ако у неком тренутку...](<../../images/image (864).png>)

## <span class="translation-source-anchor" id="modifying-the-value"></span>Измена вредности

Када **пронађете** где се налази **вредност** коју **тражите** (више о томе у наредним корацима), можете да је **измените** тако што ћете двапут да кликнете на њу, а затим двапут да кликнете на њену вредност:

![Пречице на тастатури — Измена вредности: Када пронађете где се налази вредност коју тражите (више о томе у наредним корацима), можете да је измените тако што ћете двапут да кликнете на њу, а затим двапут да кликнете...](<../../images/image (563).png>)

На крају, **означите поље** да би се измена применила у меморији:

![Пречице на тастатури — Измена вредности: На крају, означите поље да би се измена применила у меморији](<../../images/image (385).png>)

**Промена** у **меморији** биће одмах **примењена** (имајте на уму да се вредност **неће ажурирати у игри** све док је игра поново не употреби).

## <span class="translation-source-anchor" id="searching-the-value"></span>Претрага вредности

Dakle, pretpostavimo da postoji važna vrednost (kao što je život vašeg lika) koju želite da povećate i tražite tu vrednost u memoriji)

### <span class="translation-source-anchor" id="through-a-known-change"></span>Kroz poznatu promenu

Pretpostavimo da tražite vrednost 100: **pokrenete pretragu** te vrednosti i pronađete mnogo poklapanja:

![Traženje vrednosti – Kroz poznatu promenu: Pretpostavimo da tražite vrednost 100: pokrenete pretragu te vrednosti i pronađete mnogo poklapanja](<../../images/image (108).png>)

Zatim uradite nešto kako bi se **vrednost promenila**, pa **zaustavite** igru i **pokrenete** **sledeću pretragu**:

![Traženje vrednosti – Kroz poznatu promenu: Zatim uradite nešto kako bi se vrednost promenila, pa zaustavite igru i pokrenete sledeću pretragu](<../../images/image (684).png>)

Cheat Engine će tražiti **vrednosti** koje su se **promenile sa 100 na novu vrednost**. Čestitamo, **pronašli ste** **adresu** vrednosti koju ste tražili i sada možete da je izmenite.\
_Ako vam je ostalo nekoliko vrednosti, ponovo uradite nešto da biste izmenili tu vrednost, pa pokrenite još jednu „sledeću pretragu“ da biste suzili izbor adresa._

### <span class="translation-source-anchor" id="unknown-value-known-change"></span>Nepoznata vrednost, poznata promena

Ako u datom slučaju **ne znate vrednost** , ali znate **kako da je promenite** (pa čak i za koliko), možete da potražite tu vrednost.

Zato prvo pokrenite pretragu tipa „**Početna vrednost je nepoznata**“:

![Kroz poznatu promenu – Nepoznata vrednost, poznata promena: Zato prvo pokrenite pretragu tipa „Početna vrednost je nepoznata“](<../../images/image (890).png>)

Zatim promenite vrednost, navedite **kako** se **vrednost** **promenila** (u mom slučaju smanjila se za 1) i pokrenite **sledeću pretragu**:

![Kroz poznatu promenu – Nepoznata vrednost, poznata promena: Zatim promenite vrednost, navedite kako se vrednost promenila (u mom slučaju smanjila se za 1) i pokrenite sledeću pretragu](<../../images/image (371).png>)

Prikazaće vam se **sve vrednosti koje su se promenile na izabrani način**:

![Kroz poznatu promenu – Nepoznata vrednost, poznata promena: Prikazaće vam se sve vrednosti koje su se promenile na izabrani način](<../../images/image (569).png>)

Kada pronađete vrednost, možete da je izmenite.

Imajte na umu da postoji **mnogo mogućih promena** i da ove **korake možete da ponavljate koliko god želite** da biste suzili rezultate:

![Kroz poznatu promenu – Nepoznata vrednost, poznata promena: Imajte na umu da postoji mnogo mogućih promena i da ove korake možete da ponavljate koliko god želite da biste suzili rezultate](<../../images/image (574).png>)

### <span class="translation-source-anchor" id="random-memory-address---finding-the-code"></span>Nasumična memorijska adresa – Pronalaženje koda

Do sada smo naučili kako da pronađemo adresu na kojoj se čuva neka vrednost, ali je vrlo verovatno da se **ta adresa nalazi na različitom mestu u memoriji pri svakom pokretanju igre**. Zato hajde da vidimo kako da uvek pronađemo tu adresu.

Pomoću nekih od pomenutih trikova pronađite adresu na kojoj vaša igra trenutno čuva važnu vrednost. Zatim (ako želite, zaustavite igru), kliknite **desnim tasterom miša** na pronađenu **adresu** i izaberite „**Otkrij šta pristupa ovoj adresi**“ ili „**Otkrij šta upisuje na ovu adresu**“:

![Nepoznata vrednost, poznata promena – Nasumična memorijska adresa – Pronalaženje koda: Pomoću nekih od pomenutih trikova pronađite adresu na kojoj vaša igra trenutno čuva važnu vrednost. Zatim...](<../../images/image (1067).png>)

**Прва опција** је корисна да бисте сазнали који **делови** **кода** **користе** ову **адресу** (што је корисно за још ствари, попут **сазнавања где можете да измените код** игре).\
**Друга опција** је **одређенија** и биће кориснија у овом случају, јер нас занима да сазнамо **одакле се уписује ова вредност**.

Када изаберете једну од тих опција, **програм за отклањање грешака** ће се **повезати** са програмом и појавиће се нови **празан прозор** . Сада **покрените** **игру** и **измените** ту **вредност** (без поновног покретања игре). **Прозор** би требало да се **попуни** **адресама** које **мењају** **вредност**:

![Непозната вредност, позната промена – Насумична меморијска адреса – Проналажење кода: Када изаберете једну од тих опција, програм за отклањање грешака ће се повезати са програмом и појавиће се нови празан прозор...](<../../images/image (91).png>)

Сада када сте пронашли адресу која мења вредност, можете **да измените код како желите** (Cheat Engine вам омогућава да га врло брзо измените у NOP-ове):

![Непозната вредност, позната промена – Насумична меморијска адреса – Проналажење кода: Сада када сте пронашли адресу која мења вредност, можете да измените код како желите (Cheat Engine...](<../../images/image (1057).png>)

Дакле, сада можете да га измените тако да код не утиче на ваш број или да увек утиче на њега позитивно.

### <span class="translation-source-anchor" id="random-memory-address---finding-the-pointer"></span>Насумична меморијска адреса – Проналажење показивача

Пратећи претходне кораке, пронађите вредност која вас занима. Затим, помоћу опције „**Откриј шта уписује на ову адресу**“, сазнајте која адреса уписује ову вредност и двапут кликните на њу да бисте отворили приказ растављеног кода:

![Насумична меморијска адреса – Проналажење кода – Насумична меморијска адреса – Проналажење показивача: Пратећи претходне кораке, пронађите вредност која вас занима. Затим помоћу опције „Откриј шта...](<../../images/image (1039).png>)

Затим покрените ново скенирање **тражећи хексадецималну вредност између „\[]“** (у овом случају вредност $edx):

![Насумична меморијска адреса – Проналажење кода – Насумична меморијска адреса – Проналажење показивача: Затим покрените ново скенирање тражећи хексадецималну вредност између „()“ (у овом случају вредност $edx)](<../../images/image (994).png>)

(_Ако се појави више резултата, обично вам треба онај са најмањом адресом_)\
Сада смо **пронашли показивач који ће мењати вредност која нас занима**.

Кликните на „**Додај адресу ручно**“:

![Насумична меморијска адреса – Проналажење кода – Насумична меморијска адреса – Проналажење показивача: Кликните на „Додај адресу ручно“](<../../images/image (990).png>)

Сада означите поље за потврду „Pointer“ и унесите пронађену адресу у текстуално поље (у овом примеру, адреса пронађена на претходној слици била је „Tutorial-i386.exe“+2426B0):

![Насумична меморијска адреса – Проналажење кода – Насумична меморијска адреса – Проналажење показивача: Сада означите поље за потврду „Pointer“ и унесите пронађену адресу у текстуално поље (у овом примеру,...](<../../images/image (392).png>)

(Обратите пажњу на то да се прва „Address“ аутоматски попуњава адресом показивача коју унесете)

Кликните на OK и биће направљен нови показивач:

![Насумична меморијска адреса – Проналажење кода – Насумична меморијска адреса – Проналажење показивача: Кликните на OK и биће направљен нови показивач](<../../images/image (308).png>)

Сада, сваки пут када измените ту вредност, **мењате важну вредност чак и ако је меморијска адреса на којој се вредност налази другачија.**

### <span class="translation-source-anchor" id="code-injection"></span>Ubrizgavanje koda

Ubrizgavanje koda je tehnika u kojoj ubacujete deo koda u ciljni proces, a zatim preusmeravate izvršavanje koda tako da prolazi kroz kod koji ste sami napisali (na primer, da vam dodeljuje poene umesto da ih oduzima).

Zamislite da ste pronašli adresu koja oduzima 1 od života vašeg igrača:

![Nasumična memorijska adresa – pronalaženje pokazivača – ubrizgavanje koda: Zamislite da ste pronašli adresu koja oduzima 1 od života vašeg igrača](<../../images/image (203).png>)

Kliknite na „Prikaži disasemblirani kod“ da biste dobili **disasemblirani kod**.\
Zatim pritisnite **CTRL+a** da otvorite prozor za automatsko sklapanje i izaberite _**Šablon --> Ubrizgavanje koda**_

![Nasumična memorijska adresa – pronalaženje pokazivača – ubrizgavanje koda: Zatim pritisnite CTRL+a da otvorite prozor za automatsko sklapanje i izaberite Šablon -- Ubrizgavanje koda](<../../images/image (902).png>)

Unesite **adresu instrukcije koju želite da izmenite** (obično se popunjava automatski):

![Nasumična memorijska adresa – pronalaženje pokazivača – ubrizgavanje koda: Unesite adresu instrukcije koju želite da izmenite (obično se popunjava automatski)](<../../images/image (744).png>)

Biće generisan šablon:

![Nasumična memorijska adresa – pronalaženje pokazivača – ubrizgavanje koda: Biće generisan šablon](<../../images/image (944).png>)

Dakle, unesite novi asembler kod u odeljak „**newmem**“ i uklonite originalni kod iz odeljka „**originalcode**“ ako ne želite da se izvršava. U ovom primeru, ubačeni kod će dodati 2 poena umesto da oduzme 1:

![Nasumična memorijska adresa – pronalaženje pokazivača – ubrizgavanje koda: Dakle, unesite novi asembler kod u odeljak „ newmem “ i uklonite originalni kod iz odeljka „ originalcode “ ako ne...](<../../images/image (521).png>)

**Kliknite na „Izvrši“ i tako dalje; kod bi trebalo da bude ubačen u program i promeni ponašanje funkcionalnosti!**

## <span class="translation-source-anchor" id="relocation-safe-code-injection-with-aob-signatures"></span>Ubrizgavanje koda bezbedno pri relokaciji pomoću AOB potpisa

Skripta koja zakačinje `game.exe+123456` može prestati da radi nakon ASLR-a ili ažuriranja softvera. **Potpis niza bajtova (AOB)** pronalazi instrukciju na osnovu okolnog mašinskog koda. Koristite `aobscanmodule` da biste ograničili pretragu na jedan modul. Neka potpis bude dovoljno dug da vrati samo jedno poklapanje. Koristite džokerske znakove za bajtove relokacije, adrese i druge bajtove koji se mogu promeniti. Nemojte zameniti džokerskim znakovima celu instrukciju koju treba da vratite.<sup>[[4]](#references)</sup>

U prikazu memorije izaberite instrukciju i upotrebite **Alatke → Automatsko sklapanje → Šablon → AOB ubrizgavanje**. Generisani blok `[DISABLE]` je važan. Mora da vrati svaki prepisani bajt i oslobodi alokaciju.<sup>[[4]](#references)</sup>

<details>
<summary>Osnovni kostur x64 AOB ubrizgavanja</summary>

```asm
[ENABLE]
aobscanmodule(INJECT,game.exe,F3 0F 11 83 A0 00 00 00 48 8B)
alloc(newmem,1024,INJECT)
label(return)
registersymbol(INJECT)
newmem:
  movss [rbx+000000A0],xmm0
  jmp return
INJECT:
  jmp newmem
  nop
  nop
  nop
return:
[DISABLE]
INJECT:
  db F3 0F 11 83 A0 00 00 00
unregistersymbol(INJECT)
dealloc(newmem)
```

</details>

Pre nego što omogućite skriptu, proverite sledeće:

1. AOB vraća **jednu** adresu. Ako ih vrati više, dodajte stabilne instrukcije sa obe strane.
2. Skok zamenjuje cele instrukcije. Nikada ne delite instrukciju.
3. Dodeljena memorija za kod dostupna je generisanom skoku. Na x64, za daleku lokaciju možda će biti potreban skok od 14 bajtova.
4. Umetnuti kod čuva registre, zastavice i poravnanje steka koje očekuje originalna funkcija.
5. Blok za isključivanje vraća tačno originalne bajtove. Testirajte uključivanje i isključivanje nekoliko puta pre nego što sačuvate tabelu.

## <span class="translation-source-anchor" id="reliable-pointer-workflow"></span>Pouzdan postupak za pokazivače

Pokazivač pronađen u jednom pokretanju samo je kandidat. Napravite mape pokazivača u nekoliko novih pokretanja i ponovo pretražite koristeći sve njih. Ponovo pokrenite cilj između snimanja kako bi se ASLR i alokacije na hipu promenili. Dajte prednost putanjama čija je osnova modul ili drugi stabilan simbol. Odbacite putanje koje rade samo uz jedno sačuvano stanje, nivo ili instancu objekta.

Filter **pokazivač mora da se završava određenim pomerajima** i njegova opcija odstupanja mogu da zadrže korisne putanje kada se obližnje polje pomeri između verzija. Izdanje 7.5 dodalo je i ovu kontrolu odstupanja. To je filter, a ne dokaz da je lanac pokazivača stabilan.<sup>[[1]](#references)</sup>

Kada se struktura prečesto pomera za pretragu pokazivača, zakačite instrukciju koja joj pristupa. Sačuvajte pokazivač objekta iz registra u simbol u dodeljenoj memoriji. Ovo je često pouzdanije za liste entiteta i upravljane objekte.

## <span class="translation-source-anchor" id="tracing-code-instead-of-scanning-values"></span>Praćenje koda umesto pretrage vrednosti

Koristite **Pronađi šta upisuje na ovu adresu** kada se vrednost direktno menja. Koristite **Pronađi šta pristupa ovoj adresi** kada vam je potreban objekat koji je poseduje ili kada se upis vrši preko kopiranih podataka. Pokrenite samo jednu radnju u ciljnom procesu. Zatim uporedite broj pogodaka i stanje registara.

**Ultimap 2** koristi Intel Processor Trace na podržanim Intel procesorima. Beleži izvršeni tok upravljanja uz manje prekida nego pri pojedinačnom izvršavanju svake instrukcije. Filtrirajte kod koji se izvršavao tokom zanimljive radnje i uklonite kod koji se izvršavao i tokom snimanja u mirovanju. Intel PT nije funkcija za skrivanje. Cilj i dalje može da otkrije praćenje, promene u vremenskom odzivu ili sam Cheat Engine.<sup>[[1]](#references)</sup>

Cheat Engine 7.5 dodao je i interfejs za Intel PT koji obezbeđuje Windows. Stariji Ultimap režim zasnovan na DBVM-u i režim Intel PT imaju različite zahteve u pogledu hardvera i operativnog sistema. Nemojte pretpostavljati da procesor koji podržava DBVM podržava i Intel PT.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="debugger-and-breakpoint-selection"></span>Izbor debagera i prekidnih tačaka

Izaberite najmanje invazivni debager koji radi:

- **Windows debager** je jednostavan, ali generiše uobičajene događaje debagovanja. Provere protiv debagovanja mogu da ga otkriju.
- **VEH debager** obrađuje prekidne tačke pomoću vektorskog rukovaoca izuzetaka. Zaobilazi neke osnovne provere debagera, ali nije nevidljiv.
- **Hardverske prekidne tačke** ne menjaju bajtove instrukcija, ali x86/x64 nudi samo mali broj slotova za registre za debagovanje.
- **Softverske prekidne tačke** zamenjuju jedan bajt sa `INT3`. Lako ih je otkriti i mogu da izazovu sukob sa proverama integriteta.
- **DBVM debugger** premešta neke operacije ispod gostujućeg operativnog sistema. Ima znatno veće privilegije i može da sruši host ako je pogrešno konfigurisan.

Cheat Engine 7.5 može da upotrebi jednobajtni skok zasnovan na rukovaocu izuzetkom i `INT3` kada nema dovoljno prostora za uobičajeni relativni skok. Tretirajte ga kao softversku tačku prekida. Proverite tok izuzetaka i nemojte pretpostaviti da zaobilazi provere zaštite od neovlašćenih izmena.<sup>[[1]](#references)</sup>

DBVM je hipervizor, a ne opšti prekidač za nevidljivost. Koristite ga samo u laboratorijskom okruženju koje možete da odbacite. Ne izlažite njegov kontrolni interfejs nepouzdanom kodu. Sistemi za zaštitu od varanja na nivou jezgra i proizvodi za zaštitu krajnjih tačaka i dalje mogu da otkriju upravljački program, stanje hipervizora ili izmenjenu memoriju.

## <span class="translation-source-anchor" id="managed-runtimes-and-recent-7677-features"></span>Upravljana izvršna okruženja i novije funkcije verzija 7.6/7.7

Za ciljeve Mono, IL2CPP, .NET i Java, kada su dostupni, dajte prednost metapodacima izvršnog okruženja u odnosu na neselektivno skeniranje. Otvorite **Mono → Aktiviraj Mono funkcije** ili odgovarajući prozor sa informacijama o izvršnom okruženju. Najpre pronađite klasu, polje ili metodu. Zatim koristite nativni disasembler kada se upravljana metoda kompajlira pomoću JIT-a.

Linija 7.6 dodala je `AOBSCANEX` za potpise ograničene na izvršnu memoriju, interfejs za debagovanje `gdbserver`, pregled Java metapodataka, brže nabrajanje IL2CPP elemenata i opciju skeniranja pokazivača koja zanemaruje gornji bajt pokazivača koji se koristi za označavanje ARM memorije. Linija 7.7 dodala je nativne verzije za Linux, `HOOK`/`UNHOOK`, `aobscanfunction`, bolje pronalaženje generičkih Mono metoda, poboljšanu podršku za PDB strukture i osnovnu analizu struktura Unreal Engine-a.<sup>[[3]](#references)</sup>

Ova unapređenja omogućavaju koristan radni tok:

1. Pronađite upravljanu metodu ili statičko polje na osnovu metapodataka.
2. Pratite ili disasemblirajte nativni kod generisan za tu metodu.
3. Koristite `AOBSCANEX` ili `aobscanfunction` da biste pronašli stabilan potpis izvršnog koda.
4. Generišite reverzibilnu kuku. Sačuvajte originalne instrukcije i proverite da li putanja za deaktiviranje radi.
5. Ponovo proverite potpis posle svakog ažuriranja cilja. Uspešno poklapanje ne garantuje da okolna logika i dalje ima isto značenje.

## <span class="translation-source-anchor" id="remote-targets-with-ceserver"></span>Udaljeni ciljevi pomoću `ceserver`

`ceserver` omogućava nabrajanje procesa, pristup memoriji i debagovanje iz grafičkog interfejsa Cheat Engine-a. Zvanične verzije podržavaju Linux i Android. Pokrenite odgovarajuću arhitekturu na ciljnom uređaju i povežite se preko kartice **Mreža** . Na Androidu, prosleđivanje podrazumevanog porta sprečava njegovo izlaganje mreži:<sup>[[3]](#references)</sup>

```bash
adb push ceserver_arm64 /data/local/tmp/ceserver
adb shell 'su -c "chmod 700 /data/local/tmp/ceserver && /data/local/tmp/ceserver"'
adb forward tcp:52736 tcp:52736
```

Nezvanični most `frida-ceserver` može da obezbedi interfejs kompatibilan sa Cheat Engine-om za iOS ciljeve. To nije zvanični `ceserver` i podržane operacije mogu da se razlikuju.<sup>[[2]](#references)</sup>

Pretpostavite da protokol omogućava pristup na nivou debagera. Vežite ga za povratnu adresu ili ga smestite iza SSH/ADB tunela. Nikada ne izlažite TCP 52736 nepouzdanoj mreži. Zaustavite server kada se sesija završi.

## <span class="translation-source-anchor" id="operational-safety"></span>Bezbednost pri radu

Povezujte se samo sa softverom koji posedujete ili za čije testiranje imate ovlašćenje. Nemojte pokretati Cheat Engine pored onlajn igre ili produkcionog sistema. Upis u memoriju, ubačeni kod, upravljački programi i DBVM mogu da sruše ili oštete ciljni sistem.<sup>[[3]](#references)</sup>

Preuzimajte verzije sa zvaničnog sajta ili kompajlirajte objavljeni izvorni kod. Bezbednosni proizvodi često klasifikuju uređivače memorije, debagere i njihove upravljačke programe kao alate za hakovanje. Nemojte globalno isključivati zaštitu hosta. Koristite namensku virtuelnu mašinu ili laboratorijski host i proverite artefakt pre pokretanja.<sup>[[3]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Beleške o izdanju Cheat Engine 7.5](https://github.com/cheat-engine/cheat-engine/releases/tag/7.5)
- [2] [Most frida-ceserver za udaljene ciljeve](https://github.com/gmh5225/frida-ceserver)
- [3] [Zvanične vesti o izdanjima Cheat Engine-a](https://www.cheatengine.org/)
- [4] [Viki Cheat Engine-a: AOB-ovi Auto Assembler-a](https://wiki.cheatengine.org/index.php?title=Tutorials:AOBs)
{{#include ../../banners/hacktricks-training.md}}
