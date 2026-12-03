# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Metodologija fuzz testiranja

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Fuzz testiranje mutacijom gramatike: pokrivenost naspram semantike

Kod **fuzz testiranja mutacijom gramatike**, ulazi se menjaju uz očuvanje **gramatičke ispravnosti**. U režimu vođenom pokrivenošću, čuvaju se kao početni primerci korpusa samo uzorci koji ostvaruju **novu pokrivenost** . Kod **jezičkih ciljeva** (parsera, interpretera, mehanizama), ovim mogu da se propuste greške za koje su potrebni **semantički/lanci toka podataka** , u kojima izlaz jedne konstrukcije postaje ulaz druge.<sup>[[1]](#references)</sup>

**Način otkaza:** fuzzer pronalazi početne uzorke koji pojedinačno aktiviraju `document()` i `generate-id()` (ili slične primitive), ali **ne čuva povezani tok podataka**, pa se uzorak „bliži grešci“ odbacuje jer ne doprinosi novoj pokrivenosti. Kada postoje **3 ili više zavisnih koraka**, nasumično ponovno kombinovanje postaje skupo, a povratne informacije o pokrivenosti ne usmeravaju pretragu.<sup>[[1]](#references)</sup>

**Zaključak:** za gramatike sa mnogo zavisnosti, razmotrite **kombinovanje mutacionih i generativnih faza** ili usmeravanje generisanja ka obrascima **ulančavanja funkcija** (ne samo ka pokrivenosti).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Zamke raznovrsnosti korpusa

Mutacija vođena pokrivenošću je **pohlepna**: uzorak koji donese novu pokrivenost odmah se čuva, često uz zadržavanje velikih neizmenjenih delova. Vremenom korpusi postaju **skoro identični primerci** sa malom strukturnom raznovrsnošću. Agresivno smanjivanje može ukloniti koristan kontekst, pa je praktičan kompromis **smanjivanje koje uzima u obzir gramatiku** i koje se **zaustavlja nakon dostizanja minimalnog broja tokena** (smanjuje šum, a zadržava dovoljno okolne strukture da uzorak ostane pogodan za mutacije).<sup>[[1]](#references)</sup>

Praktično pravilo za korpus pri mutacionom fuzz testiranju glasi: **prednost dajte malom skupu strukturno različitih početnih uzoraka koji maksimizuju pokrivenost** , umesto velikoj gomili skoro identičnih primeraka. U praksi to obično znači sledeće.<sup>[[1]](#references)[[3]](#references)</sup>

- Počnite od **uzoraka iz stvarnog sveta** (javnih korpusa, prikupljanja podataka sa veba, zabeleženog saobraćaja, skupova datoteka iz ciljnog ekosistema).
- Pročistite ih pomoću **smanjivanja korpusa zasnovanog na pokrivenosti** , umesto da zadržite svaki ispravan uzorak.
- Neka početni uzorci budu **dovoljno mali** da mutacije pogađaju smislena polja, umesto da se većina ciklusa troši na nebitne bajtove.
- Ponovo smanjite korpus nakon većih promena testnog okruženja/instrumentacije, jer se „najbolji“ korpus menja kada se promeni dostižnost.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Veliki generisani programi i pristrasnost zbog vremenskog ograničenja

Pri fuzz testiranju kompajlera i interpretera, ulaz će možda morati da pređe **prag veličine generisanog koda** , a ne da aktivira novu granu parsera. U [primeru pomeraja rukovaoca izuzetkom](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size) u V8, validan testni primer morao je da sadrži više od 256 MiB bajtkoda pre nego što je skraćeni pomeraj rukovaoca postao bitan. Ponovljene konstrukcije `yield*` mogle su da dostignu tu granicu, ali je kompajliranje testnog primera trajalo nekoliko sekundi u verziji za otklanjanje grešaka. Prednost koja se daje malim ulazima i kratka vremenska ograničenja izvršavanja mogu nepovoljno da utiču na ovu klasu, čak i kada je pokrivenost gramatike velika. Pri proveri upakovanih pomeraja ili drugih metapodataka osetljivih na dužinu, razmotrite odvojeno pragove veličine i politiku vremenskih ograničenja; ovaj savet za kampanju predstavlja zaključak izveden iz opisanog načina otkaza.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Mutacije koje uzimaju u obzir poređenja za magične vrednosti

Чест разлог због ког фузери стагнирају нису синтаксне грешке, већ **тешка поређења**: магични бајтови, провере дужине, ниске са вредностима набрајања, контролне суме или вредности за усмеравање парсера, заштићене помоћу `memcmp`, табела switch или низа поређења. Чисто насумично мутирање троши циклусе покушавајући да погоди ове вредности бајт по бајт.

За ове циљеве користите **праћење поређења** (на пример, токове рада у стилу AFL++ `CMPLOG` / Redqueen) како би фузер могао да уочи операнде неуспелих поређења и усмери мутације ка вредностима које задовољавају те услове.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Практичне напомене:**

- Ово је нарочито корисно када циљ приступ дубљој логици условљава **потписима датотека**, **глаголима протокола**, **ознакама типа** или **битовима функција зависним од верзије**.
- Упарите ово са **речницима** издвојеним из стварних узорака, спецификација протокола или евиденција за отклањање грешака. Мали речник са граматичким токенима, називима делова, глаголима и граничницима често је кориснији од огромне генеричке листе речи.
- Ако циљ обавља много узастопних провера, најпре решите најранија поређења са „магичним“ вредностима, а затим поново минимизујте добијени корпус како би касније фазе кретале од већ исправних префикса.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Фазинг API-ја за датотеке који крију језик назива датотеке

Параметар назван `filename`, `path` или `URL` може бити улазна тачка интерпретатора, а не дословно тражење датотеке. На пример, CFITSIO Extended Filename Syntax (EFS) обрађује селекторе у угластим заградама, изразе за редове/пикселе, израчунате колоне, хистограме и трансформације пре него што врати отворени објекат; неки облици такође праве привремене копије. Током мапирања површине напада, класификујте сваки API за отварање/увоз као **путању која се дословно тумачи** или **интерпретирану путању**, а затим фузајте улазну тачку за продукцију коју апликације заиста позивају.<sup>[[20]](#references)[[22]](#references)</sup>

За настале примитиве SSRF-а, копирања датотека и обрађивача протокола — као и безбедније API-је за дословне путање — погледајте [Минијезици назива датотека као примитиве за SSRF/рад са датотекама](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Држите пратећи објекат одвојено од програма који се фузује

Када је граматика смештена у суфиксу назива датотеке, мутирање само бајтова референциране датотеке заобилази парсер. Уместо тога, мали тестни програм може да прочита један тестни случај као ниску и проследи га API-ју за интерпретирано отварање; кампања за CFITSIO досегла је већину EFS парсера и евалуатора позивањем функције `fits_open_file()` у режиму само за читање. Држите исправне пратеће датотеке доступним одвојено како би мутације могле да се усредсреде на језик селектора/израза, уместо да стално кваре основну путању.<sup>[[22]](#references)</sup>

Користите почетне узорке од којих сваки досеже другу граматичку породицу, а затим из спецификације и изворног кода лексера/парсера изведите компактан речник. Ако покривеност стагнира док улази изнова падају на истој путањи синтаксне грешке, сачувајте исправне префиксе и додајте граничнике, операторе, кључне речи, називе функција и репрезентативне називе поља, уместо да само продужавате време насумичних мутација.<sup>[[22]](#references)</sup>

Покрените тестни програм са граматичким речником, на пример:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Ограничите нежељене ефекте тестног програма „само за читање“

Ознака библиотеке за режим само за читање не гарантује да тестни случај нема нежељених ефеката: језик назива датотеке може да препише улаз, креира излазне датотеке или материјализује привремене објекте. Кампања за CFITSIO је у почетку уништавала почетне датотеке и остављала неочекиване датотеке по систему датотека, па су били неопходни чишћење и изолација.<sup>[[22]](#references)</sup>

- Сваком раднику доделите привремени радни директоријум и приватни привремени директоријум.
- Изложите копије канонских пратећих датотека; никада не дозволите да циљ измени једину копију корпуса.
- Онемогућите приступ мрежи, осим ако су удаљени позадински системи предвиђени као циљ, и ограничите путање за писање помоћу контејнера, простора имена за монтирање или еквивалентног окружења за изолацију.
- Resetujte direktorijum nakon svakog izvršavanja ili serije radača i tretirajte neočekivane promene u sistemu datoteka kao dodatne nalaze.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Ciklus od pada do zakrpe i fuzz testiranja

Grupišite padove pre popravke kako hiljade artefakata ne bi postale hiljade zadataka za zakrpe. U proceni CFITSIO-a, AFLTriage je sveo početni skup padova na nekoliko osnovnih uzroka; iz pratećeg savetovanja vide se različiti kvarovi, uključujući neispravne provere veličine odredišta, zastarele pokazivače nakon `realloc()`, aritmetičke greške i nebezbedne putanje čišćenja parsera.<sup>[[21]](#references)[[22]](#references)</sup>

1. Svedite reprezentativni ulaz za svaki klaster na najmanju meru i reprodukujte ga uz AddressSanitizer.
2. Zabeležite tačan pristup koji je izazvao grešku, lokaciju u izvornom kodu, istoriju alokacije i oslobađanja memorije i stanje parsera zbog kog je invarijanta postala netačna.
3. Primenite jednu usko usmerenu probnu zakrpu i ponovo izgradite program uz istu instrumentaciju pokrivenosti i sanitajzera.
4. Ponovo pokrenite originalni reproduktor **i svaki ulaz iz njegovog klastera**; uključite i otkrivanje curenja jer popravka bezbednosti memorije može da naruši vlasništvo nad memorijom na putanji greške.
5. Pokrenite funkcionalne testove sa stvarnim datotekama, a zatim nastavite iz akumuliranog reda čekanja (ili ponovo uvezite taj red ako mehanizam zahteva nov izlazni direktorijum nakon promene binarne datoteke).
6. Ponavljajte: uklanjanje prvog, površinskog pada često omogućava postojećim početnim ulazima da dospeju u dublje stanje parsera.

LLM može da ubrza korak 2 i pripremi nacrt koraka 3 ako mu se dostave ulaz koji izaziva pad, izveštaj sanitajzera, testni okvir i relevantni izvorni kod, ali njegova zakrpa ostaje nepouzdana. O prihvatanju popravke odlučuju ponovna provera sanitajzerom i regresione kontrolne tačke, a ne objašnjenje modela.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Bogatije povratne informacije kada pokrivenost ivica spaja različite putanje

Uobičajena pokrivenost ivica ne može da razlikuje dva izvršavanja koja prolaze kroz istu pomoćnu funkciju iz različitih pozivalaca ili kombinuju različite grane unutar funkcije. To je važno kod deljenih dekodera, dispečera protokola i pomoćnih funkcija interpretera, gde **putanja** do ivice određuje aktivno stanje. Naivno praćenje svakog konteksta pozivanja takođe je opasno: mapa pokrivenosti i red čekanja mogu nekontrolisano da se uvećaju. Zato istraživanja fuzz testiranja osetljivog na kontekst preporučuju da se detaljnije obrađuju samo obećavajući konteksti, umesto da se ceo graf poziva tretira kao osetljiv na kontekst.<sup>[[14]](#references)</sup>

Novije verzije AFL++ podržavaju **pokrivenost putanja po funkciji metodom Ball-Larus** , pored uobičajene pokrivenosti ivica. Dodeljuju obeležje svakoj acikličnoj putanji kroz funkciju; povratne grane u petljama se uklanjaju, pa ova povratna informacija razlikuje kombinacije grana, ali **ne i broj iteracija petlje**. Počnite od blažeg nivoa `1`, a zatim primenite strože režime samo na sumnjivi kod parsera ili mašine stanja jer broj putanja može eksponencijalno da raste.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Za pomoćnu funkciju koja se poziva sa mnogo bezbednosno važnih mesta, LTO režim može da kombinuje svaku putanju funkcije sa neposrednim mestom pozivanja:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Smernice za kampanju:** pažljivo primenjujte bogatije povratne informacije i pratite njihovu cenu u pogledu mape pokrivenosti i reda čekanja.<sup>[[13]](#references)[[14]](#references)</sup>

- Pokrenite paralelno i instancu sa uobičajenom pokrivenošću ivica; bogatije povratne informacije korisne su samo ako dodatni trošak mape i reda čekanja ne uništava broj izvršavanja u sekundi.
- Koristite `AFL_LLVM_ALLOWLIST` da ograničite instrumentaciju putanja i pozivalaca kada velike biblioteke prepune šablona ili generički pomoćni kod zauzimaju veći deo mape.
- Функције са прекомерним бројем ацикличних путања AFL++ може да прескочи; упозорења током компилације указују на то да циљ треба додати на листу дозвољених или користити мање строг ниво.
- Покривеност позиваоца и путање подржава само један ниво позиваоца. Немојте је комбиновати са дубљим стековима контекста.
- Идентификатори путања могу да се мењају између главних верзија LLVM-а. Током кампање користите фиксни ланац алата и немојте синхронизовати PATH корпусе као да су њихови идентификатори функција стабилни између компилација.
- Ове повратне информације допуњују `CMPLOG`: праћење поређења решава питање **која вредност пролази проверу**, док повратне информације о путањи и позиваоцу чувају податак о томе **која путања и комбинација грана су довеле до ње**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Фазно фази тестирање: секвенце су почетни улази

Код **протокола**, **аутентификованих токова рада** и **вишефазних парсера**, занимљива јединица често није један низ бајтова, већ **секвенца порука**. Спајање целог записа комуникације у једну датотеку и његово насумично мутирање обично је неефикасно, јер фази тестер подједнако мутира сваки корак, чак и када само каснија порука досеже рањиво стање.<sup>[[4]](#references)</sup>

Ефикаснији приступ је да се **сама секвенца третира као почетни улаз** и да се као додатне повратне информације користи **уочљиво стање** (кодови одговора, стања протокола, фазе парсера, типови враћених објеката).<sup>[[4]](#references)</sup>

- Сачувајте **важеће поруке префикса** и усмерите мутације на поруку која **покреће прелаз** .
- Кеширајте идентификаторе и вредности које генерише сервер из претходних одговора када од њих зависи следећи корак.
- Дајте предност мутирању и спајању појединачних порука уместо мутирању целог серијализованог записа као непрозирне целине.
- Ако протокол пружа смислене кодове одговора, користите их као **једноставан оракул стања** да бисте дали предност секвенцама које напредују дубље.

Из истог разлога се грешке у аутентификованим токовима, скривени прелази или грешке парсера које се јављају „тек после руковања“ често не откривају уобичајеним фази тестирањем датотека: фази тестер мора да очува **редослед, стање и зависности**, а не само структуру.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: фази тестирање вишеклијентског управљачког програма

Велика покривеност грана и даље може да пропусти грешке IPC управљачког програма, јер покривеност не описује **власништво над објектима, бројачке референци, поруке на чекању, редослед чишћења нити испреплитање нити**. Страница [Интерни механизми Android Binder IPC-а](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) обрађује модел објеката управљачког програма; овај пример је усмерен на тестни оквир фази тестера. Android Binder је користан пример: достизање путања за доделу и ослобађање меморије није довољно ако фази тестер не може да натера више процеса да делују над истим објектом језгра потребним редоследом.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Моделујте протокол, а не изоловане бафере `ioctl`

Представите тестни случај као уређену граматику облика **идентитет клијента + операција + структурирани аргументи**. Фази тестер Binder LKL користи protobuf и `libprotobuf-mutator`, са једним постојаним клијентом менаџера контекста и два обична клијента. Семантички тестни оквир затим чува односе које би слепа мутација бајтова уништила.<sup>[[15]](#references)</sup>

- Кеширајте вредности које враћају претходне операције. На пример, `BC_FREE_BUFFER` мора поново да користи показивач на трансакциони бафер који је вратио претходни `ioctl`.
- Генеришите важеће подразумеване одговоре како би синхроне трансакције могле да се доврше и како би касније операције остале доступне.
- Одбаците немогуће прелазе, као што су трансакције самом себи или више трансакција на чекању ка истом одредишту.
- Оставите стање једнократног покретања изван ресетовања за сваки унос. Binder дозвољава само једну регистрацију `BINDER_SET_CONTEXT_MGR` по покретању, па би поновно уништавање и креирање тог клијента учинило касније уносе неважећим.

Корисни шаблон за испитивање трке у животном веку јесте да један клијент пренесе објекат, покрене чишћење нити или процеса, а да истовремено клијент прималац ослободи трансакциони бафер. У примеру CVE-2020-0423, пренос `BINDER_TYPE_WEAK_BINDER` праћен са `BINDER_THREAD_EXIT`, који се надметао са `BC_FREE_BUFFER`, могао је да ослободи уграђени `binder_work` док га је путања чишћења нити на изласку још користила.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Поново уведите контролисана преплитања извршавања у језгро у корисничком простору

[Linux Kernel Library (LKL)](https://github.com/lkl/linux) повезује стварни код језгра са тестним окружењем у корисничком простору и излаже његов системски позивни интерфејс преко `lkl_syscall`. Тако је лако координисати protobuf стање, покривеност и KASAN у једном процесу. Међутим, LKL обично извршава системски позив без прекидања од стране друге нити језгра. За кампање испитивања трка, уметните тачке `schedule()` око одабраних граница закључавања/откључавања и животног века, а затим препустите тестном окружењу да насумично изабере следећег клијента при сваком уступању извршавања. Пажљиво бирајте ове тачке јер свака увећава простор претраге распоређивања. Насумични планер који су описали истраживачи **није** део узводног Binder фузера.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Изградите и поново репродукујте серијализована семена за регресионо тестирање

Узводно тестно окружење фиксира компатибилну верзију `libprotobuf-mutator`, укључује инструментацију за LKL фази тестирање и KASAN помоћу `LKL_FUZZING=1` и укључује `CONFIG_MMU` за Binder помоћу `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Након преузимања намерно рањиве ревизије или примене исправки за враћање измена документованих узводно, серијализовано семе може да понови целокупан прелаз стања са више клијената, без потребе да га реконструишете у произвољно сачињеном C доказу концепта:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Третирајте насталу KASAN грешку употребе после ослобађања као потврду да је семе стигло до рањиве путање животног века. Она **не** доказује постојање каснијих примитива потребних за извршавање кода језгра или ескалацију привилегија.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Трик за разноврсност на једној машини (у стилу Jackalope-а)

Практичан начин да спојите **генеративну новину** са **поновним коришћењем покривености** јесте да **поново покрећете краткотрајне раднике** уз постојани сервер. Сваки радник почиње са празним корпусом, синхронизује се након `T` секунди, ради још `T` секунди над обједињеним корпусом, поново се синхронизује, а затим завршава рад. Тако се добијају **свеже структуре у свакој генерацији** , уз истовремено коришћење акумулиране покривености.<sup>[[1]](#references)[[2]](#references)</sup>

**Сервер:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Секвенцијални радници (пример петље):**

<details>
<summary>Петља за поновно покретање Jackalope радника</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Napomene:**

- `-in empty` приморава на **свеж корпус** у свакој генерацији.
- `-server_update_interval T` приближно остварује **одложену синхронизацију** (прво новина, затим поновно коришћење).
- U režimu fuzzing-a gramatike, **početna sinhronizacija sa serverom se podrazumevano preskače** (nije potrebno `-skip_initial_server_sync`).
- Optimalno `T` zavisi od **cilja**; najbolje je obično prebaciti se nakon što radni proces pronađe većinu „lake“ pokrivenosti.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Fuzzing pomoću snimaka za ciljeve koje je teško pripremiti za testiranje

Kada kod koji želite da testirate postane dostupan tek **nakon dugotrajne pripreme** (pokretanja virtuelne mašine, prijave, prijema paketa, parsiranja kontejnera, inicijalizacije usluge), korisna alternativa je **fuzzing pomoću snimaka**: sačuvajte stanje spremnog procesa ili virtuelne mašine, ubacite svaki testni slučaj u ciljnu putanju ulaza, izvršavajte do pada ili isteka vremena, pa vratite snimak. Tako se izbegava ponavljanje inicijalizacije ili početnih delova protokola, što je korisno za **mrežne usluge**, **firmver**, **površine napada nakon autentifikacije** i **ciljeve dostupne samo u binarnom obliku**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Pokrenite cilj dok ne bude spreman željeni scenario.
2. U tom trenutku napravite snimak **memorije i registara** .
3. Za svaki testni slučaj upišite izmenjeni ulaz direktno u odgovarajući bafer gosta/procesa.
4. Izvršavajte do pada, isteka vremena ili resetovanja.
5. Vratite snimak; kod ciljeva u virtuelnoj mašini, ako je podržano, vratite samo **izmenjene stranice** , pa ponovite postupak.

Postavite snimak što je moguće bliže prvom skupom koraku parsiranja ili dispečiranja, na primer nakon `recv`/`read` ili deserijalizacije paketa, i zabeležite ulazni bafer koji cilj koristi. Ovo sledi princip adaptivnog postavljanja: pomeranje snimka dublje u obradu ulaza kako bi se izbeglo ponavljanje posla.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Inkrementalni snimci za stanja protokola

Fiksni snimak izbegava troškove pripreme, ali sam po sebi ne omogućava istraživanje prelaza za koje je potrebno nekoliko ispravnih poruka. LibAFL-Qemu okruženje za testiranje može da prati upise u polje stanja protokola i sačuva novi snimak kada se stanje promeni. U [Libslirp TCP okruženju za testiranje](https://github.com/quarkslab/slirp_snapshots_stateful), ono prati `tcpcb.t_state`, hešira stanje i zastavice odgovora radi uklanjanja duplikata snimaka i čuva izmenjene stranice u odnosu na roditeljski snimak. Pre izmene sledeće strukturisane poruke, ono vraća izabrani snimak preko lanca roditeljskih snimaka. Testni slučaj čuva `SnapshotId` i generisane ulazne bajtove (`gen_bytes`); upravljač snimcima prati odnos roditelj–dete potreban za ponovnu reprodukciju.<sup>[[27]](#references)[[28]](#references)</sup>

LibAFL-Qemu-ov `SnapshotModule` u korisničkom režimu čuva mapiranja i memoriju cilja, ali ne i registre procesora; po potrebi ih sačuvajte zasebno. Opisani upravljač podržava jedno osnovno stablo snimaka i ne može da deli ID-jeve snimaka između radnih procesa. Njegov režim sa više snimaka takođe ne može direktno da ponovo koristi QASAN stanje senki. Za naknadnu analizu van mreže, rekonstrušite lanac ulaza u zasebnom instrumentiranom procesu. Pri korišćenju modula `AsanHostModule` i `DrCovModule`, `fuzzer.evaluate_input` pokreće potrebne povratne pozive `pre_exec`/`post_exec`; sam `qemu.run` ih ne pokreće.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Otkrivanje čitanja izvan logičkog kružnog bafera

Čitanje izvan *broja važećih podataka* u baferu može ostati unutar njegove memorijske alokacije i izmaći uobičajenom ASAN-u. Primer hitnih podataka u [libslirp-u](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) takođe izaziva podlivanje brojača bajtova bez znaka. Kada je izvorni kod dostupan, instrumentacija prelivanja celobrojnih vrednosti sa znakom i bez njega može da otkrije tu sporednu posledicu; pre potiskivanja prijava razlučite namerno prelivanje TCP rednog broja. Predloženi, pouzdaniji orakul je da se prilagođena alokacija kružnog bafera označi kao nedostupna, da se kao dostupni označe samo važeći opsezi dok ih njen interni alokator pomera i da se oslobođeni opsezi ponovo označe kao nedostupni. LibAFL-Qemu pruža API za označavanje memorije kao dostupne ili nedostupne za ASAN u ciljevima kod kojih je nepraktično instrumentirati izvorni kod.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Istraživanje trka u Linux jezgru pomoću MAccConc-a

[MAccConc](https://github.com/googleprojectzero/MAccConc) pretvara trke u Linux jezgru, osetljive na vremensko usklađivanje, u ponovljive rasporede pristupa memoriji. Može automatski da nabraja izvršavanja **A-B-A** u dva konteksta ili da omogući analitičaru da zada ograničenja redosleda u terminalskom interfejsu ili grafičkom korisničkom interfejsu. Ovo je eksperimentalni istraživački alat, a ne kompletan fuzzer za konkurentnost: trenutno zahteva LLVM 23+ i zakrpljeno jezgro ovog projekta; alati komandne linije podržavaju dve testne niti, a predloženi sloj za fuzzing korisničkog prostora još nije implementiran.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Prikupljanje tačaka komunikacije između konteksta

Izgradite instrumentirano jezgro sa KASAN povratnim pozivima u režimu outline i zakrpljenom podrškom za KCOV beleženje pristupa memoriji. Datoteka README projekta takođe preporučuje isključivanje optimizacije poziva između braće kako bi stekovi poziva ostali upotrebljivi.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

KASAN režim outline (`asan-instrumentation-with-call-threshold=0`) pretvara instrumentirane pristupe u pozive pomoćnih funkcija. Zakrpe jezgra MAccConc-a isključuju `asan-opt-same-temp` kako se uzastopni pristupi ne bi spajali; isključite i optimizaciju `asan-opt-globals` kada je potrebno da trke nad globalnim promenljivama budu vidljive. KCOV prenosi dobijene zapise u korisnički prostor. Uporedite pristupe iz različitih konteksta izvršavanja i zadržite parove čiji se opsezi bajtova preklapaju i kod kojih bar jedna strana vrši upis; tretirajte `kfree()` kao upis kako bi i promene životnog veka postale kandidati.<sup>[[17]](#references)</sup>

Za rad koji se nastavlja izvan inicijalnog zadatka, poput obrade paketa ili RCU povratnih poziva, podsistem mora da prosledi KCOV oznaku za udaljenu pokrivenost. Udaljeni KCOV nije uključen podrazumevano i ne koristi se automatski za proizvoljan rad u pozadini, pa izostanak prosleđivanja može učiniti stvarnu interakciju nevidljivom.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Prepoznavanje istog dinamičkog pristupa pri svakom pokretanju

Nemojte ponavljati izvršavanje oslanjajući se na konkretnu adresu u hipu, koja se može promeniti posle svake alokacije, niti samo na adresu instrukcije, koja je dvosmislena unutar pomoćnih funkcija kao što su `memcpy()` i `spin_lock()`. MAccConc koristi **trag steka proširen brojačem**: svaki okvir određuje pozvanu funkciju i broj njenog poziva unutar pozivaoca, a poslednji element određuje instrukciju za pristup memoriji. Zapisi SanitizerCoverage-a o ulasku u funkcije i izlasku iz njih omogućavaju korisničkom prostoru da rekonstruiše ovaj dinamički identifikator, koji ostaje stabilan uprkos promenama adresa i nepovezanim promenama toka upravljanja.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Pretvaranje kandidatskih parova u prinudne rasporede

Zakrpљeni `KCOV_SET_DI` ioctl povezuje identifikator pristupa sa dodatnim brojačem sa radnjom nad zajedničkom zastavicom.<sup>[[17]](#references)</sup>

| Radnja | Semantika |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Neposredno pre izabranog pristupa postavlja zastavicu *N* . |
| `DI_STACK_WAIT` | Pre izabranog pristupa, čeka u petlji dok se zastavica *N* ne postavi ili dok ne istekne podešeno vremensko ograničenje. |
| `DI_STACK_WAKE_POST` | Neposredno nakon izabranog pristupa postavlja zastavicu *N* . |

Za delimično ograničenje **A-se-dešava-pre-B** , pridružite `DI_STACK_WAKE_POST` radnji A, a `DI_STACK_WAIT` radnji B, koristeći istu zastavicu. Za potpuno definisan raspored sa dva konteksta, započnite tako što je B blokiran, a zatim neka A probudi B i sačeka na prvoj tački prenosa; B obavlja obrnutu radnju pri sledećem prenosu. Ovo drugo funkcioniše kao determinističko prebacivanje konteksta i koristi ga automatski istraživač A-B-A.<sup>[[17]](#references)</sup>

Minimalna kampanja podrazumeva kompajliranje testnog slučaja sa četiri kuka (`test_setup`, dve funkcije niti i `test_end`) kao deljene biblioteke, prikupljanje traga bez ograničenja, a zatim nabrajanje kandidata A-B-A ili dodavanje ručnih ograničenja oko sumnjivih pristupa.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Vremenska prekoračenja tumačite odvojeno od uspešnih promena redosleda: traženi redosled možda nije moguć jer zaključavanje ili zavisnost od inicijalizacije/objavljivanja sprečava da drugi kontekst dođe do svoje tačke ubacivanja. Imajte na umu i slepe tačke KASAN-a: direktni pristupi steku obično se ne obrađuju kukama, osim ako mogu biti van granica; globalne promenljive se izostavljaju pri podrazumevanoj optimizaciji, a aktuelni kompajleri ne mogu istovremeno da emituju ASAN i TSAN kuke. Konačno, prototip gubi svoj KCOV bafer kada se gostujući sistem sruši, zato sačuvajte nezavisnu konzolu za padove/orakl.<sup>[[17]](#references)</sup>

Za buduće fuzovanje vođeno konkurentnošću, beležite sažetke pristupa memoriji po ulazu ili sistemskom pozivu, uparujte operacije koje bi formirale komunikacione tačke između konteksta, a zatim istražujte samo te kombinacije. Snimci stanja virtuelne mašine stabilizuju globalno stanje i adrese; bez snimaka, metapodaci o mestu alokacije mogu da apstrahuju objekte između pokretanja. Ovo je predloženo proširenje, a ne funkcija aktuelnih korisničkih alata MAccConc.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Introspekcija testnog okruženja: rano otkrivanje površnih fuzera

Kada kampanja zapne, problem često nije u mutatoru, već u **testnom okruženju**. Koristite **introspekciju dostižnosti/pokrivenosti** da biste pronašli funkcije koje su statički dostižne iz cilja fuzovanja, ali se retko ili nikada ne pokrivaju tokom izvršavanja. Te funkcije obično ukazuju na jedan od tri problema.<sup>[[12]](#references)</sup>

- Testno okruženje ulazi u ciljnu funkciju prekasno ili prerano.
- U korpusu početnih primera nedostaje cela porodica funkcionalnosti.
- Cilju je zaista potrebno **drugo testno okruženje** , umesto jednog preopširnog okruženja koje „radi sve“.

Ako koristite radne tokove u stilu OSS-Fuzz / ClusterFuzz, Fuzz Introspector može da uporedi statičku dostižnost sa pokrivenošću tokom izvršavanja i da generiše izveštaje na osnovu vremenski ograničenog pokretanja ili javnog korpusa.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Koristite izveštaj da odlučite da li da dodate novi harness za neproverenu putanju parsera, proširite korpus za određenu funkcionalnost ili razložite monolitni harness na manje ulazne tačke.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Odabir ciljeva za fuzzing i trijaža mutacija na osnovu grafa

Ako već imate **nalaze statičke analize**, **preživele mutacije u testiranju mutacijama** i **izveštaje o pokrivenosti**, nemojte ih trijažirati kao nezavisne liste. Najpre napravite **graf poziva** , označite čvorove **ciklomatskom složenošću**, **dostupnošću iz ulaznih tačaka/nepouzdanih ulaza** i svim spoljnim nalazima, a zatim postavljajte pitanja o grafu.<sup>[[5]](#references)[[6]](#references)</sup>

- Koje funkcije visoke složenosti su dostupne iz nepouzdanih ulaza?
- Koje preživele mutacije se nalaze na putanjama od parsera/rukovalaca do bezbednosno kritičnog koda?
- Koje funkcije predstavljaju arhitektonska uska grla sa neobično velikim **radijusom uticaja**?

Ovim se obično pronalaze bolji ciljevi za fuzzing nego samo na osnovu „najniže pokrivenosti“. Parser/dekoder sa **visokom složenošću** i potvrđenom **dostupnošću spolja** bolji je kandidat za harness nego izolovana interna pomoćna funkcija sa slabom pokrivenošću, ali bez putanje pod kontrolom napadača.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Praktični postupak trijaže

1. Napravite **graf koda** na osnovu baze koda i izdvojite metrike složenosti/grananja za svaku funkciju.
2. Navedite **ulazne tačke** koje prihvataju ulaz pod kontrolom napadača: rukovaoce zahtevima, dekodere, uvoznike, parserе protokola, čitače CLI-ja/datoteka.
3. Pokrenite **upite za putanje** od tih ulaznih tačaka do kandidatskih funkcija da biste razdvojili dostupnu površinu napada od mrtvog koda ili koda dostupnog samo interno.
4. Dajte prioritet čvorovima koji objedinjuju:
   - visoku **ciklomatsku složenost**
   - potvrđenu **dostupnost iz nepouzdanog ulaza**
   - veliki **radijus uticaja** ili mnogo zavisnih elemenata nizvodno
   - potkrepljujuće dokaze, kao što su nalazi **SARIF** , beleške sa revizije ili preživele mutacije
5. Najpre napišite fokusirane harness-e za čvorove s najboljim rezultatima, naročito za **parsere/kodeke** , kao što su dekoderi heksadecimalnog zapisa/Base64/IP adresa/poruka.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Preživele mutacije: ekvivalentne ili one na koje treba reagovati

Testiranje mutacijama često daje predugačak i nepregledan spisak preživelih mutacija. Pre nego što svaku od njih proglasite bezbednosnim propustom, pomoću grafa proverite:

- Da li je mutirana funkcija dostupna iz ulazne tačke pod kontrolom napadača?
- Da li su sve putanje poziva ograničene jačim invarijantama od one koju proverava izmenjena provera?
- Da li se čvor nalazi u mrtvom kodu, logici koja utiče samo na formatiranje ili putanji aritmetike/parsera s velikim uticajem?

Preživele mutacije koje su i dalje nedostupne ili strukturno ograničene često su **ekvivalentni mutanti**. Преживеле случајеве који остају **доступни** и додирују **граничне услове**, **путање преливања/преноса** или **аритметику/парсирање критично за безбедност** треба унапредити у:

- нове фазијске тестне скупове
- директне тестове својстава/инваријанти
- циљане векторе граничних случајева

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Повежите спољне налазе са графом

Ако ваш SAST процес извози **SARIF**, пресликајте налазе на чворове графа према **датотеци и опсегу редова** и употребите граф да проширите процену утицаја.<sup>[[6]](#references)</sup>

- израчунајте **домет утицаја** означене функције
- проверите да ли се налаз налази на некој путањи од улазне тачке
- групишите блиске налазе који се своде на исто уско грло

Ово је корисно при одлучивању да ли треба посветити време фазијском тестирању одређене функције: чвор који је **доступан**, **сложен** и већ има **SAST налазе** често је боља мета од само сложеног чвора до којег не води пут нападача.

Пример радног тока помоћу алатке Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

Кључна методологија је пресек: **сложеност x изложеност x утицај**. Употребите граф да изаберете мете фазијског тестирања са највећом очекиваном безбедносном вредношћу, а затим на основу преживелих мутација одлучите које границе и инваријанте ваш тестни скуп мора да проверава.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Диференцијално фазијско тестирање кодирања криптографских кључева

Почните са исправним серијализованим кључевима или стандардним тест-векторима. Мењајте кодирана поља не нарушавајући дужину и структуру потребну да се досегну путање увоза и операција, а затим исте бајтове проследите независним имплементацијама. Упоредите прихватање и грешке. За насумичне потписе и шифротексте потребни су оракули исправности, а не поређење бајт по бајт: проверите потписе или упоредите заједничке тајне добијене у повратном циклусу инкапсулације/декапсулације. Тест-вектори утврђују усклађеност за познате случајеве; диференцијална мутација испитује неисправна кодирања изван њих.<sup>[[23]](#references)[[26]](#references)</sup>

За ове формате кључева користите оракуле специфичне за формат:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Проширени кључеви за потписивање ML-DSA:** мењајте упаковане коефицијенте `s1` или `s2` тако да буду изван `[-η, η]`, а да кључ и даље може да се рашчлани. Проверите да ли увоз или потписивање одбијају такав кључ и да ли се било који добијени потпис може проверити. Саме разлике у прихватању нису кршење стандарда, јер FIPS 204 не захтева додатне провере приватног кључа. Погледајте [механизам условног цурења](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **Парови кључева ML-KEM:** разликујте обавезне провере кључа за инкапсулацију и улаза за декапсулацију од опционе провере узајамне доследности (PCT) увезеног пара. Извршите инкапсулацију јавним кључем, декапсулацију приватним кључем и упоредите заједничке тајне; неслагање може да прекине шифровану комуникацију чак и када појединачни кључеви прођу провере улаза. Проверите да ли API проверава улазе током операције или засебним позивом; libcrux нуди `validate_public_key(pk)` и `validate_private_key(sk, ct)`, које не замењују PCT.
- **Сирови кључеви XMSS/XMSSMT:** тестирајте повратну конверзију серијализованих кључева за **потписивање и верификацију** у различитим скуповима параметара, а не само операције са кључевима у меморији. XMSS и XMSSMT имају засебне четворобајтне OID просторе имена, па парсер који се ослања само на OID и прво испробава XMSS може погрешно да класификује XMSSMT кључ са истим OID-ом и одбије његов увоз. Пријављени парсер RustCrypto-а указује на проблем интероперабилности/доступности, а не на фалсификовање потписа.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Фазинг у Go-у помоћу gosentry-ја: снажнији механизам, типизовани улази и диференцијалне провере

Ако циљни програм у Go-у већ има изворни тестни оквир `testing.F`, практичан пут за надоградњу је покретање истог тестног оквира помоћу алатке [gosentry](https://github.com/trailofbits/gosentry), форкованог ланца алата за Go који задржава `go test -fuzz`, али мења позадински механизам у **LibAFL**.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Ово је корисно када изворни Go фазер запне на **сложеним поређењима**, **типизованим улазима** или **форматима са сложеним парсирањем**. Методологија остаје иста:

- Наставите да користите `f.Add(...)` за почетне примере и `f.Fuzz(...)` за повратни позив.
- Поново користите исти тестни оквир, али га покрените помоћу gosentry-јевог извршног фајла `go` уместо стандардног ланца алата.
- Третирајте резултујућу кампању као уобичајено покретање вођено покривеношћу, али уз распоређивање/мутације LibAFL-а и боље пратеће детекторе.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Претворите неприметне отказе у налазе фазинг тестирања

Чест проблем у безбедносним проценама Go програма јесте то што опасно понашање често подразумевано **не** изазива пад. Уз gosentry можете да претворите неколико класа „лоших, али неприметних“ стања у налазе.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` да би изабране путање за евидентирање/грешке деловале као падови (корисно за путање кода налик `log.Fatal`, које би иначе само забележиле поруку и наставиле рад).
- `--catch-races=true` да бисте поново покренули новооткривене уносе из реда помоћу Go детектора трка.
- `--catch-leaks=true` да бисте поново покренули нове уносе из реда помоћу `goleak` и зауставили рад при откривању цурења горутина.
- Механизам LibAFL-а за обраду заглављивања бележи **бесконачне петље / веома споре улазе** као налазе фазинг тестирања, уместо да их одбаци као истек времена.
- Провере прекорачења аритметичког опсега су подразумевано уграђене, а доступне су и опционе провере скраћивања помоћу инструментације налик go-panikint-у.

Ово је посебно драгоцено за циљне програме код којих се безбедносни утицај испољава као **грешка парсера без панике**, **грешка конкурентности** или **заглављивање које омогућава само DoS** , а не као оштећење меморије.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Фазинг који узима у обзир структуре за типизоване Go API-је

Изворни Go фазинг углавном очекује скаларне вредности као што су `[]byte`, `string` и бројеви. Ако код који се тестира обрађује типизоване објекте, gosentry може директно да врши фазинг над **сложеним вредностима** (структурама, срезовима, низовима, показивачима), уз истовремено мутирање основних бајтова.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Користите ово када би прављење лажног формата преноса само за фазинг сакрило логичке грешке иза кода за парсирање који постоји само у тестном оквиру. За диференцијалне кампање или кампање засноване на граматици, оставите улаз тестног оквира као један `[]byte` или `string` и парсирајте га унутар повратног позива.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Фазинг заснован на граматици за парсере и протоколске улазе

За парсере, формате и улазне језике, gosentry може да покреће **фазинг граматике Nautilus** над LibAFL-ом. Граматика је JSON низ продукционих правила, а тестни оквир би обично требало да прихвата један аргумент типа `[]byte` или `string`.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Напомене о методологији:

- Користите режим граматике када мутације на нивоу бајтова углавном не прођу ране синтаксне провере.
- Usmerite gramatiku na **podskup jezika/protokola relevantan za bezbednost** , umesto da modelujete celu specifikaciju.
- Koristite velike granične vrednosti u terminalima/neterminalima da biste opteretili rubne slučajeve celobrojnih vrednosti, dužina i mašina stanja.
- Režim gramatike održava ulaze validnim prema gramatici, ali cilj i dalje prima **bajtove/nizove**, tako da provera parsiranja i semantike ostaje unutar koda nad kojim se vrši fuzzing.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Difuzno fuzz testiranje: upoređujte implementacije, ne samo padove

Snažan pristup u Go ekosistemima je **difuzno fuzz testiranje zasnovano na gramatici**: generišite validne strukturirane ulaze i prosledite ih dvama parserima, klijentima ili mehanizmima za promenu stanja.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Sledeće tretirajte kao nalaze:

- jedna implementacija izaziva paniku, dok druga ispravno odbija ulaz
- nepodudaranje u tome da li je ulaz prihvaćen ili odbijen
- različita stabla parsiranja ili dekodirani objekti
- različite promene stanja, nonce vrednosti, stanja računa ili koreni stanja

Ovo je praktičan način da se otkriju **nepodudaranja u konsenzusu**, **dvosmislenost parsera** i **odstupanja implementacije od specifikacije** , koja običan fuzzing usmeren samo na padove često propušta.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Ponovo upotrebite korpus kampanje za izveštavanje o pokrivenosti

Nakon kampanje, ponovo pokrenite sačuvani red korpusa da biste generisali Go izveštaj o pokrivenosti, bez potrebe da ručno izvozite poseban korpus.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Pokrenite komandu iz **istog paketa** i sa **istim ciljem `-fuzz`** kako bi gosentry pronašao odgovarajuće keširano stanje kampanje.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Mutaciono fuzz testiranje gramatike](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [AFL++: detaljan vodič kroz fuzz testiranje](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet pet godina kasnije: fuzz testiranje protokola vođeno pokrivenošću](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark pretvara kod u grafove](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Go-u je nedostajala polovina alata za fuzz testiranje. Izmenili smo alatni lanac da to rešimo.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: brz greybox fuzzer za protokole mreže sa stanjem, koji koristi snimke](https://arxiv.org/abs/2202.03643)
- [10] [Bez gramatike nema problema: ka fuzz testiranju jezgra Linuxa bez opisa sistemskih poziva](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: ефикасно фази тестирање помоћу прилагодљивих и променљивих снимака стања](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [AFL++ LLVM инструментација: покривеност путања и позивалаца](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Предиктивно фази тестирање осетљиво на контекст](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Блог о офанзивној безбедности за Android — фази тестирање Binder-а](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [LKL фази тестер за Android Binder — документација за изградњу и регресионе семплове](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: истраживање услова трке у језгру Linux-а помоћу контролисаног преплитања приступа меморији](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: покривеност кода за фази тестирање](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Проширена синтакса имена датотека CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Безбедносно обавештење компаније Doyensec: CFITSIO, четврти квартал 2025.](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Фази тестирање проширене синтаксе имена датотека CFITSIO: 16 рањивости меморијске безбедности и тријажа уз помоћ Codex-а](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Диференцијално фази тестирање криптографије](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: стандард за механизам инкапсулације кључа заснован на модуларној решетки](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [Грешка при рашчлањивању XMSSMT OID-а — проблем RustCrypto #1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Стање имплементација постквантне криптографије](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [До CVE-2026-9539 помоћу снимака стања](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero — фази тестери против вештачке интелигенције: поређење Fuzzilli-ја и BigSleep-а на JavaScript машинама](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
