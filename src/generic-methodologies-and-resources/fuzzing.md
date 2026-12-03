# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Fuzzing-metodologie

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Mutasionele grammatika-fuzzing: dekking teenoor semantiek

In **mutasionele grammatika-fuzzing** word invoere gemuteer terwyl hulle **grammatika-geldig** bly. In dekkinggestuurde modus word slegs monsters wat **nuwe dekking** aktiveer, as korpussaad gestoor. Vir **taalteikens** (ontleders, interpreteerders, enjins) kan dit foute miskyk wat **semantiese/datavloeikettings** vereis, waar die uitvoer van een konstruksie die invoer van ’n ander word.<sup>[[1]](#references)</sup>

**Foutmodus:** die fuzzer vind saad wat afsonderlik `document()` en `generate-id()` (of soortgelyke primitiewe) oefen, maar **behou nie die gekoppelde datavloei nie**; daarom word die monster wat “nader aan die fout” is, weggegooi omdat dit nie dekking byvoeg nie. Met **3+ afhanklike stappe** raak ewekansige herkombinasie duur, en dekkingterugvoer stuur nie die soektog nie.<sup>[[1]](#references)</sup>

**Gevolg:** oorweeg vir grammatikas met baie afhanklikhede om **mutasionele en generatiewe fases te hibridiseer** of om generering te bevoordeel wat **funksiekettings** gebruik (nie net dekking nie).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Slaggate met korpusdiversiteit

Dekkinggestuurde mutasie is **gierig**: ’n monster met nuwe dekking word onmiddellik gestoor en behou dikwels groot, onveranderde dele. Met verloop van tyd word korpusse **byna duplikate** met min strukturele diversiteit. Aggressiewe minimalisering kan nuttige konteks verwyder; ’n praktiese kompromie is dus **grammatika-bewuste minimalisering** wat **ná ’n minimum token-drempel stop** (verminder geraas terwyl genoeg omliggende struktuur behoue bly om mutasievriendelik te wees).<sup>[[1]](#references)</sup>

’n Praktiese korpusreël vir mutasionele fuzzing is: **verkies ’n klein stel struktureel verskillende sade wat dekking maksimeer** bo ’n groot hoop byna duplikate. In die praktyk beteken dit gewoonlik die volgende.<sup>[[1]](#references)[[3]](#references)</sup>

- Begin met **werklike monsters** (openbare korpusse, webkruiping, vasgelegde verkeer, lêerstelle uit die teikenekosisteem).
- Distilleer hulle met **dekkinggebaseerde korpusminimalisering** in plaas daarvan om elke geldige monster te behou.
- Hou sade **klein genoeg** sodat mutasies op betekenisvolle velde beland, eerder as om die meeste siklusse aan irrelevante grepe te bestee.
- Voer korpusminimalisering weer uit ná groot veranderinge aan die harnas/instrumentasie, omdat die “beste” korpus verander wanneer bereikbaarheid verander.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Groot gegenereerde programme en tydsverloopvooroordeel

Vir fuzzing van samestellers en interpreteerders moet ’n invoer dalk ’n **drempel vir die grootte van gegenereerde kode** oorskry, eerder as ’n nuwe ontledervertakking. In die V8-[voorbeeld van die offset vir ’n uitsonderingshanteerder](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size) moes ’n geldige toetssaak meer as 256 MiB bytekode bevat voordat die afgekapte hanteerder-offset saak gemaak het. Herhaalde `yield*`-konstruksies kon daardie grens bereik, maar die samestelling van die toetssaak het sekondes op ’n ontfoutingsbou geneem. Voorkeure vir klein invoere en kort uitvoeringstydlimiete kan hierdie klas benadeel, selfs wanneer grammatikadekking hoog is. Wanneer gepakte offsets of ander lengtesensitiewe metadata geoudit word, moet drempels vir grootte en die tydsbeperkingsbeleid afsonderlik oorweeg word; hierdie veldtogadvies is ’n afleiding uit die gerapporteerde foutmodus.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Vergelykingsbewuste mutasie vir towerwaardes

’n Algemene rede waarom fuzzers vasval, is nie sintaksis nie, maar **moeilike vergelykings**: magiese grepe, lengtekontroles, enum-stringe, kontrolesomme of parser-verstuurwaardes wat deur `memcmp`, skakeltabelle of opeenvolgende vergelykings beskerm word. Suiwer ewekansige mutasie mors siklusse deur hierdie waardes greep vir greep te probeer raai.

Gebruik vir hierdie teikens **vergelykingnasporing** (byvoorbeeld AFL++ `CMPLOG` / Redqueen-styl werkvloeie), sodat die fuzzer operande van mislukte vergelykings kan waarneem en mutasies kan stuur na waardes wat daaraan voldoen.<sup>[[3]](#references)</sup>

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

**Praktiese wenke:**

- Dit is veral nuttig wanneer die teiken diep logika agter **lêerhandtekeninge**, **protokolwerkwoorde**, **tipeetikette** of **weergawe-afhanklike kenmerkbisse** plaas.
- Kombineer dit met **woordeboeke** wat uit werklike voorbeelde, protokolspesifikasies of ontfoutingslogboeke saamgestel is. ’n Klein woordeboek met grammatikatokens, deelname, werkwoorde en skeidingstekens is dikwels nuttiger as ’n enorme algemene woordelys.
- As die teiken baie opeenvolgende kontroles uitvoer, los eers die vroegste “magiese” vergelykings op en verklein dan weer die resulterende korpus, sodat latere stadiums met reeds geldige voorvoegsels begin.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Fuzzing van lêer-API's wat ’n lêernaamtaal versteek

’n Parameter met die naam `filename`, `path` of `URL` kan ’n toegangspunt vir ’n interpreteerder wees, eerder as ’n letterlike lêersoektog. CFITSIO se Extended Filename Syntax (EFS) evalueer byvoorbeeld hakie-keuses, ry-/piekseluitdrukkings, berekende kolomme, histogramme en transformasies voordat die oopgemaakte objek teruggestuur word; sommige vorme skep ook tydelike kopieë. Klassifiseer tydens kartering van die aanvalsvlak elke oopmaak-/invoer-API as **letterlike pad** of **geïnterpreteerde pad**, en fuzz dan die produksie-toegangspunt wat toepassings werklik aanroep.<sup>[[20]](#references)[[22]](#references)</sup>

Sien [Klein lêernaam-tale as SSRF-/lêerprimitiewe](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs) vir die gevolglike SSRF-, lêerkopieer- en protokolhanteerderprimitiewe—en veiliger API's vir letterlike paaie.<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Hou die onderliggende objek apart van die gefuzzde program

Wanneer die grammatika in ’n lêernaamsuffix voorkom, mis die parser as jy net die grepe van die verwysde lêer verander. ’n Klein toetsprogram kan eerder een toetsgeval as ’n string lees en dit aan die geïnterpreteerde oopmaak-API deurgee; die CFITSIO-veldtog het die meeste EFS-parsers en -evalueerders bereik deur `fits_open_file()` in leesalleenmodus aan te roep. Hou geldige onderliggende lêers apart beskikbaar, sodat mutasies op die keuse-/uitdrukkingsgrammatika kan fokus eerder as om die basispad aanhoudend te beskadig.<sup>[[22]](#references)</sup>

Gebruik saadwaardes wat elk ’n ander grammatikafamilie bereik, en lei dan ’n kompakte woordeboek uit sowel die spesifikasie as die bronkode van die leksikale ontleder/parser af. As dekking vasval terwyl invoere herhaaldelik in dieselfde sintaksisfoutpad misluk, bewaar geldige voorvoegsels en voeg skeidingstekens, operatore, sleutelwoorde, funksiename en verteenwoordigende veldname by, eerder as om bloot die tyd vir ewekansige mutasies te verleng.<sup>[[22]](#references)</sup>

Voer die toetsprogram met die grammatikawoordeboek uit, byvoorbeeld:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Beperk newe-effekte van die “leesalleen”-toetsprogram

’n Leesalleenvlag in ’n biblioteek waarborg nie ’n toetsgeval sonder newe-effekte nie: die lêernaamtaal kan die invoer herskryf, uitvoerlêers skep of tydelike objekte materialiseer. Die CFITSIO-veldtog het aanvanklik saadlêers vernietig en onverwagte lêers oral in die lêerstelsel agtergelaat, daarom was opruiming en isolasie nodig.<sup>[[22]](#references)</sup>

- Gee elke werker ’n weggooibare werkgids en ’n private tydelike gids.
- Stel kopieë van kanonieke onderliggende lêers beskikbaar; moet nooit toelaat dat die teiken die enigste kopie in die korpus verander nie.
- Deaktiveer netwerktoegang tensy afgeleë agterkante die beoogde teiken is, en beperk skryfbare paaie met ’n houer, monteernaamruimte of ’n soortgelyke sandbox.
- Stel die gids ná elke uitvoering of werkerbondel terug en behandel onverwagte lêerstelselveranderings as bykomende bevindings.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Omval-na-regstelling-na-fuzzing-siklus

Groepeer omvalle voordat jy dit herstel, sodat duisende artefakte nie duisende regstellingstake word nie. In die CFITSIO-assessering het AFLTriage die aanvanklike stel omvalle tot ’n paar grondoorsake verminder; die gevolglike sekuriteitsadvies toon duidelike foute, waaronder verkeerde kontroles van bestemmingsgroottes, verouderde wysers ná `realloc()`, rekenkundige foute en onveilige opruimingsroetes in die ontleder.<sup>[[21]](#references)[[22]](#references)</sup>

1. Minimaliseer ’n verteenwoordigende invoer vir elke groep en reproduseer dit met AddressSanitizer.
2. Teken die presiese foutiewe toegang, bronligging, toewysings-/vrystellingsgeskiedenis en ontledertoestand aan wat die invariant ongeldig gemaak het.
3. Pas een kandidaatregstelling met ’n nou afgebakende omvang toe en bou dit weer met dieselfde dekking- en sanitizer-instrumentasie.
4. Speel die oorspronklike reproduseerder **en elke invoer in sy groep** weer af; aktiveer ook lekbespeuring, want ’n geheueveiligheidsregstelling kan eienaarskap op ’n foutroete benadeel.
5. Voer funksionele toetse met werklike lêers uit, en hervat dan vanaf die opgehoopte tou (of voer daardie tou weer in as die enjin ’n nuwe afvoergids ná veranderinge aan die binêre lêer vereis).
6. Herhaal: wanneer die eerste oppervlakkige omval verwyder word, kan bestaande sade dikwels ’n dieper ontledertoestand bereik.

’n LLM kan stap 2 versnel en ’n konsep vir stap 3 opstel wanneer dit die omvalinvoer, sanitizer-verslag, toetsomhulsel en relevante bronkode ontvang, maar sy regstelling bly onbetroubaar. Die sanitizer-hertoets en regressiekontroles—nie die model se verduideliking nie—bepaal of die herstel aanvaar word.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Ryker terugvoer wanneer randdekking verskillende paaie laat saamsmelt

Gewone randdekking kan nie twee uitvoerings onderskei wat dieselfde hulpfunksie via verskillende aanroepers deurloop of verskillende takkombinasies binne ’n funksie volg nie. Dit is belangrik by gedeelde dekodeerders, protokolversenders en tolk-hulpfunksies waar die **roete** na ’n rand die aktiewe toestand bepaal. Dit is ook gevaarlik om elke aanroepkonteks op ’n naïewe manier na te spoor: die dekkingskaart en tou kan geweldig groot word. Navorsing oor konteksgevoelige fuzzing beveel dus aan om slegs belowende kontekste te verfyn, eerder as om die hele oproepgrafiek as konteksgevoelig te behandel.<sup>[[14]](#references)</sup>

Onlangse AFL++-bouweergawes bied **Ball-Larus-paddekking per funksie** benewens gewone randdekking. Dit ken ’n kenmerk toe aan elke asikliese pad deur ’n funksie; terugrande van lusse word verwyder, sodat hierdie terugvoer takkombinasies onderskei, maar **nie die aantal lusiterasies nie**. Begin met die ontspanne vlak `1` en beperk strenger modusse dan tot verdagte ontleder-/toestandsmasjienkode, want die aantal paaie kan eksponensieel toeneem.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

Vir ’n hulpfunksie wat vanaf baie sekuriteitsrelevante plekke aangeroep word, kan LTO-modus elke funksiepad met sy onmiddellike aanroepplek kombineer:<sup>[[13]](#references)</sup>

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

**Veldtogriglyne:** pas ryker terugvoer versigtig toe en hou die koste daarvan vir die dekkingskaart en tou dop.<sup>[[13]](#references)[[14]](#references)</sup>

- Voer ’n gewone randdekkingsinstansie parallel uit; ryker terugvoer is slegs nuttig as die bykomende koste van die tou/kaart nie die aantal uitvoerings per sekonde benadeel nie.
- Gebruik `AFL_LLVM_ALLOWLIST` om pad-/aanroepinstrumentasie te beperk wanneer groot biblioteke met baie sjabloonkode of generiese nutsprogramkode die kaart oorheers.
- Funksies met buitensporig baie asikliese paaie kan deur AFL++ oorgeslaan word; waarskuwings tydens samestelling dui daarop dat die teiken op die toelaatlys geplaas moet word of dat ’n minder streng vlak nodig is.
- Caller + path-dekking ondersteun net een oproeperdiepte. Moenie dit met dieper konteksstapels kombineer nie.
- Pad-ID’s kan tussen groot LLVM-weergawes verander. Hou die gereedskapketting vir ’n veldtog onveranderd en moenie PATH-gebaseerde korpusse sinkroniseer asof hul kenmerk-ID’s stabiel tussen bouwe is nie.
- Hierdie terugvoer vul `CMPLOG` aan: vergelykingnasporing bepaal **watter waarde ’n kontrole slaag**, terwyl pad-/oproepert terugvoer behou **watter roete- en vertakkingskombinasie dit bereik het**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Toestandbewuste fuzzing: Reekse is saadjies

Vir **protokolle**, **geverifieerde werkvloeie** en **meerfase-ontleders** is die interessante eenheid dikwels nie ’n enkele blok data nie, maar ’n **boodskapreeks**. Om die hele transkripsie in een lêer saam te voeg en dit blindelings te muteer, is gewoonlik ondoeltreffend omdat die fuzzer elke stap ewe veel muteer, selfs wanneer net die latere boodskap die kwesbare toestand bereik.<sup>[[4]](#references)</sup>

’n Doeltreffender patroon is om die **reeks self as die saad te behandel** en **waarneembare toestand** (antwoordkodes, protokoltoestande, ontlederfases, teruggekeerde objekttipes) as bykomende terugvoer te gebruik.<sup>[[4]](#references)</sup>

- Hou **geldige voorvoegselboodskappe** onveranderd en fokus mutasies op die boodskap wat **die oorgang aandryf** .
- Kas identifiseerders en bedienergegenereerde waardes uit vorige antwoorde wanneer die volgende stap daarvan afhang.
- Verkies mutasie/saamvoeging per boodskap bo die mutasie van die hele geserialiseerde transkripsie as ’n ondeursigtige blok data.
- As die protokol betekenisvolle antwoordkodes blootlê, gebruik hulle as ’n **goedkoop toestandsorakel** om reekse wat verder vorder, voorkeur te gee.

Dit is dieselfde rede waarom geverifieerde foute, versteekte oorgange of ontlederfoute wat “slegs ná handdruk” voorkom, dikwels deur gewone lêerstyl-fuzzing gemis word: die fuzzer moet **volgorde, toestand en afhanklikhede** behou, nie net die struktuur nie.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: fuzzing van ’n bestuurder met verskeie kliënte

Hoë randdekking kan steeds IPC-bestuurderfoute mis, omdat dekking nie **objekeienaarskap, verwysingtellings, hangende boodskappe, opruimvolgorde of draadvervlegtings** beskryf nie. Die bladsy oor [Android Binder IPC se interne werking](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) behandel die bestuurder se objekmodel; hierdie voorbeeld fokus op die fuzzer-harnas. Android Binder is ’n nuttige model: dit is nie genoeg om beide die toekenning- en vrymaakpaaie te bereik as die fuzzer nie verskeie prosesse die vereiste volgorde kan laat volg wanneer hulle op dieselfde kernobjek werk nie.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Modelleer die protokol, nie geïsoleerde `ioctl`-buffers nie

Stel ’n toetsgeval voor as ’n geordende grammatika van **kliëntidentiteit + bewerking + gestruktureerde argumente**. Die Binder LKL-fuzzer gebruik protobuf en `libprotobuf-mutator`, met een volgehoue konteksbestuurderkliënt en twee gewone kliënte. ’n Semantiese harnas behou dan die verwantskappe wat blinde greepmutasie sou vernietig.<sup>[[15]](#references)</sup>

- Kas waardes wat deur vroeëre bewerkings teruggestuur word. `BC_FREE_BUFFER` moet byvoorbeeld ’n transaksiebufferwyser hergebruik wat deur ’n vorige `ioctl` teruggestuur is.
- Genereer geldige verstekantwoorde sodat sinchroniese transaksies kan voltooi en latere bewerkings bereikbaar bly.
- Verwerp onmoontlike oorgange, soos transaksies na jouself of verskeie hangende transaksies na dieselfde teiken.
- Hou enkelvoudige bootstrap-toestand buite die terugstelling per invoer. Binder laat slegs een `BINDER_SET_CONTEXT_MGR`-registrasie per selflaai toe, dus sal dit latere invoere ongeldig maak as daardie kliënt herhaaldelik vernietig en herskep word.

’n Nuttige sjabloon vir ’n lewensduurwedloop is om een kliënt ’n objek te laat oordra, draad- of prosesopruiming te begin, en terselfdertyd die ontvangende kliënt die transaksiebuffer te laat vrystel. In die CVE-2020-0423-voorbeeld kon ’n `BINDER_TYPE_WEAK_BINDER`-oordrag, gevolg deur `BINDER_THREAD_EXIT` wat met `BC_FREE_BUFFER` meeding, ’n ingebedde `binder_work` bevry terwyl die uittredende draad se opruimingspad dit steeds gebruik het.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Herstel beheerde interleavings in ’n gebruikersruimte-kern

[Linux Kernel Library (LKL)](https://github.com/lkl/linux) skakel die werklike kernkode by ’n gebruikersruimte-harnas in en stel sy stelseloproep-koppelvlak deur middel van `lkl_syscall` beskikbaar. Dit maak dit maklik om protobuf-toestand, dekking en KASAN in een proses te koördineer. LKL laat normaalweg egter ’n stelseloproep loop sonder dat ’n ander kerndraad dit onderbreek. Voeg vir wedloopveldtogte `schedule()`-punte rondom gekose sluit-/ontsluit- en lewensduurgreense in, en laat die harnas dan lukraak die volgende kliënt by elke oorhandigingspunt kies. Hou hierdie punte doelgerig, want elkeen vergroot die soekruimte vir skedulering. Die ewekansige skeduleerder wat die navorsers beskryf, is **nie** deel van die stroomop-Binder-fuzzer nie.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Bou en speel geserialiseerde regressiesaadwaardes weer af

Die stroomop-harnas pen ’n versoenbare `libprotobuf-mutator` vas, aktiveer LKL-fuzzing-instrumentasie en KASAN met `LKL_FUZZING=1`, en aktiveer `CONFIG_MMU` vir Binder met `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Nadat jy ’n doelbewus kwesbare hersiening uitgeboek of die stroomop gedokumenteerde terugrolpleisters toegepas het, kan ’n geserialiseerde saad die volledige toestandsoorgang met veelvuldige kliënte reproduseer sonder dat jy dit in ’n ad hoc C-konsepproof hoef te rekonstrueer:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Beskou die gevolglike KASAN-gebruik-na-vrystelling as bevestiging dat die saad die kwesbare lewensduurpad bereik het. Dit demonstreer **nie** die latere primitiewe wat nodig is vir kernkode-uitvoering of voorregte-eskalasie nie.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Diversiteitstruuk op ’n enkele masjien (Jackalope-styl)

’n Praktiese manier om **generatiewe nuutheid** met **hergebruik van dekking** te kombineer, is om **kortlewende werkers te herbegin** teen ’n aanhoudende bediener. Elke werker begin met ’n leë korpus, sinkroniseer ná `T` sekondes, loop nog `T` sekondes met die gekombineerde korpus, sinkroniseer weer en sluit dan af. Dit lewer **vars strukture met elke generasie** op, terwyl dit steeds opgehoopte dekking benut.<sup>[[1]](#references)[[2]](#references)</sup>

**Bediener:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Opeenvolgende werkers (voorbeeldlus):**

<details>
<summary>Jackalope-werker-herbeginlus</summary>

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

**Notas:**

- `-in empty` dwing ’n **vars korpus** vir elke generasie af.
- `-server_update_interval T` benader **vertraagde sinkronisering** (eers nuutheid, later hergebruik).
- In grammatikavervalsingsmodus word **aanvanklike bedienersinkronisering by verstek oorgeslaan** (geen behoefte aan `-skip_initial_server_sync` nie).
- Optimale `T` is **teikenaĬanklik**; dit werk gewoonlik die beste om oor te skakel nadat die werker die meeste “maklike” dekking gevind het.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Momentopnamevervanging vir teikens wat moeilik is om te harnas

Wanneer die kode wat jy wil toets eers bereikbaar word **ná ’n groot opstelkoste** (om ’n VM te begin, ’n aanmelding te voltooi, ’n pakkie te ontvang, ’n houer te ontleed, ’n diens te inisialiseer), is **momentopnamevervanging** ’n nuttige alternatief: neem ’n momentopname van die gereedstaande proses- of VM-toestand, voer elke toetsgeval in die teiken se invoerpad in, voer uit tot ’n ineenstorting/tydverstryking, en herstel die momentopname. Dit vermy die herhaling van inisialisering of protokolvoorvoegsels en is nuttig vir **netwerkdienste**, **firmware**, **aanvalsoppervlakke ná verifikasie** en **slegs-binêre teikens**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Voer die teiken uit totdat die interessante toestand gereed is.
2. Neem op daardie punt ’n momentopname van **geheue + registers** .
3. Skryf vir elke toetsgeval die gemuteerde invoer direk na die relevante gasheer-/prosesbuffer.
4. Voer uit tot ’n ineenstorting/tydverstryking/terugstelling.
5. Herstel die momentopname; vir VM-teikens, herstel slegs die **gewysigde bladsye** wanneer dit ondersteun word, en herhaal dan.

Plaas die momentopname so na as prakties moontlik aan die eerste duur ontleed-/versendingstap, soos ná ’n `recv`/`read` of pakkie-deserialiseringspunt, en teken die invoerbuffer aan wat die teiken gebruik. Dit volg die beginsel van aanpasbare plasing: skuif die momentopname dieper in die invoerverwerking in om herhaalde werk te vermy.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Inkrementele momentopnames vir protokoltoestande

’n Vaste momentopname vermy opstelkoste, maar verken nie vanself oorgange wat verskeie geldige boodskappe vereis nie. ’n LibAFL-Qemu-harnas kan skrywes na ’n protokoltoestandsveld dophou en ’n nuwe momentopname stoor wanneer die toestand verander. In die [libslirp TCP-harnas](https://github.com/quarkslab/slirp_snapshots_stateful) hou dit `tcpcb.t_state` dop, bereken dit ’n hash van die toestand en antwoordvlae om duplikaatmomentopnames te verwyder, en stoor dit gewysigde bladsye relatief tot ’n ouermomentopname. Voordat die volgende gestruktureerde boodskap gemuteer word, herstel dit die geselekteerde momentopname via sy ouerketting. Die toetsgeval hou ’n `SnapshotId` en gegenereerde invoergrepe (`gen_bytes`) by; die momentopnamebestuurder volg die ouerverhouding wat vir herspeel nodig is.<sup>[[27]](#references)[[28]](#references)</sup>

LibAFL-Qemu se gebruikersmodus-`SnapshotModule` stoor afbeeldings en teikengeheue, maar nie SVE-registers nie; bewaar dit afsonderlik wanneer nodig. Die beskryfde bestuurder ondersteun een wortelmomentopnameboom en kan nie momentopname-ID’s tussen werkers deel nie. Sy mult momentopnamemodus kan ook nie QASAN-skadutoestand direk hergebruik nie. Vir vanlyn triage, rekonstrueer die invoerketting in ’n afsonderlike geïnstrumenteerde proses. Wanneer `AsanHostModule` en `DrCovModule` gebruik word, voer `fuzzer.evaluate_input` die vereiste `pre_exec`/`post_exec`-terugroepe uit; `qemu.run` alleen doen dit nie.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Vang logiese ringbuffer-oorlesings op

’n Leesaksie verby ’n buffer se *geldige-data-telling* kan binne sy gasheertoewysing bly en gewone ASAN ontglip. Die [libslirp-voorbeeld van dringende data](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) laat ook ’n ongetekende greeptelling onderloop. Wanneer die bron beskikbaar is, kan instrumentering vir getekende/ongtekende heelgetaloorloop daardie newe-effek opspoor; onderskei doelbewuste TCP-volgnommeromvou voordat verslae onderdruk word. ’n Sterker voorgestelde orakel is om die pasgemaakte ringtoewysing te vergiftig, slegs geldige reekse te ontvergiftig soos sy interne toewyser vorder, en vrygestelde reekse weer te vergiftig. LibAFL-Qemu bied ’n ASAN-vergiftigings-API vir teikens waar broninstrumentering onprakties is.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Linux-kernrasse verken met MAccConc

[MAccConc](https://github.com/googleprojectzero/MAccConc) verander tydsberekeningsensitiewe Linux-kernrasse in herhaalbare geheuetoegangskedules. Dit kan tweekonteks-**A-B-A** -uitvoerings outomaties opsom, of ’n ontleder toelaat om volgordebeperkings in ’n terminaal-UI/GUI af te dwing. Dit is eksperimentele navorsingsnutsgoed eerder as ’n volledige gelyktydigheidsfuzzer: dit benodig tans LLVM 23+ en die projek se gelapte kern, en die opdragreëlnutsgoed ondersteun twee toetstrings, en die voorgestelde gebruikersruimte-fuzzinglaag is nie geïmplementeer nie.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Versamel kommunikasiepunte tussen kontekste

Bou die geïnstrumenteerde kern met KASAN-omlynterugroepe en die gelapte KCOV-geheue-opnamesteun. Die projek se README beveel ook aan dat optimalisering van sibbeloproepe afgeskakel word sodat oproepstapels bruikbaar bly.<sup>[[17]](#references)[[18]](#references)</sup>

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

KASAN-omlynmodus (`asan-instrumentation-with-call-threshold=0`) omskep geïnstrumenteerde toegange in helper-oproepe. Die MAccConc-kernpleisters skakel `asan-opt-same-temp` af sodat opeenvolgende toegange nie saamgevoeg word nie; skakel ook die `asan-opt-globals`-optimalisering af wanneer resies oor globale veranderlikes sigbaar moet wees. KCOV dra die resulterende rekords na gebruikersruimte oor. Vergelyk toegange uit verskillende uitvoeringskontekste en behou pare waarvan die greepgebiede oorvleuel en waar minstens een kant skryf; modelleer `kfree()` as ’n skryfbewerking sodat lewensduuroorgange ook kandidate word.<sup>[[17]](#references)</sup>

Vir werk wat buite die aanvanklike taak voortgaan, soos pakkieverwerking of RCU-terugroepe, moet die substelsel ’n KCOV-afstanddekkinghandvatsel propageer. Opstroom-afstand-KCOV is opsioneel en is nie outomaties beskikbaar vir arbitrêre agtergrondwerk nie; ontbrekende propagering kan dus ’n werklike interaksie onsigbaar maak.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Identifiseer dieselfde dinamiese toegang in elke lopie

Moenie herspeel teen ’n konkrete hoopadres nie, wat ná elke toewysing kan verander, of slegs teen ’n instruksieadres nie, wat dubbelsinnig is binne helpers soos `memcpy()` en `spin_lock()`. MAccConc gebruik ’n **telgetal-verrykte stapelspoor**: elke raamwerk identifiseer ’n opgeroepte funksie plus die aantal aanroepe binne sy oproeper, en die laaste element identifiseer die geheuetoegangsinstruksie. SanitizerCoverage-funksie-ingang-/uitgangsrekords stel gebruikersruimte in staat om hierdie dinamiese identifiseerder te rekonstrueer, wat stabiel bly ondanks adresveranderinge en onverwante beheervloeigeraas.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Skakel kandidaatpare om in afgedwonge skedules

Die gelapte `KCOV_SET_DI`-ioctl assosieer ’n toegangidentifiseerder met ’n bygevoegde telling met ’n handeling met ’n gedeelde vlag.<sup>[[17]](#references)</sup>

| Handeling | Semantiek |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Stel vlag *N* onmiddellik voor die geselekteerde toegang. |
| `DI_STACK_WAIT` | Wag voor die geselekteerde toegang in ’n lus totdat vlag *N* gestel is of die ingestelde limiet verstryk. |
| `DI_STACK_WAKE_POST` | Stel vlag *N* onmiddellik ná die geselekteerde toegang. |

Vir ’n gedeeltelike **A-happens-before-B** -beperking, heg `DI_STACK_WAKE_POST` aan A en `DI_STACK_WAIT` aan B met dieselfde vlag. Vir ’n volledig gespesifiseerde skedule met twee kontekste, begin B geblokkeer; laat A dan B wakker maak en by die eerste oordragpunt wag. B voer die omgekeerde bewerking by die volgende oordrag uit. Laasgenoemde werk soos deterministiese kontekswisseling en word deur die outomatiese A-B-A-verkenner gebruik.<sup>[[17]](#references)</sup>

’n Minimale veldtog behels dat die toetssaak met vier hooks (`test_setup`, twee draadfunksies en `test_end`) as ’n gedeelde biblioteek saamgestel word, ’n onbeperkte spoor versamel word en dan A-B-A-kandidate opgesom word, of handmatige beperkings rondom verdagte toegange bygevoeg word.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Hanteer tydverstreke afsonderlik van suksesvolle herrangskikkings: ’n versoekte volgorde kan onmoontlik wees omdat ’n slot of ’n afhanklikheid van initialisering/publisering die tweede konteks verhoed om sy inspuitingspunt te bereik. Hou ook KASAN se blindekolle in gedagte: direkte stapeltoegange word gewoonlik nie gehaak nie, tensy hulle moontlik buite die grense is; globale veranderlikes word met die verstekoptimering weggelaat; en huidige samestellers kan nie gelyktydig ASAN- en TSAN-hooks genereer nie. Laastens verloor die prototipe sy KCOV-buffer wanneer ’n gasstelsel paniekerig raak; bewaar dus ’n onafhanklike ongelukskonsole/orakel.<sup>[[17]](#references)</sup>

Vir toekomstige gelyktydigheidsgeleide fuzzing, teken geheuetoegangopsommings per invoer of stelseloproep aan, paar bewerkings wat kommunikasiepunte tussen kontekste sou vorm, en verken dan slegs daardie kombinasies. VM-kiekies stabiliseer globale toestand en adresse; sonder kiekies kan metadata van toewysingsplekke voorwerpe oor uitvoerings heen abstraheer. Dit is ’n voorgestelde uitbreiding, nie ’n funksie van die huidige MAccConc-gebruikersruimtegereedskap nie.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Inspeksie van harnasse: vind vlak fuzzers vroegtydig

Wanneer ’n veldtog stagneer, lê die probleem dikwels nie by die mutator nie, maar by die **harnas**. Gebruik **introspeksie van bereikbaarheid/dekking** om funksies te vind wat staties vanaf jou fuzz-teiken bereikbaar is, maar dinamies selde of nooit gedek word nie. Daardie funksies dui gewoonlik op een van drie probleme.<sup>[[12]](#references)</sup>

- Die harnas betree die teiken te laat of te vroeg.
- Die saadkorpus ontbreek ’n hele kenmerkfamilie.
- Die teiken het werklik ’n **tweede harnas** nodig in plaas van een oorgroot “doen alles”-harnas.

As jy OSS-Fuzz-/ClusterFuzz-agtige werkvloeie gebruik, kan Fuzz Introspector statiese bereikbaarheid met looptyddekking vergelyk en verslae uit ’n tydgebonde lopie of openbare korpus genereer.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Gebruik die verslag om te besluit of ’n nuwe harnas vir ’n ongetoetste parserpad bygevoeg moet word, die korpus vir ’n spesifieke kenmerk uitgebrei moet word, of ’n monolitiese harnas in kleiner toegangspunte verdeel moet word.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Graft-eerste keuse van fuzz-teikens en mutasie-triage

As jy reeds **statiese-ontledingsbevindings**, **mutasietoetsing-oorlewendes** en **dekkingverslae** het, moet jy hulle nie as afsonderlike lyste triageer nie. Bou eers ’n **aanroepgrafiek** , annoteer nodusse met **siklomatise kompleksiteit**, **bereikbaarheid vanaf toegangspunte/ongekontroleerde invoer** en enige eksterne bevindings, en stel dan grafiekvrae.<sup>[[5]](#references)[[6]](#references)</sup>

- Watter hoëkompleksiteitsfunksies is vanaf ongekontroleerde invoer bereikbaar?
- Watter mutasie-oorlewendes lê op paaie van parsers/hanteringsroetines na sekuriteitskritieke kode?
- Watter funksies is argitektoniese knelpunte met ’n buitengewoon groot **impakradius**?

Dit lewer gewoonlik beter fuzz-teikens op as bloot “laagste dekking”. ’n Parser/dekodeerder met **hoë kompleksiteit** en bevestigde **eksterne bereikbaarheid** is ’n sterker kandidaat vir ’n harnas as ’n geïsoleerde interne hulpfunksie met swak dekking, maar geen aanvallerbeheerde pad nie.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Praktiese triage-werkvloei

1. Bou ’n **kodegrafiek** vanaf die kodebasis en onttrek kompleksiteits-/vertakkingsmaatstawwe per funksie.
2. Lys **toegangspunte** wat aanvallerbeheerde invoer aanvaar: versoekhanteringsroetines, dekodeerders, invoerders, protokolparsers, CLI-/lêerlesers.
3. Voer **padnavrae** vanaf daardie toegangspunte na kandidaatfunksies uit om bereikbare aanvaloppervlakte van dooie/slegs-interne kode te onderskei.
4. Prioritiseer nodusse wat die volgende kombineer:
   - hoë **siklomatise kompleksiteit**
   - bevestigde **bereikbaarheid vanaf ongekontroleerde invoer**
   - groot **impakradius** of baie afhanklike funksies verder stroomaf
   - ondersteunende bewyse soos **SARIF** -bevindings, ouditnotas of mutasie-oorlewendes
5. Skryf eers gefokusde harnasse vir die nodusse met die hoogste tellings, veral **parsers/kodeerders** soos heksadesimale/Base64/IP-/boodskapdekodeerders.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mutasie-oorlewendes: ekwivalent teenoor optredevereisend

Mutasietoetsing lewer dikwels ’n raserige lys oorlewendes op. Voordat jy elke oorlewende as ’n sekuriteitsgaping beskou, gebruik die grafiek om te vra:

- Is die gemuteerde funksie bereikbaar vanaf ’n aanvallerbeheerde toegangspunt?
- Word alle aanroeppaaie deur sterker invariansies as die gemuteerde kontrole beperk?
- Is die nodus in dooie kode, logika wat slegs formatering hanteer, of ’n rekenkundige/parserpad met groot impak?

Oorlewendes wat onbereikbaar bly of struktureel beperk is, is dikwels **ekwivalente mutante**. Oorlewendes wat **bereikbaar** bly en **grensvoorwaardes**, **oorloop-/oordragpaaie** of **sekuriteitskritieke rekenkunde/ontleding** raak, behoort bevorder te word tot:

- nuwe fuzz-harnasse
- direkte eienskap-/invarianttoetse
- gerigte randgevalvektore

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Korreleer eksterne bevindinge met die grafiek

As jou SAST-pyplyn **SARIF** uitvoer, karteer bevindinge op grafieknodes volgens **lêer + lynreeks** en gebruik die grafiek om die impak uit te brei.<sup>[[6]](#references)</sup>

- bereken die **ontploffingsradius** van die gemerkte funksie
- kyk of die bevinding op enige pad vanaf ’n toegangspunt voorkom
- groepeer nabygeleë bevindinge wat by dieselfde knelpunt uitkom

Dit is nuttig wanneer jy besluit of jy fuzz-tyd aan ’n spesifieke funksie moet bestee: ’n node wat **bereikbaar**, **kompleks** is en reeds **SAST-treffers** het, is dikwels ’n beter teiken as ’n bloot komplekse node sonder ’n aanvallerspad.

Voorbeeldwerkvloei met Trailmark.<sup>[[6]](#references)</sup>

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

Die belangrike metodologie is die deursnit: **kompleksiteit x blootstelling x impak**. Gebruik die grafiek om fuzz-teikens met die hoogste verwagte sekuriteitswaarde te kies, en gebruik dan mutasie-oorlewendes om te besluit watter grense en invariantes jou harnas moet toets.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Differensiële fuzzing van kriptografiese sleutel-enkoderings

Begin met geldige geserialiseerde sleutels of standaardtoetsvektore. Verander geënkodeerde velde sonder om die lengte en struktuur wat nodig is om invoer- en bewerkingspaaie te bereik, te breek, en stuur dan dieselfde grepe na onafhanklike implementerings. Vergelyk aanvaarding en foute. Gerandomiseerde handtekeninge en syfertekste vereis korrektheidsorakels, nie ’n greep-vir-greep-vergelyking nie: verifieer handtekeninge of vergelyk die gedeelde geheime van ’n inkapselings-/ontkapselingsrondte. Toetsvektore bevestig voldoening vir bekende gevalle; differensiële mutasie ondersoek misvormde enkoderings buite dié gevalle.<sup>[[23]](#references)[[26]](#references)</sup>

Gebruik formaatspesifieke orakels vir hierdie sleutelformate:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **ML-DSA-uitgebreide ondertekeningsleutels:** verander die gepakte `s1`- of `s2`-koëffisiënte sodat hulle buite `[-η, η]` val, terwyl die sleutel ontleedbaar bly. Kyk of invoer of ondertekening dit verwerp en of enige handtekening wat daaruit voortkom, geverifieer word. Verskille in aanvaarding alleen is nie standaardoortredings nie, want FIPS 204 vereis nie bykomende kontroles van private sleutels nie. Sien die [meganisme vir voorwaardelike uitlekking](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **ML-KEM-sleutelpaar:** onderskei die vereiste kontroles van die inkapselingsleutel en ontkapselingsinvoer van die opsionele paarwyse-konsekwentheidskontrole (PCT) op ’n ingevoerde paar. Inkapsuleer met die publieke sleutel, ontkapsuleer met die private sleutel en vergelyk die gedeelde geheime; ’n teenstrydigheid kan geënkripteerde kommunikasie breek, selfs wanneer individuele sleutels die invoerkontroles slaag. Kyk of die API invoere tydens die bewerking of via ’n afsonderlike oproep valideer; libcrux stel `validate_public_key(pk)` en `validate_private_key(sk, ct)` beskikbaar, maar dié vervang nie ’n PCT nie.
- **Rou XMSS/XMSSMT-sleutels:** toets geserialiseerde **ondertekenings- en verifikasie** -sleutelrondritte oor verskillende parameterstelle, nie net bewerkings met sleutels in die geheue nie. XMSS en XMSSMT het afsonderlike OID-naamruimtes van vier grepe, so ’n OID-ontleder wat eers XMSS probeer, kan ’n XMSSMT-sleutel met ’n botsende OID verkeerd klassifiseer en invoer verwerp. Die gerapporteerde RustCrypto-ontleder illustreer ’n interoperabiliteits-/beskikbaarheidsfout, nie ’n handtekeningvervalsing nie.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Go-fuzzing met gosentry: ’n sterker enjin, getipeerde invoer en differensiële kontroles

As ’n Go-teiken reeds ’n inheemse `testing.F`-harnas het, is ’n praktiese opgraderingspad om dieselfde harnas met [gosentry](https://github.com/trailofbits/gosentry) uit te voer, ’n gevurkte Go-gereedskapketting wat `go test -fuzz` behou, maar die agterkant na **LibAFL** omskakel.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Dit is nuttig wanneer die inheemse Go-fuzzer vashaak by **moeilike vergelykings**, **getipeerde invoer** of **formate wat swaar op ontleding steun**. Die metodologie bly dieselfde:

- Gebruik steeds `f.Add(...)` vir saadwaardes en `f.Fuzz(...)` vir die terugroepfunksie.
- Hergebruik dieselfde harnas, maar voer dit met gosentry se `go`-binêre lêer uit in plaas van die standaard-gereedskapketting.
- Hanteer die veldtog wat hieruit volg as ’n gewone dekkinggestuurde lopie, maar met LibAFL-skedulering/mutasie en beter omliggende opsporingsmeganismes.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Verander stille mislukkings in fuzz-bevindinge

’n Herhalende probleem in Go-sekuriteitsevaluerings is dat gevaarlike gedrag dikwels by verstek **nie** ’n ineenstorting veroorsaak nie. Met gosentry kan jy verskeie klasse van “sleg maar stil” toestande as bevindinge laat rapporteer.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` om geselekteerde logging-/foutpaaie soos ineenstortings te laat optree (nuttig vir `log.Fatal`-agtige kodepaaie wat andersins net log en voortgaan).
- `--catch-races=true` om nuut ontdekte tou-inskrywings met die Go-renjaagtoestandopsporer weer uit te voer.
- `--catch-leaks=true` om nuwe tou-inskrywings met `goleak` weer uit te voer en te stop wanneer goroutine-lekkasies voorkom.
- LibAFL se hantering van vaslopers om **oneindige lusse / baie stadige invoer** as fuzz-bevindinge te behou, eerder as om dit as tydsverstreke lopies te laat verdwyn.
- Ingeboude kontroles vir rekenkundige oorvloei is by verstek geaktiveer, met opsionele afkappingskontroles deur instrumentasie in die styl van go-panikint.

Dit is besonder waardevol vir teikens waar die sekuriteitsimpak ’n **ontlederfout sonder ’n paniek**, ’n **gelyktydigheidsfout** of ’n **vasloper wat slegs ’n DoS veroorsaak** is, eerder as geheuekorrupsie.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Struktuurbewuste fuzzing vir getipeerde Go-API’s

Inheemse Go-fuzzing verwag hoofsaaklik skalare soos `[]byte`, `string` en getalle. As die kode wat getoets word getipeerde objekte verwerk, kan gosentry **saamgestelde waardes** (strukture, snye, skikkings, wysers) direk fuzz, terwyl dit steeds die onderliggende grepe muteer.<sup>[[7]](#references)[[8]](#references)</sup>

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

Gebruik dit wanneer die bou van ’n vals bedrade formaat net vir fuzzing logikafoute agter ontledingskode wat slegs in die harnas voorkom, sou verberg. Hou vir differensiële of grammatika-gebaseerde veldtogte die harnas se invoer as ’n enkele `[]byte` of `string` en ontleed dit eerder binne die terugroepfunksie.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Grammatika-gebaseerde fuzzing vir ontleders en protokolinvoer

Vir ontleders, formate en invoertale kan gosentry **Nautilus-grammatikafuzzing** bo-op LibAFL uitvoer. Die grammatika is ’n JSON-skikking van produksiereëls, en die harnas behoort gewoonlik ’n enkele `[]byte`- of `string`-argument te neem.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Metodologienotas:

- Gebruik grammatikamodus wanneer mutasies op greepvlak meestal reeds by vroeë sintakskontroles misluk.
- Hou die grammatika gefokus op die **sekuriteitsrelevante subset** van die taal/protokol eerder as om die volledige spesifikasie te modelleer.
- Gebruik groot grenswaardes in terminale/nieterminale om heelgetal-, lengte- en toestandsmasjiengrense te toets.
- Grammatikamodus hou invoere grammatika-geldig, maar die teiken ontvang steeds **grepe/stringe**, dus bly ontleding en semantiese kontroles binne die geharnaste kode.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Differensiële fuzzing: vergelyk implementerings, nie net ineenstortings nie

’n Doeltreffende patroon vir Go-ekosisteme is **grammatikagebaseerde differensiële fuzzing**: genereer geldige gestruktureerde invoere en voer dit aan twee ontleders, kliënte of toestandoorgang-enjins.<sup>[[7]](#references)[[8]](#references)</sup>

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

Beskou die volgende as bevindings:

- een implementering panieker terwyl die ander die invoer netjies verwerp
- teenstrydighede tussen aanvaar/verwerp van invoer
- verskillende ontledingsbome of gedekodeerde objek(te)
- uiteenlopende toestandoorgange, nonse, saldo’s of toestandswortels

Dit is ’n praktiese manier om **konsensuswanpassing**, **ontleder-dubbelsinnigheid** en **afwyking tussen spesifikasie en implementering** op te spoor wat suiwer ineenstortingsfuzzing dikwels mis.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Hergebruik die veldtogkorpus vir dekkingverslagdoening

Speel ná ’n veldtog die gestoorde toukorpus weer af om ’n Go-dekkingsverslag te genereer sonder om ’n afsonderlike korpus handmatig uit te voer.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Voer die opdrag uit dieselfde **pakket** en met dieselfde **`-fuzz`-teiken** uit sodat gosentry die korrekte gekaste veldtogtoestand kan vind.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Mutasionele grammatikafuzzing](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [AFL++-fuzzing in diepte](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet vyf jaar later: oor dekkingsgeleide protokolfuzzing](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark omskep kode in grafieke](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [Go-fuzzing het die helfte van die gereedskapstel kortgekom. Ons het die gereedskapketting gevurk om dit reg te stel.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: ’n Vinnige greybox-fuzzer vir toestandsvolle netwerkprotokolle met behulp van kiekies](https://arxiv.org/abs/2202.03643)
- [10] [Geen grammatika, geen probleem: na fuzzing van die Linux-kern sonder stelseloproepbeskrywings](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: Doeltreffende fuzzing met aanpasbare en veranderbare momentopnames](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [AFL++ LLVM-instrumentasie: pad- en oproeperdekking](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Voorspellende konteksgevoelige fuzzing](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Android Offensive Security Blog - Binder-fuzzing](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [LKL Android Binder-fuzzer - dokumentasie vir bou en regressiesade](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: Verkenning van Linux-kernrastoestande met beheerde geheuetoegang-ineenvlegtings](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: kodebedekking vir fuzzing](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [CFITSIO-uitgebreide lêernaamsintaksis](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Doyensec-advies: CFITSIO Q4 2025](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Fuzzing van CFITSIO-uitgebreide lêernaamsintaksis: 16 geheueveiligheidskwesbaarhede en Codex-ondersteunde triage](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Differensiële fuzzing vir kriptografie](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: Standaard vir ’n sleutel-inkapselingsmeganisme gebaseer op modulêre roosters](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [XMSSMT-OID-ontledingsfout - RustCrypto-kwessie #1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Die stand van implementerings van post-kwantumkriptografie](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Hoe momentopnames ons tot CVE-2026-9539 gelei het](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab slirp_snapshots_stateful](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero - Fuzzers teenoor KI: Vergelyking van Fuzzilli en BigSleep op JavaScript-enjins](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
