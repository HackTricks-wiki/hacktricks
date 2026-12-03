# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Експлоатација услова трке у језгру путем спорих путања Object Manager-а

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Зашто је важно продужити прозор трке

Многи LPE-ови у језгру Windows-а прате класичан образац `check_state(); NtOpenX("name"); privileged_action();`. На савременом хардверу, хладни `NtOpenEvent`/`NtOpenSection` разрешава кратко име за ~2 µs, остављајући готово нимало времена да се промени проверено стање пре него што се изврши безбедносно осетљива радња. Намерним успоравањем претраге у Object Manager Namespace-у (OMNS) у кораку 2 на десетине микросекунди, нападач добија довољно времена да поуздано добија иначе непредвидљиве трке, без потребе за хиљадама покушаја.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Укратко о интерним детаљима претраге у Object Manager-у

* **Структура OMNS-а** – Имена попут `\BaseNamedObjects\Foo` разрешавају се директоријум по директоријум. За сваку компоненту, језгро мора да пронађе/отвори *Object Directory* и упореди Unicode ниске. Симболичке везе (нпр. слова дискова) могу се пратити успут.
* **Ограничење UNICODE_STRING-а** – Путање OMNS-а преносе се унутар `UNICODE_STRING`, чији је `Length` 16-битна вредност. Апсолутно ограничење је 65 535 бајтова (32 767 UTF-16 кодних тачака). Са префиксима попут `\BaseNamedObjects\`, нападач и даље контролише ≈32 000 знакова.
* **Предуслови за нападача** – Сваки корисник може да креира објекте у директоријумима у које може да уписује, као што је `\BaseNamedObjects`. Када рањиви код користи име унутар таквог директоријума или прати симболичку везу која води тамо, нападач контролише перформансе претраге без посебних привилегија.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Примитива за успоравање бр. 1 – Једна компонента максималне дужине

Цена разрешавања компоненте приближно је линеарна у односу на њену дужину, јер језгро мора да обави Unicode поређење са сваком ставком у родитељском директоријуму. Креирање догађаја са именом дугим 32 kB одмах повећава кашњење функције `NtOpenEvent` са ~2 µs на ~35 µs у Windows 11 24H2 (тестна платформа Snapdragon X Elite).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Практичне напомене*

- Ограничење дужине можете достићи коришћењем било ког именованог објекта језгра (догађаји, секције, семафори…).
- Симболичке везе или тачке за поновну анализу могу да усмере кратко „жртвено“ име на ову огромну компоненту, тако да се успоравање примењује неприметно.
- Пошто се све налази у просторима имена у које корисник може да уписује, садржај функционише са стандардним нивоом интегритета корисника.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Примитива за успоравање бр. 2 – Дубоко угнежђени директоријуми

Агресивнија варијанта прави ланац од хиљада директоријума (`\BaseNamedObjects\A\A\...\X`). Сваки корак покреће логику разрешавања директоријума (провере ACL-а, претраге хеш-вредности, бројање референци), па је кашњење по нивоу веће него код једног поређења ниски. Са ~16 000 нивоа (ограничених истом величином `UNICODE_STRING`-а), емпиријска мерења премашују праг од 35 µs постигнут дугим појединачним компонентама.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Наизменично користите различите знакове за сваки ниво (`A/B/C/...`) ако родитељски директоријум почне да одбија дупликате.
* Чувајте низ руковалаца како бисте после експлоатације могли уредно да обришете ланац и избегнете затрпавање простора имена.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Примитива за успоравање бр. 3 – Директоријуми у сенци, колизије хеш-вредности и поновна анализа симболичких веза (минути уместо микросекунди)

Директоријуми објеката подржавају **директоријуме у сенци** (резервне претраге) и хеш-табеле са груписањем ставки у корпе. Злоупотребите оба механизма, као и ограничење од 64 компоненте при поновној анализи симболичких веза, да бисте вишеструко успорили претрагу без прекорачења дужине `UNICODE_STRING`:

1. Napravite dva direktorijuma u okviru `\BaseNamedObjects`, npr. `A` (senka) i `A\A` (cilj). Napravite drugi koristeći prvi kao direktorijum senke (`NtCreateDirectoryObjectEx`), tako da se neuspešne pretrage u `A` nastavljaju u `A\A`.
2. Popunite svaki direktorijum hiljadama **imena u koliziji** koja završavaju u istoj hash grupi (npr. menjajte završne cifre, a zadržite istu vrednost `RtlHashUnicodeString`). Pretrage se sada svode na linearno skeniranje O(n) unutar jednog direktorijuma.
3. Napravite lanac od približno 63 **simboličke veze Object Manager-a** koje se iznova preusmeravaju na dugi sufiks `A\A\…` i troše budžet za ponovno parsiranje. Svako ponovno parsiranje pokreće parsiranje od početka, umnožavajući cenu kolizija.
4. Pretraga završne komponente (`...\\0`) sada traje **nekoliko minuta** na Windowsu 11 kada je prisutno 16 000 kolizija po direktorijumu, čime se postiže praktično zagarantovana pobeda u trci za jednokratne LPE napade u jezgru.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Zašto je to važno*: Usporavanje od nekoliko minuta pretvara jednokratne LPE napade zasnovane na trci u determinističke eksploite.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Beleške o ponovnom testiranju iz 2025. i gotovi alati

- James Forshaw je ponovo objavio tehniku sa ažuriranim merenjima na Windowsu 11 24H2 (ARM64). Osnovna otvaranja i dalje traju oko 2 µs; komponenta od 32 kB povećava to na oko 35 µs, a kombinacija direktorijuma senke, kolizija i 63 ponovna parsiranja i dalje traje oko 3 minuta, što potvrđuje da ovi primitivni elementi rade i u aktuelnim verzijama. Izvorni kod i alat za merenje performansi nalaze se u osveženoj objavi Project Zero.<sup>[[1]](#references)</sup>
- Podešavanje možete automatizovati pomoću javno dostupnog paketa `symboliclink-testing-tools`: koristite `CreateObjectDirectory.exe` za pravljenje para direktorijuma senke i cilja, a `NativeSymlink.exe` u petlji za generisanje lanca od 63 koraka. Tako izbegavate ručno pisanje omotača za `NtCreate*` i obezbeđujete dosledne ACL-ove.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Merenje vremenskog prozora za trku

Ugradite jednostavan alat za testiranje u svoj eksploït da biste izmerili koliki je vremenski prozor na ciljnom hardveru. Ispod prikazani isečak otvara ciljni objekat `iterations` puta i vraća prosečno vreme po otvaranju koristeći `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

Rezultati se direktno koriste u strategiji upravljanja trkom (npr. za određivanje broja potrebnih radnih niti, intervala čekanja i toga koliko rano treba promeniti deljeno stanje).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Tok eksploatacije

1. **Pronađite ranjivo otvaranje** – Pratite putanju u jezgru (pomoću simbola, ETW-a, praćenja hipervizora ili reverznog inženjerstva) dok ne pronađete poziv `NtOpen*`/`ObOpenObjectByName` koji obrađuje ime pod kontrolom napadača ili simboličku vezu u direktorijumu u koji korisnik može da upisuje.
2. **Zamenite to ime sporom putanjom**
   - Napravite dugu komponentu ili lanac direktorijuma u okviru `\BaseNamedObjects` (ili drugog direktorijuma OM-a u koji može da se upisuje).
   - Napravite simboličku vezu tako da se ime koje jezgro očekuje sada razrešava do spore putanje. Pretragu direktorijuma ranjivog upravljačkog programa možete usmeriti ka svojoj strukturi, a da ne menjate prvobitni cilj.
3. **Pokrenite trku**
   - Nit A (žrtva) izvršava ranjivi kod i blokira se tokom spore pretrage.
   - Nit B (napadač) menja zaštićeno stanje (npr. zamenjuje дескриптор датотеке, переписује симболичку везу или мења безбедносне поставке објекта) док је нит A заузета.
   - Када се нит A настави и изврши привилеговану радњу, она затиче застарело стање и обавља операцију коју контролише нападач.
4. **Очистите за собом** – Обришите ланац директоријума и симболичке везе да не бисте оставили сумњиве трагове или ометали легитимне кориснике IPC-а.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Примењени ланац: променљиви Cloud Files чувари места + пребацивање путања Object Manager-а

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), објављен као заобилазно решење за RoguePlanet (CVE-2026-50656), показује шири образац експлоатације: натерати привилеговани скенер да класификује један приказ логичке датотеке, а затим променити и њене бајтове и разрешавање именског простора пре него што је санација употреби. PoC комбинује TOCTOU рањивост при Cloud Files хидрацији, резервни механизам директоријума у сенци Object Manager-а, пресретање имена генерисаних помоћу CLFS-а и везу ка локалном административном дељењу како би чишћење програма Defender претворио у упис заштићене DLL датотеке.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Замена садржаја током Cloud Files хидрације

Региструјте директоријум уписив од стране нападача као корен синхронизације Cloud Files-а, повежите повратни позив `CF_CALLBACK_TYPE_FETCH_DATA` и направите чувар места чија се оглашена величина подудара са детерминистичким окидачем детекције, као што је EICAR ZIP. Прво преузимање враћа окидач и мења стање повратног позива; каснија преузимања враћају корисни терет. Након што скенер класификује први приказ, прибавите кључ за пренос и поново покрените хидрацију са метаподацима величине корисног терета, а затим приморајте хидрацију да стигне до краја датотеке.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

Безбедносна граница отказује ако се скенирање, процена и санација односе само на путању или идентитет чувара места: ништа од тога не гарантује да ће каснија хидрација вратити бајтове који су прегледани.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Промена инваријантне путање помоћу резервног механизма директоријума у сенци

Направите циљни директоријум Object Manager-а и други директоријум помоћу `NtCreateDirectoryObjectEx`, прослеђујући ручицу циљног директоријума као његов резервни директоријум/директоријум у сенци. У оба слоја разрешавања додајте унос `WD_SCAN` истог имена: видљиви унос упућује на уобичајени радни директоријум, док резервни унос упућује на `\CLFS\??\<working-directory>`. Проследите програму Defender само непроменљиву путању приказану испод; брисањем видљиве везе док је операција активна, исти стринг ће се разрешити преко резервног CLFS уноса.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Ово се разликује од коришћења директоријума у сенци само ради успоравања претраге: нападач мења **значење** претходно прихваћене путање, а да не мења њен стринг.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Пресретање генерисаног имена и постављање везе специфичне за име датотеке

Надгледајте радни директоријум помоћу `ReadDirectoryChangesW`. При првом `FILE_ACTION_ADDED` уклоните видљиву везу `WD_SCAN` да бисте активирали резервно разрешавање. Пресретните друго генерисано име датотеке, отворите ту датотеку повезану са CLFS-ом и закључајте опсег `0..MAXLONGLONG` помоћу `LockFileEx`. Док је привилегована операција заустављена, замените `WD_SCAN` у видљивом директоријуму правим директоријумом Object Manager-а и направите подређену симболичку везу именовану према уоченом имену датотеке (PoC уклања њена последња четири знака). Усмерите је на заштићено одредиште преко локалног SMB-а:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Непривилеговани процес не може сам да уписује на то одредиште, али Defender-ов контекст SYSTEM може да приступи локалном административном дељењу. Комбиновање уочавања генерисаног имена са везом Object Manager-а специфичном за име датотеке отклања потребу да се унапред предвиди артефакт санације.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Стабилизација трке при чишћењу и покретање привилегованог учитавача

Пре скенирања, PoC складишти исправну PE датотеку (`ntdll.dll`) у NTFS алтернативном току података `:stream` чувара места. Након што преусмеравање направи заштићену основну датотеку, отвара `phoneinfo.dll:stream` са дозволом за извршавање и одржава активно мапирање `PAGE_EXECUTE_READ | SEC_IMAGE` док се чишћење наставља; живи објекти датотеке/секције ограничавају брисање или замену током завршне трке. Поново покренута хидрација сада враћа DLL са корисним теретом уместо EICAR-а, па заштићена основна датотека садржи код под контролом нападача.<sup>[[4]](#references)</sup>

Заштићено уписивање се затим претвара у извршавање под налогом SYSTEM тако што се креирани `Report.wer` постави у `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...`, а затим се преко COM API-ја планера задатака покрене `\Microsoft\Windows\Windows Error Reporting\QueueReporting`. У овом ланцу, привилегована WER обрада учитава подметнути `C:\Windows\System32\phoneinfo.dll`; веза са именованом цеви служи као сигнал за извршавање корисног терета.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Показатељи за детекцију

Корисне корелације су конкретније од било ког појединачног привременог имена датотеке и обухватају све прелазе између именских простора у ланцу:<sup>[[4]](#references)</sup>

- Ново регистровани добављач Cloud Files, након чега следе детекција EICAR-а и `CF_OPERATION_TYPE_RESTART_HYDRATION` над истим резервисаним местом.
- Путање Object Manager-а које садрже `WD_TARGET_*`, `WD_SHADOW_*` или `WD_SCAN`, нарочито путању скенирања испод `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Креирање CLFS датотеке, затим ексклузивно закључавање целе датотеке и приступ преко повратне петље до `\\127.0.0.1\C$\Windows\System32\*.dll` из привилегованог безбедносног процеса.
- Креирање DLL-а у System32 заједно са NTFS ADS-ом, након чега следи мапирање тока помоћу `SEC_IMAGE`.
- Унос у ред чекања WER-а који је креирао нападач, затим неуобичајено ручно покретање `\Microsoft\Windows\Windows Error Reporting\QueueReporting` и учитавање слике подметнутог DLL-а.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Примењени ланац: пребацивање тачке монтирања под контролом oplock-а током привилеговане санације

Поновно употребљив образац за LPE јавља се када привилеговани скенер провери датотеку под контролом нападача, а затим је санира поновним отварањем **путање** уместо да настави да користи проверене ручке. FalconFlank је јавни пример усмерен на ток рада уклањања Office макроа у CrowdStrike Falcon-у; у репозиторијуму се тврди да је тестирање обављено на Windows 11 25H2 и Windows Server 2025 уз омогућену одговарајућу политику, али се не наводи CVE, распон погођених верзија, савет произвођача нити статус закрпе, па тврдњу о конкретном производу треба сматрати непровереном и зависном од верзије.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Постављање трке

1. Направите стабло са могућношћу уписивања чије је коначно релативно име погодно за предвиђено одредиште. У примеру се користи `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, али се у `bcrypt.dll` у почетку уписује OLE макро документ — а не PE DLL. Детекција заснована на садржају покреће санацију, док се основно име под контролом нападача чува за касније бочно учитавање.<sup>[[5]](#references)</sup>
2. Отворите директоријуме уз широко дељење и `FILE_OPEN_REPARSE_POINT`, а затим затражите асинхрони RH oplock над окидачем помоћу `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` и `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Сачекајте догађај преклапања и искористите његово довршавање као сигнал за промену путање. Обавештење о прекиду RH oplock-а је саветодавно, а не доказ да је свака конфликтна операција блокирана, па могућност искоришћавања и даље зависи од тачног редоследа отварања и санације код циљног процеса.<sup>[[5]](#references)[[7]](#references)</sup>
3. Након прекида уклоните крајњи директоријум помоћу `FileDispositionInformationEx` (класа информација 64), уз заставице за брисање и POSIX семантику, затворите његову ручку и примените `IO_REPARSE_TAG_MOUNT_POINT` на сада празан родитељски директоријум помоћу `FSCTL_SET_REPARSE_POINT_EX`. Тачка монтирања преусмерава непромењени суфикс у заштићено стабло као што је `\\SystemRoot\\System32\\WindowsPowerShell`; постављање тачке за поновно рашчлањивање не успева ако директоријум није празан, што објашњава претходни корак брисања.<sup>[[5]](#references)[[8]](#references)</sup>
4. Наставите привилеговани ток рада. Ако поново разреши стринг, а да не утврди да су ланац директоријума и коначни објекат исти они који су претходно прегледани, иста логичка путања сада води до заштићеног директоријума који је изабрао нападач. У примеру се успех проверава поновним отварањем `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` за читање и писање из првобитног процеса; тиме се примитив за упис услед збуњеног посредника разликује од касније фазе извршавања кода.<sup>[[5]](#references)</sup>
5. Zamenite dobijenu datoteku pravom DLL datotekom i aktivirajte učitavač s povišenim privilegijama. PoC koristi `CreateTransaction` + `CreateFileTransacted`, skraćuje datoteku, mapira zamenu veličine DLL-a, kopira PE i potvrđuje transakciju; TxF vezuje ručicu datoteke i naredne operacije zasnovane na ručici za transakciju, ali to je mehanizam zamene nakon trke, a ne uzrok narušavanja granice privilegija.<sup>[[5]](#references)[[9]](#references)</sup>
6. Na kraju pokrenite postojeći zakazani zadatak s povišenim privilegijama čija izvršna datoteka traži podmetnuti susedni naziv datoteke. FalconFlank poziva `\\Microsoft\\Windows\\Application Experience\\MareBackup`, čeka da DLL uspostavi vezu sa `\\??\\pipe\\FALCONFLANK`, a zatim briše podmetnutu datoteku. Nemojte pretpostavljati koji će se token dobiti samo na osnovu naziva zadatka — proverite pokrenuti proces, putanju modula, nivo integriteta i token u testiranoj verziji.<sup>[[5]](#references)</sup>

Stoga glavno pitanje pri proveri nije „da li servis proverava početnu ulaznu putanju?“, već „da li je svaka privilegovana izmena i dalje vezana za iste otvorene objekte datoteka i direktorijuma koji su provereni?“ Zadržavanje ručica tokom provere i upotrebe, otvaranje podređenih objekata u odnosu na ručicu pouzdanog direktorijuma, odbacivanje neočekivanih oznaka za ponovnu analizu i ponovna provera identiteta datoteke pre izmene otklanjaju ovu klasu grešaka zamene putanje.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Detekcija i trijaža PoC-a

Detekcija sa visokim stepenom pouzdanosti povezuje promenu prostora imena sa privilegovanim potrošačem: OLE zaglavlje pod osnovnim nazivom DLL-a u privremenom stablu sa nazivom GUID-a, prekid oplock-a, uklanjanje završnog direktorijuma u POSIX stilu, kreiranje tačke montiranja koja cilja zaštićeni Windows direktorijum i kreiranje ili izmena datoteke istog osnovnog naziva ispod tog odredišta. Za javni primer dodajte `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, ručno pokretanje zadatka `MareBackup` i imenovanu cev `FALCONFLANK` kao preciznije indikatore; nijedan od njih sam po sebi nije dovoljan.<sup>[[5]](#references)</sup>

Pri reprodukciji PoC-a uzmite u obzir tri nedostatka pouzdanosti u objavljenom izvornom kodu: poziv funkcije `FlushFileBuffers` prosleđuje pokazivač na ugrađeni niz bajtova umesto ručice datoteke, proverava se zastarela vrednost `HRESULT` nakon poziva funkcije `GetFolder`, `GetTask` i `Run`, a koriste se neograničene petlje za ponavljanje i čekanje pri brisanju direktorijuma, kreiranju tačke za ponovnu analizu, događaju oplock-a i povezivanju sa cevi.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Operativna razmatranja

- **Kombinovanje primitiva** – Možete koristiti dugo ime *na svakom nivou* u lancu direktorijuma da biste dodatno povećali kašnjenje, sve dok ne dostignete ograničenje veličine `UNICODE_STRING`.
- **Jednokratne greške** – Prošireni vremenski prozor (od desetina mikrosekundi do minuta) čini greške koje se aktiviraju samo jednom izvodljivim kada se kombinuju sa vezivanjem za određeni CPU ili preotimanjem koje potpomogne hipervizor.
- **Sporedni efekti** – Usporavanje utiče samo na zlonamernu putanju, tako da ukupne performanse sistema ostaju nepromenjene; branioci će ga retko primetiti ako ne prate rast prostora imena.
- **Čišćenje** – Zadržite ručice za svaki direktorijum/objekat koji napravite kako biste naknadno mogli da pozovete `NtMakeTemporaryObject`/`NtClose`. U suprotnom, neograničeni lanci direktorijuma mogu opstati i nakon ponovnog pokretanja sistema.
- **Trke u sistemu datoteka** – Ako se ranjiva putanja na kraju razrešava preko NTFS-a, možete postaviti Oplock (npr. `SetOpLock.exe` iz istog skupa alata) na pozadinskoj datoteci dok traje usporavanje OM-a, čime ćete zamrznuti potrošača na dodatnih nekoliko milisekundi bez izmene OM grafa.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Bezbednosne preporuke

- Kod jezgra koji se oslanja na imenovane objekte treba ponovo da proveri bezbednosno osetljivo stanje *nakon* otvaranja ili da pribavi referencu pre provere (čime se zatvara TOCTOU jaz).
- Nametnite gornje granice dubine/dužine OM putanje pre dereferenciranja naziva pod kontrolom korisnika. Odbacivanje predugačkih naziva primorava napadače da se vrate na prozor od nekoliko mikrosekundi.
- Instrumentirajte rast prostora imena upravljača objektima (ETW `Microsoft-Windows-Kernel-Object`) radi otkrivanja sumnjivih lanaca sa hiljadama komponenti ispod `\BaseNamedObjects`.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Project Zero – Tehnike eksploatacije Windowsa: Pobeđivanje u trkama uslovljavanim proverama putanja](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (комит be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (комит 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn – FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn – FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - Kako koristiti transakcioni NTFS](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
