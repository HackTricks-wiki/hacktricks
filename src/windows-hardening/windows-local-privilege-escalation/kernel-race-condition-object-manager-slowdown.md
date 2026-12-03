# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Ontginning van kernelnastoestandwedrenne via stadige Object Manager-paaie

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Waarom dit saak maak om die wedrenvenster te verleng

Baie Windows-kernelnastoestand-privilegie-eskalasies volg die klassieke patroon `check_state(); NtOpenX("name"); privileged_action();`. Op moderne hardeware los ’n koue `NtOpenEvent`/`NtOpenSection` ’n kort naam in ~2 µs op, wat byna geen tyd laat om die geverifieerde toestand te verander voordat die beveiligde aksie plaasvind nie. Deur die Object Manager-naamruimte- (OMNS-)opsoek in stap 2 doelbewus tientalle mikrosekondes te laat duur, kry die aanvaller genoeg tyd om andersins onbetroubare wedrenne konsekwent te wen sonder dat duisende pogings nodig is.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Object Manager-opsoekinterne in ’n neutedop

* **OMNS-struktuur** – Name soos `\BaseNamedObjects\Foo` word gids vir gids opgelos. Vir elke komponent moet die kern ’n *Object Directory* vind/oopmaak en Unicode-tekenreekse vergelyk. Simboliese skakels (bv. skyfletters) kan onderweg gevolg word.
* **UNICODE_STRING-limiet** – OM-paaie word in ’n `UNICODE_STRING` gestoor waarvan `Length` ’n 16-bis-waarde is. Die absolute limiet is 65 535 grepe (32 767 UTF-16-kodepunte). Met voorvoegsels soos `\BaseNamedObjects\` beheer ’n aanvaller steeds ≈32 000 karakters.
* **Voorvereistes vir aanvallers** – Enige gebruiker kan voorwerpe skep onder skryfbare gidse soos `\BaseNamedObjects`. Wanneer die kwesbare kode ’n naam daarin gebruik, of ’n simboliese skakel volg wat daarheen lei, beheer die aanvaller die opsoekwerkverrigting sonder spesiale regte.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Vertraagprimitief #1 – Enkele maksimumkomponent

Die koste om ’n komponent op te los, is rofweg lineêr met sy lengte, omdat die kern ’n Unicode-vergelyking met elke inskrywing in die ouergids moet uitvoer. Die skep van ’n gebeurtenis met ’n naam van 32 kB verhoog die `NtOpenEvent`-vertraging onmiddellik van ~2 µs tot ~35 µs op Windows 11 24H2 (Snapdragon X Elite-toetsstelsel).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Praktiese notas*

- Jy kan die lengtelimiet bereik met enige benoemde kernvoorwerp (gebeurtenisse, afdelings, semafore…).
- Simboliese skakels of herontledingspunte kan ’n kort “slagoffer”-naam na hierdie reusagtige komponent laat wys, sodat die vertraging deursigtig toegepas word.
- Omdat alles in gebruikernaamruimtes met skryftoegang woon, werk die loonvrag vanaf ’n standaardgebruiker-integriteitsvlak.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Vertraagprimitief #2 – Diep rekursiewe gidse

’n Meer aggressiewe variant ken ’n ketting van duisende gidse toe (`\BaseNamedObjects\A\A\...\X`). Elke sprong aktiveer gidsoplossingslogika (ACL-kontroles, hash-opsoeke, verwysingtelling), dus is die vertraging per vlak hoër as dié van ’n enkele stringvergelyking. Met ~16 000 vlakke (beperk deur dieselfde `UNICODE_STRING`-grootte) oorskry empiriese tydmetings die 35 µs-grens wat met lang enkele komponente bereik word.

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

* Wissel die karakter per vlak af (`A/B/C/...`) as die ouergids duplikate begin verwerp.
* Hou ’n handvatsel-skikking sodat jy die ketting ná uitbuiting netjies kan uitvee en besoedeling van die naamruimte kan vermy.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Vertraagprimitief #3 – Skadugidse, hash-botsings en simboliese-skakel-herontledings (minute pleks van mikrosekondes)

Object-gidse ondersteun **skadugidse** (terugval-opsoeke) en emmergebaseerde hashtabelle vir inskrywings. Misbruik albei, saam met die herontledingslimiet van 64 komponente vir simboliese skakels, om die vertraging te vermenigvuldig sonder om die `UNICODE_STRING`-lengte te oorskry:

1. Skep twee gidse onder `\BaseNamedObjects`, bv. `A` (skadu) en `A\A` (teiken). Skep die tweede met die eerste as die skadugids (`NtCreateDirectoryObjectEx`), sodat ontbrekende opsoeke in `A` na `A\A` deurval.
2. Vul elke gids met duisende **botsende name** wat in dieselfde hash-emmer beland (bv. deur die agterste syfers te wissel terwyl dieselfde `RtlHashUnicodeString`-waarde behoue bly). Opsoeke ontaard nou in O(n)-lineêre skanderings binne ’n enkele gids.
3. Bou ’n ketting van ongeveer 63 **Object Manager-simboliese skakels** wat herhaaldelik herontleed na die lang `A\A\…`-agtervoegsel en die herontledingsbegroting opgebruik. Elke herontleding begin die ontleding van bo af, wat die botsingskoste vermenigvuldig.
4. Die opsoek van die finale komponent (`...\\0`) neem nou **minute** op Windows 11 wanneer daar 16 000 botsings per gids is, wat ’n wedloop feitlik gewaarborg laat wen vir eenmalige kernel-LPE’s.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Waarom dit saak maak*: ’n Vertraging van minute verander eenmalige, wedloopgebaseerde LPE’s in deterministiese uitbuitings.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>2025-hertoetsnotas en gereedskap

- James Forshaw het die tegniek weer gepubliseer met opgedateerde tydmetings op Windows 11 24H2 (ARM64). Basiese oopmaakbewerkings bly ongeveer 2 µs; ’n komponent van 32 kB verhoog dit tot ongeveer 35 µs, en kombinasies van ’n skadugids, botsings en 63 herontledings bereik steeds ongeveer 3 minute, wat bevestig dat die primitiewe steeds op huidige bouweergawes werk. Die bronkode en prestasietoetsraamwerk is in die bygewerkte Project Zero-plasing.<sup>[[1]](#references)</sup>
- Jy kan die opstelling met die openbare `symboliclink-testing-tools`-bundel skripteer: gebruik `CreateObjectDirectory.exe` om die skadu-/teikenpaar te skep en `NativeSymlink.exe` in ’n lus om die 63-skakelketing te genereer. Dit vermy selfgeskrewe `NtCreate*`-omhulsels en hou ACL’s konsekwent.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Meet jou wedloopvenster

Bed die onderstaande vinnige toetsraamwerk in jou uitbuiting in om te meet hoe groot die venster op die slagoffer se hardeware word. Die kodegreep maak die teikenobjek `iterations` keer oop en bereken die gemiddelde koste per oopmaak met `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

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

Die resultate voed direk in jou wedlooporkestrasiestrategie in (bv. hoeveel werkerdrade nodig is, slaapintervalle en hoe vroeg jy die gedeelde toestand moet omskakel).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Uitbuitingswerkvloei

1. **Vind die kwesbare oopmaakbewerking** – Volg die kernelpad (met simbole, ETW, hipertoesigsporing of omgekeerde ontleding) totdat jy ’n `NtOpen*`/`ObOpenObjectByName`-aanroep vind wat ’n aanvallerbeheerde naam of ’n simboliese skakel in ’n skryfbare gebruikersgids naspoor.
2. **Vervang daardie naam met ’n stadige pad**
   - Skep die lang komponent- of gidsketting onder `\BaseNamedObjects` (of ’n ander skryfbare OM-wortel).
   - Skep ’n simboliese skakel sodat die naam wat die kernel verwag, nou na die stadige pad verwys. Jy kan die kwesbare drywer se gidsopsoek na jou struktuur laat wys sonder om aan die oorspronklike teiken te raak.
3. **Begin die wedloop**
   - Draad A (slagoffer) voer die kwesbare kode uit en blokkeer tydens die stadige opsoek.
   - Draad B (aanvaller) verander die beskermde toestand (bv. ruil ’n lêerhandvatsel om, herskryf ’n simboliese skakel of wissel objeksekuriteit) terwyl Draad A besig is.
   - Wanneer Draad A hervat en die bevoorregte handeling uitvoer, sien dit verouderde toestand en voer dit die aanvallerbeheerde bewerking uit.
4. **Ruim op** – Skrap die gidsketting en simboliese skakels om verdagte artefakte te voorkom of te keer dat wettige IPC-gebruikers ontwrig word.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Toegepaste ketting: veranderbare Cloud Files-plekhouers + Object Manager-padwisseling

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), gepubliseer as ’n omseiling vir RoguePlanet (CVE-2026-50656), toon ’n breër uitbuitingspatroon: laat ’n bevoorregte skandeerder een voorstelling van ’n logiese lêer klassifiseer, verander dan sowel die grepe as die naamruimte-resolusie daarvan voordat remediëring dit gebruik. Die PoC kombineer ’n TOCTOU-kwessie tydens Cloud Files-hidrasie, ’n Object Manager-skadu-gids-terugval, vaslegging van ’n CLFS-gegenereerde naam en ’n plaaslike skakel na ’n administratiewe deel om Defender se opruiming in ’n beskermde DLL-skryfaksie te omskep.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Vervang inhoud deur Cloud Files-hidrasie

Registreer ’n gids waarop die aanvaller kan skryf as ’n Cloud Files-sinkroniseringswortel, koppel ’n `CF_CALLBACK_TYPE_FETCH_DATA`-terugroeping en skep ’n plekhouer waarvan die geadverteerde grootte ooreenstem met ’n deterministiese opsporingsneller, soos die EICAR-ZIP. Die eerste haalbewerking gee die sneller terug en verander die toestand van die terugroeping; latere haalbewerkings gee die loonvrag terug. Nadat die skandeerder die eerste voorstelling geklassifiseer het, verkry die oordragsleutel en begin hidrasie weer met metadata wat die loonvraggrootte weerspieël; dwing dan hidrasie tot EOF.<sup>[[4]](#references)</sup>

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

Die sekuriteitsgrens faal as die skandering, uitspraak en remediëring slegs na ’n padnaam of plekhouer-identiteit verwys: nie een waarborg dat ’n latere hidrasie die grepe sal teruggee wat ondersoek is nie.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Verander ’n onveranderlike pad deur ’n skadu-gids-terugval

Skep ’n teiken-Object Manager-gids en ’n tweede gids met `NtCreateDirectoryObjectEx`, en gee die teikenhandvatsel as sy skadu-/terugvalgids deur. Plaas ’n inskrywing met dieselfde naam, `WD_SCAN`, in albei resolusielae: die sigbare inskrywing wys na die normale werkgids, terwyl die terugvalinskrywing na `\CLFS\??\<working-directory>` wys. Gee Defender slegs die onveranderlike pad hieronder; deur die sigbare skakel te verwyder terwyl die bewerking aktief is, laat jy dieselfde string na die CLFS-gesteunde inskrywing terugval.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Dit verskil van die gebruik van skadugidse bloot om opsoek te vertraag: die aanvaller verander die **betekenis** van ’n voorheen aanvaarde pad sonder om die string daarvan te wysig.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Vang die gegenereerde naam vas en installeer ’n lêernaamspesifieke skakel

Hou die werkgids dop met `ReadDirectoryChangesW`. Verwyder met die eerste `FILE_ACTION_ADDED` die sigbare `WD_SCAN`-skakel om terugvalopsoek te aktiveer. Vang die tweede gegenereerde lêernaam vas, maak daardie CLFS-verwante lêer oop en sluit die reeks `0..MAXLONGLONG` met `LockFileEx`. Vervang, terwyl die bevoorregte bewerking gestuit is, `WD_SCAN` in die sigbare gids met ’n regte Object Manager-gids en skep ’n kind-simboliese skakel met die waargenome lêernaam as naam (die PoC stroop die laaste vier karakters daarvan). Laat dit deur plaaslike SMB na die beskermde bestemming wys:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Die onbevoorregte proses kan nie self na daardie bestemming skryf nie, maar Defender se SYSTEM-konteks kan deur die teruglus-administratiewe deel gaan. Deur waarneming van die gegenereerde naam met ’n lêernaamspesifieke Object Manager-skakel te kombineer, hoef die remediëringsartefak nie vooraf voorspel te word nie.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Stabiliseer die opruimingswedloop en aktiveer ’n bevoorregte laaier

Voor die skandering stoor die PoC ’n geldige PE (`ntdll.dll`) in die plekhouer se `:stream`-NTFS-alternatiewe datastroom. Nadat herleiding die beskermde basislêer geskep het, maak dit `phoneinfo.dll:stream` met uitvoertoegang oop en hou ’n `PAGE_EXECUTE_READ | SEC_IMAGE`-kartering lewend terwyl opruiming hervat; die lewendige lêer-/seksie-objekte beperk verwydering of vervanging tydens die finale wedloop. Die herbeginde hidrasie gee nou die loonvrag-DLL in plaas van EICAR terug, sodat die beskermde basislêer kode bevat wat deur die aanvaller beheer word.<sup>[[4]](#references)</sup>

’n Beskermde skryfbewerking word dan na SYSTEM-uitvoering omgeskakel deur ’n vervaardigde `Report.wer` onder `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` te plaas en `\Microsoft\Windows\Windows Error Reporting\QueueReporting` via die Taakskeduleerder se COM-API aan te roep. In hierdie ketting laai bevoorregte WER-verwerking die geplante `C:\Windows\System32\phoneinfo.dll`; ’n benoemde-pypverbinding dien as die sein vir loonvraguitvoering.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Opsporingsaanwysers

Nuttige korrelasies is meer spesifiek as enige enkele tydelike lêernaam en dek al die naamsruimtooorgange in die ketting:<sup>[[4]](#references)</sup>

- ’n Nuut geregistreerde Cloud Files-verskaffer, gevolg deur EICAR-opsporing en `CF_OPERATION_TYPE_RESTART_HYDRATION` op dieselfde plekhouer.
- Object Manager-paaie wat `WD_TARGET_*`, `WD_SHADOW_*` of `WD_SCAN` bevat, veral ’n skanpad onder `\\.\globalroot\BaseNamedObjects\Restricted\`.
- CLFS-lêerskepping, gevolg deur ’n eksklusiewe slot op die hele lêer en teruglus-toegang tot `\\127.0.0.1\C$\Windows\System32\*.dll` vanuit ’n bevoorregte sekuriteitsproses.
- Skepping van ’n System32-DLL saam met ’n NTFS-ADS, gevolg deur `SEC_IMAGE`-kartering van die stroom.
- ’n Aanvaller-geskepte WER-touinskrywing, gevolg deur ’n ongewone handmatige uitvoering van `\Microsoft\Windows\Windows Error Reporting\QueueReporting` en die laai van ’n beeldlêer van die geplante DLL.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Toegepaste ketting: ’n oplock-beheerde koppelpuntwisseling teen bevoorregte remediëring

’n Herbruikbare LPE-patroon kom voor wanneer ’n bevoorregte skandeerder ’n lêer onder aanvallerbeheer nagaan en dit later remediëer deur die **padnaam** weer oop te maak, eerder as om met gevalideerde handvatsels voort te gaan. FalconFlank is ’n openbare voorbeeld wat CrowdStrike Falcon se Office-werkvloei vir makroverwydering teiken; die bewaarplek beweer dat dit op Windows 11 25H2 en Windows Server 2025 getoets is met die betrokke beleid geaktiveer, maar publiseer geen CVE nie, reeks geraakte bouweergawes, verskaffersadvies of pleisterstatus nie; beskou die produkspesifieke bewering dus as ongeverifieerd en afhanklik van die bouweergawe.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Wedloopuitleg

1. Bou ’n skryfbare boom waarvan die finale relatiewe naam nuttig is by die beoogde bestemming. Die voorbeeld gebruik `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, maar skryf aanvanklik ’n OLE-makrodokument—nie ’n PE-DLL nie—na `bcrypt.dll`. Inhoudgebaseerde opsporing aktiveer die remediëring terwyl die aanvallerbeheerde basisnaam vir die latere sylaai behoue bly.<sup>[[5]](#references)</sup>
2. Maak die gidse oop met ruim delingsregte en `FILE_OPEN_REPARSE_POINT`, en versoek dan ’n asinkrone RH-oplock op die sneller met `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` en `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Wag vir die oorvleuelde gebeurtenis en gebruik die voltooiing daarvan as die aanduiding om die pad te wissel. ’n RH-oplockbreekkennisgewing is raadgewend en nie ’n bewys dat elke botsende bewerking geblokkeer word nie; uitbuitbaarheid hang dus steeds af van die slagoffer se presiese oopmaak-/remediëringsvolgorde.<sup>[[5]](#references)[[7]](#references)</sup>
3. Verwyder ná die breuk die blaargids met `FileDispositionInformationEx` (inligtingsklas 64) deur die uitvee- plus POSIX-semantiekvlae te gebruik, maak die handvatsel toe en pas ’n `IO_REPARSE_TAG_MOUNT_POINT` op die nou leë ouergids toe met `FSCTL_SET_REPARSE_POINT_EX`. Die koppelpunt herlei die onveranderde agtervoegsel na ’n beskermde boom soos `\\SystemRoot\\System32\\WindowsPowerShell`; die instelling van ’n herontledingspunt misluk as die gids nie leeg is nie, wat die voorafgaande uitvee-stap verklaar.<sup>[[5]](#references)[[8]](#references)</sup>
4. Hervat die bevoorregte werkvloei. As dit die string weer oplos sonder om te bevestig dat die gidsketting en finale objek dieselfde is as dié wat voorheen nagegaan is, lei dieselfde logiese padnaam nou na die aanvallergekose beskermde gids. In die voorbeeld word sukses getoets deur `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` vanuit die oorspronklike proses weer oop te maak vir lees/skryf; dit onderskei die skryfprimitief wat deur ’n verwarde gevolmagtigde moontlik gemaak word van die latere kode-uitvoeringstadium.<sup>[[5]](#references)</sup>
5. Vervang die resulterende lêer met die werklike DLL en aktiveer ’n bevoorregte laaier. Die PoC gebruik `CreateTransaction` + `CreateFileTransacted`, verkort die lêer, karteer die plaasvervanger met die grootte van die DLL, kopieer die PE en voer die transaksie deur; TxF bind die lêerhandvatsel en daaropvolgende handvatselgebaseerde bewerkings aan die transaksie, maar dit is ’n vervangingsmeganisme ná die resiesituasie, nie die bron van die mislukking van die voorreggrens nie.<sup>[[5]](#references)[[9]](#references)</sup>
6. Voer laastens ’n bestaande bevoorregte geskeduleerde taak uit waarvan die uitvoerbare lêer die aangeplante aangrensende lêernaam ondersoek. FalconFlank roep `\\Microsoft\\Windows\\Application Experience\\MareBackup` aan, wag totdat die DLL met `\\??\\pipe\\FALCONFLANK` verbind, en skrap dan die aangeplante lêer. Moenie ’n spesifieke resulterende token bloot op grond van die taaknaam aanvaar nie—verifieer die gelanseerde proses, modulepad, integriteitsvlak en token op die getoetste bouweergawe.<sup>[[5]](#references)</sup>

Die kernouditvraag is dus nie “valideer die diens die oorspronklike invoerpad?” nie, maar “bly elke bevoorregte mutasie gebind aan dieselfde oopgemaakte lêer- en gidsobjekte wat gevalideer is?” Deur handvatsels tydens die kontrole en gebruik oop te hou, kindobjekte relatief tot ’n vertroude gidshandvatsel oop te maak, onverwagte herontledingsmerkers te verwerp en lêeridentiteit voor mutasie weer te valideer, sluit hierdie klas padnaamvervangingsfout uit.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Opsporing en PoC-triage

Opsporing met ’n hoë seinwaarde korreleer die naamruimtoorgang met die bevoorregte verbruiker: ’n OLE-kopskrif onder ’n DLL-basisnaam in ’n tydelike boom met ’n GUID-naam, ’n oplock-onderbreking, POSIX-styl-verwydering van die blaargids, skepping van ’n koppelpunt wat na ’n beskermde Windows-gids verwys, en skepping of wysiging van dieselfde basisnaam onder daardie bestemming. Voeg vir die openbare voorbeeld `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, handmatige uitvoering van `MareBackup` en die benoemde pyp `FALCONFLANK` as nouer soekpunte by; nie een is op sy eie voldoende nie.<sup>[[5]](#references)</sup>

Wanneer jy die PoC reproduseer, hou rekening met drie betroubaarheidsfoute in die gepubliseerde bron: dit roep `FlushFileBuffers` aan met die ingebedde greep-skikkingswyser in plaas van die lêerhandvatsel, toets ’n verouderde `HRESULT` ná `GetFolder`, `GetTask` en `Run`, en gebruik onbegrensde herprobeer-/waglusse vir gidsverwydering, herontledingskepping, die oplock-gebeurtenis en pypverbinding.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Bedryfsoorwegings

- **Kombineer primitiewe** – Jy kan ’n lang naam *per vlak* in ’n gidsketting gebruik om die vertraging verder te verhoog totdat jy die `UNICODE_STRING`-grootteperk bereik.
- **Eenmalige foute** – Die verlengde tydvenster (tientalle mikrosekondes tot minute) maak “enkele sneller”-foute realisties wanneer dit saam met SVE-affiniteitsvaspenning of hiperviseurondersteunde vooruitbeplanningonderbreking gebruik word.
- **Newe-effekte** – Die vertraging raak slegs die kwaadwillige pad, dus bly die algehele stelselwerkverrigting onaangetas; verdedigers sal dit selde opmerk tensy hulle naamruimgroei monitor.
- **Opruiming** – Hou handvatsels na elke gids/objek wat jy skep sodat jy daarna `NtMakeTemporaryObject`/`NtClose` kan aanroep. Onbegrensde gidskettings kan andersins ná herlaai voortbestaan.
- **Lêerstelselresiesituasies** – As die kwesbare pad uiteindelik deur NTFS opgelos word, kan jy ’n Oplock (bv. `SetOpLock.exe` uit dieselfde gereedskapstel) op die lêer daaragter plaas terwyl die OM-vertraging loop, sodat die verbruiker vir bykomende millisekondes gevries word sonder om die OM-grafiek te verander.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Verdedigingsnotas

- Kernelkode wat op benoemde objekte staatmaak, moet sekuriteitsensitiewe toestand *ná* die opening herbevestig, of ’n verwysing neem voordat dit nagegaan word (om die TOCTOU-gaping te sluit).
- Dwing boonste perke op OM-pad-diepte/-lengte af voordat gebruikerbeheerde name gedereferensieer word. Deur buitensporig lang name te verwerp, word aanvallers teruggedwing na die mikrosekondevenster.
- Instrumenteer groei in die objekbestuurder se naamruimte (ETW `Microsoft-Windows-Kernel-Object`) om verdagte kettings van duisende komponente onder `\BaseNamedObjects` op te spoor.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Project Zero – Windows-uitbuitingstegnieke: wen van wedlooptoestande met padopsoeke](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (vaslegging be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (vaslegging 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn – FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn – FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn – Hoe om Transactional NTFS te gebruik](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
