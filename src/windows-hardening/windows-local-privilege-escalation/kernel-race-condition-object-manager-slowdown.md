# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Unyonyaji wa Masharti ya Mashindano ya Kernel kupitia Njia za Polepole za Kidhibiti cha Vipengee

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Kwa nini kurefusha muda wa mashindano ni muhimu

Matukio mengi ya LPE ya kernel ya Windows hufuata muundo wa kawaida `check_state(); NtOpenX("name"); privileged_action();`. Kwenye maunzi ya kisasa, `NtOpenEvent`/`NtOpenSection` isiyo kwenye akiba hutatua jina fupi kwa takriban µs 2, hivyo kuacha karibu hakuna muda wa kubadilisha hali iliyokaguliwa kabla ya kitendo salama kutekelezwa. Kwa kulazimisha kimakusudi utafutaji wa Nafasi ya Majina ya Kidhibiti cha Vipengee (OMNS) katika hatua ya 2 kuchukua makumi ya mikrosekunde, mshambulizi hupata muda wa kutosha kushinda mara kwa mara mashindano ambayo vinginevyo yangekuwa ya kubahatisha, bila kuhitaji majaribio maelfu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>Mambo ya msingi kuhusu utendaji wa ndani wa utafutaji wa Kidhibiti cha Vipengee

* **Muundo wa OMNS** – Majina kama vile `\BaseNamedObjects\Foo` hutatuliwa saraka moja baada ya nyingine. Kila kipengele husababisha kernel kutafuta/kufungua *Saraka ya Vipengee* na kulinganisha mifuatano ya Unicode. Viungo vya kiishara (kwa mfano, herufi za viendeshi) vinaweza kufuatwa njiani.
* **Kikomo cha UNICODE_STRING** – Njia za OM huhifadhiwa ndani ya `UNICODE_STRING` ambayo `Length` yake ni thamani ya biti 16. Kikomo kamili ni baiti 65,535 (alama za msimbo za UTF-16 32,767). Kwa viambishi awali kama `\BaseNamedObjects\`, mshambulizi bado ana udhibiti wa takriban vibambo 32,000.
* **Mahitaji ya awali ya mshambulizi** – Mtumiaji yeyote anaweza kuunda vipengee ndani ya saraka zinazoweza kuandikwa kama vile `\BaseNamedObjects`. Msimbo ulio hatarini unapotumia jina lililo ndani ya saraka hiyo, au kufuata kiungo cha kiishara kinachoelekeza huko, mshambulizi hudhibiti kasi ya utafutaji bila ruhusa maalumu.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Mbinu ya 1 ya kupunguza kasi – Kipengele kimoja cha urefu wa juu kabisa

Gharama ya kutatua kipengele huwa takriban sawia na urefu wake kwa sababu kernel lazima ilinganishe Unicode na kila ingizo katika saraka mama. Kuunda tukio lenye jina la urefu wa kB 32 huongeza mara moja muda wa `NtOpenEvent` kutoka takriban µs 2 hadi µs 35 kwenye Windows 11 24H2 (mazingira ya majaribio ya Snapdragon X Elite).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Vidokezo vya vitendo*

- Unaweza kufikia kikomo cha urefu kwa kutumia kipengee chochote cha kernel chenye jina (matukio, sehemu, semafori…).
- Viungo vya kiishara au sehemu za uchakataji upya zinaweza kuelekeza jina fupi la “mwathiriwa” kwenye kipengele hiki kikubwa, ili kupunguza kasi kwa uwazi.
- Kwa kuwa kila kitu kiko katika nafasi za majina zinazoweza kuandikwa na mtumiaji, mzigo huu hufanya kazi kutoka kiwango cha kawaida cha uadilifu wa mtumiaji.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Mbinu ya 2 ya kupunguza kasi – Saraka za kina za kujirudia

Toleo kali zaidi hutenga mlolongo wa maelfu ya saraka (`\BaseNamedObjects\A\A\...\X`). Kila hatua huanzisha mantiki ya utatuzi wa saraka (ukaguzi wa ACL, utafutaji wa heshi, uhesabuji wa marejeleo), kwa hiyo muda wa kila kiwango ni mkubwa kuliko ule wa ulinganishaji mmoja wa mfuatano. Kwa takriban viwango 16,000 (vinavyowekewa kikomo na ukubwa huo huo wa `UNICODE_STRING`), vipimo vya majaribio hupita kizingiti cha µs 35 kilichofikiwa kwa kutumia vipengele virefu vya sehemu moja.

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

* Badilisha herufi katika kila kiwango (`A/B/C/...`) ikiwa saraka mama inaanza kukataa nakala zinazofanana.
* Weka safu ya vishikio ili uweze kufuta mlolongo huo kwa usafi baada ya unyonyaji na kuepuka kuchafua nafasi ya majina.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Mbinu ya 3 ya kupunguza kasi – Saraka kivuli, migongano ya heshi na uelekezaji upya wa viungo vya kiishara (dakika badala ya mikrosekunde)

Saraka za vipengee zinaunga mkono **saraka kivuli** (utafutaji wa akiba) na jedwali za heshi zilizogawanywa katika ndoo kwa ajili ya maingizo. Tumia vibaya vyote viwili pamoja na kikomo cha uelekezaji upya cha vipengele 64 vya viungo vya kiishara ili kuzidisha ucheleweshaji bila kuzidi urefu wa `UNICODE_STRING`:

1. Unda saraka mbili chini ya `\BaseNamedObjects`, k.m. `A` (kivuli) na `A\A` (lengwa). Unda ya pili ukitumia ya kwanza kama saraka kivuli (`NtCreateDirectoryObjectEx`), ili utafutaji usipopata kitu ndani ya `A` uendelee hadi `A\A`.
2. Jaza kila saraka kwa maelfu ya **majina yanayogongana** yanayoingia kwenye kikapu kilekile cha heshi (k.m., badilisha tarakimu za mwisho huku ukidumisha thamani ileile ya `RtlHashUnicodeString`). Sasa utafutaji hupungua kasi na kuwa uchanganuzi wa mstari wa O(n) ndani ya saraka moja.
3. Unda msururu wa takriban 63 wa **viungo vya ishara vya msimamizi wa objekti** vinavyoelekeza upya mara kwa mara hadi kwenye kiambishi tamati kirefu cha `A\A\…`, na hivyo kutumia bajeti ya uelekezaji upya. Kila uelekezaji upya huanzisha uchanganuzi upya kutoka mwanzo, na kuzidisha gharama ya migongano.
4. Utafutaji wa kipengele cha mwisho (`...\\0`) sasa huchukua **dakika** kwenye Windows 11 kunapokuwa na migongano 16 000 kwa kila saraka, na hivyo kutoa ushindi wa mbio unaokaribia kuhakikishwa kwa LPE za mara moja za kernel.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Kwa nini ni muhimu*: Kupungua kasi kwa dakika kadhaa hubadilisha LPE za mara moja zinazotegemea mbio kuwa matumizi mabaya yanayotabirika.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Vidokezo vya majaribio ya upya ya 2025 na zana zilizo tayari kutumika

- James Forshaw alichapisha tena mbinu hii pamoja na vipimo vya muda vilivyosasishwa kwenye Windows 11 24H2 (ARM64). Ufunguzi wa msingi bado huchukua takriban 2 µs; kipengele cha 32 kB huongeza muda huo hadi takriban 35 µs, na misururu ya saraka kivuli + migongano + uelekezaji upya mara 63 bado hufikia takriban dakika 3, ikithibitisha kuwa mbinu hizi bado zinafanya kazi kwenye matoleo ya sasa. Msimbo wa chanzo na kifaa cha kupimia utendaji viko kwenye chapisho lililosasishwa la Project Zero.<sup>[[1]](#references)</sup>
- Unaweza kuandika hati ya usanidi kwa kutumia kifurushi cha umma cha `symboliclink-testing-tools`: tumia `CreateObjectDirectory.exe` kuunda jozi ya kivuli/lengwa na `NativeSymlink.exe` kwenye kitanzi ili kutoa msururu wa hatua 63. Hii huepusha kuandika vifungashio vya `NtCreate*` kwa mkono na hudumisha ACL zikiwa thabiti.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Kupima muda wa dirisha la mbio

Weka kifaa kifupi cha kupimia ndani ya matumizi yako ya udhaifu ili kupima ukubwa wa dirisha kwenye maunzi ya mwathiriwa. Kipande cha msimbo hapa chini hufungua objekti lengwa mara `iterations` na kurejesha wastani wa gharama ya kila ufunguzi kwa kutumia `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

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

Matokeo hutumika moja kwa moja katika mkakati wako wa kuratibu mbio (k.m., idadi ya nyuzi za kazi zinazohitajika, vipindi vya kusubiri, na muda wa mapema unaohitaji kubadilisha hali inayoshirikiwa).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Mtiririko wa kazi ya unyonyaji wa udhaifu

1. **Tafuta ufunguzi ulio hatarini** – Fuatilia njia ya kernel (kupitia alama, ETW, ufuatiliaji wa hypervisor au uhandisi wa kubadili mwelekeo) hadi upate mwito wa `NtOpen*`/`ObOpenObjectByName` unaopitia jina linalodhibitiwa na mshambuliaji au kiungo cha ishara katika saraka inayoweza kuandikwa na mtumiaji.
2. **Badilisha jina hilo kwa njia ya polepole**
   - Unda kipengele kirefu au msururu wa saraka chini ya `\BaseNamedObjects` (au mzizi mwingine wa OM unaoweza kuandikwa).
   - Unda kiungo cha ishara ili jina linalotarajiwa na kernel sasa lielekeze kwenye njia ya polepole. Unaweza kuelekeza utafutaji wa saraka wa kiendeshi kilicho hatarini kwenye muundo wako bila kugusa lengwa la awali.
3. **Anzisha mbio**
   - Nyuzi A (mwathiriwa) hutekeleza msimbo ulio hatarini na kukwama ndani ya utafutaji wa polepole.
   - Nyuzi B (mshambuliaji) hubadilisha hali iliyolindwa (k.m., hubadilisha kishikio cha faili, huandika upya kiungo cha ishara, hubadilisha usalama wa objekti) Nyuzi A ikiwa imeshughulika.
   - Nyuzi A inapoendelea na kutekeleza kitendo chenye upendeleo, huona hali iliyopitwa na wakati na kutekeleza operesheni inayodhibitiwa na mshambuliaji.
4. **Safiisha** – Futa msururu wa saraka na viungo vya ishara ili kuepuka kuacha vitu vinavyotia shaka au kuvuruga watumiaji halali wa IPC.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Msururu uliotumika: vishikilia nafasi vya Cloud Files vinavyoweza kubadilishwa + ubadilishaji wa njia za Object Manager

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), iliyochapishwa kama njia ya kukwepa RoguePlanet (CVE-2026-50656), inaonyesha mtindo mpana zaidi wa unyonyaji: kufanya kichanganuzi chenye mapendeleo kuainisha uwakilishi mmoja wa faili ya kimantiki, kisha kubadilisha baiti zake na utatuzi wa nafasi ya majina kabla ya urekebishaji kuitumia. PoC inaunganisha TOCTOU ya uhamishaji wa data wa Cloud Files, njia mbadala ya saraka kivuli ya Object Manager, kunasa jina linalozalishwa na CLFS, na kiungo cha sehemu ya usimamizi ya ndani ili kubadilisha usafishaji wa Defender kuwa uandishi wa DLL iliyolindwa.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Badilisha maudhui kupitia uhamishaji wa data wa Cloud Files

Sajili saraka inayoweza kuandikwa na mshambulizi kama mzizi wa usawazishaji wa Cloud Files, unganisha callback ya `CF_CALLBACK_TYPE_FETCH_DATA`, na uunde kishikilia-mahali ambacho ukubwa wake uliotangazwa unalingana na kichochezi cha utambuzi kinachoweza kubainishwa, kama vile ZIP ya EICAR. Upataji wa data wa kwanza hurejesha kichochezi na kubadilisha hali ya callback; upataji unaofuata hurejesha mzigo. Baada ya kichanganuzi kuainisha uwakilishi wa kwanza, pata ufunguo wa uhamishaji na uanzishe upya uhamishaji wa data kwa metadata yenye ukubwa wa mzigo, kisha ulazimishe uhamishaji wa data ufike EOF.<sup>[[4]](#references)</sup>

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

Mpaka wa usalama hushindwa ikiwa uchanganuzi, uamuzi na urekebishaji hutegemea tu jina la njia au utambulisho wa kishikilia-mahali: hakuna kinachohakikisha kwamba uhamishaji wa data unaofuata utarejesha baiti zilizokaguliwa.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Badilisha njia isiyobadilika kupitia njia mbadala ya saraka kivuli

Unda saraka lengwa ya Object Manager na saraka ya pili kwa `NtCreateDirectoryObjectEx`, ukipitisha kishikio cha lengwa kama saraka yake kivuli/mbadala. Weka ingizo la `WD_SCAN` lenye jina sawa katika tabaka zote mbili za utatuzi: ingizo linaloonekana lielekeze kwenye saraka ya kawaida ya kazi, huku ingizo la njia mbadala lielekeze kwenye `\CLFS\??\<working-directory>`. Mpe Defender tu njia isiyobadilika iliyo hapa chini; kufuta kiungo kinachoonekana wakati operesheni inaendelea hufanya mfuatano huohuo uelekezwe kwenye ingizo linalotegemea CLFS.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Hili ni tofauti na kutumia saraka kivuli kwa lengo la kupunguza tu kasi ya utafutaji: mshambulizi hubadilisha **maana** ya njia iliyokubaliwa awali bila kubadilisha mfuatano wake.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Nasa jina linalozalishwa na usakinishe kiungo mahususi kwa jina la faili

Fuatilia saraka ya kazi kwa kutumia `ReadDirectoryChangesW`. Katika `FILE_ACTION_ADDED` ya kwanza, ondoa kiungo kinachoonekana cha `WD_SCAN` ili kuwezesha utafutaji wa njia mbadala. Nasa jina la faili la pili lililozalishwa, fungua faili hiyo inayohusiana na CLFS, na funga safu ya `0..MAXLONGLONG` kwa `LockFileEx`. Wakati operesheni yenye mapendeleo imesimama, badilisha `WD_SCAN` kwenye saraka inayoonekana kwa saraka halisi ya Object Manager na uunde kiungo cha ishara cha mtoto chenye jina lililotokana na jina la faili lililoonekana (PoC huondoa vibambo vyake vinne vya mwisho). Kielekeze kwenye lengwa lililolindwa kupitia SMB ya ndani:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Mchakato usio na mapendeleo hauwezi kuandika kwenye lengwa hilo wenyewe, lakini muktadha wa SYSTEM wa Defender unaweza kupitia sehemu ya usimamizi ya loopback. Kuunganisha uangalizi wa jina linalozalishwa na kiungo cha Object Manager mahususi kwa jina la faili huepusha haja ya kutabiri awali kifaa cha urekebishaji.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Imarisha hali ya mbio ya usafishaji na uanzishe kipakiaji chenye mapendeleo

Kabla ya kuchanganua, PoC huhifadhi PE halali (`ntdll.dll`) katika mtiririko mbadala wa data wa NTFS wa `:stream` wa kishikilia-mahali. Baada ya uelekezaji upya kuunda faili msingi iliyolindwa, hufungua `phoneinfo.dll:stream` kwa ruhusa ya kutekeleza na kudumisha ramani ya `PAGE_EXECUTE_READ | SEC_IMAGE` huku usafishaji ukiendelea; faili/vitu vya sehemu vilivyo hai huzuia kufutwa au kubadilishwa wakati wa hali ya mwisho ya mbio. Uhamishaji wa data ulioanzishwa upya sasa hurejesha DLL ya mzigo badala ya EICAR, kwa hiyo faili msingi iliyolindwa huwa na msimbo unaodhibitiwa na mshambulizi.<sup>[[4]](#references)</sup>

Uandishi uliolindwa hubadilishwa kuwa utekelezaji wa SYSTEM kwa kuweka `Report.wer` iliyotengenezwa chini ya `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` na kuendesha `\Microsoft\Windows\Windows Error Reporting\QueueReporting` kupitia API ya COM ya Kipanga Kazi. Katika mnyororo huu, uchakataji wa WER wenye mapendeleo ya juu hupakia `C:\Windows\System32\phoneinfo.dll` iliyopandikizwa; muunganisho wa bomba lenye jina hutumika kama ishara ya utekelezaji wa payload.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Viashiria vya utambuzi

Ulinganishaji wenye manufaa ni mahususi zaidi kuliko jina lolote moja la faili la muda na unajumuisha mabadiliko yote ya nafasi za majina katika mnyororo huu:<sup>[[4]](#references)</sup>

- Mtoa huduma mpya wa Cloud Files aliyesajiliwa, akifuatwa na utambuzi wa EICAR na `CF_OPERATION_TYPE_RESTART_HYDRATION` kwenye kishikilia nafasi hichohicho.
- Njia za Object Manager zenye `WD_TARGET_*`, `WD_SHADOW_*`, au `WD_SCAN`, hasa njia ya uchanganuzi iliyo chini ya `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Uundaji wa faili ya CLFS ukifuatwa na kufunga faili zima kwa upekee na ufikiaji wa loopback kwa `\\127.0.0.1\C$\Windows\System32\*.dll` kutoka kwa mchakato wa usalama wenye mapendeleo ya juu.
- Uundaji wa DLL ya System32 pamoja na NTFS ADS, ukifuatwa na ulinganishaji wa `SEC_IMAGE` wa mtiririko huo.
- Ingizo la foleni ya WER lililoundwa na mshambuliaji, likifuatwa na uendeshaji wa mkono usio wa kawaida wa `\Microsoft\Windows\Windows Error Reporting\QueueReporting` na upakiaji wa picha ya DLL iliyopandikizwa.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Mnyororo uliotekelezwa: ubadilishaji wa sehemu ya kupachika unaodhibitiwa na oplock dhidi ya urekebishaji wenye mapendeleo ya juu

Muundo wa LPE unaoweza kutumika tena hujitokeza wakati kichanganuzi chenye mapendeleo ya juu hukagua faili inayodhibitiwa na mshambuliaji na baadaye kuirekebisha kwa kuifungua tena kupitia **njia ya jina** badala ya kuendelea kutumia vipini vilivyothibitishwa. FalconFlank ni mfano wa umma unaolenga mtiririko wa kazi wa kuondoa makro za Office wa CrowdStrike Falcon; hazina hii inadai kuwa ilijaribiwa kwenye Windows 11 25H2 na Windows Server 2025 huku sera husika ikiwa imewashwa, lakini haichapishi CVE, wigo wa matoleo yaliyoathiriwa, ushauri wa muuzaji, wala hali ya viraka, kwa hivyo dai mahususi la bidhaa lichukuliwe kuwa halijathibitishwa na linategemea muundo.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Mpangilio wa mbio

1. Unda mti unaoweza kuandikwa ambao jina lake la mwisho la kulingana na njia ni muhimu katika eneo lengwa. Mfano unatumia `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, lakini mwanzoni huandika hati ya makro ya OLE—si DLL ya PE—kwenye `bcrypt.dll`. Utambuzi unaotegemea maudhui huanzisha urekebishaji huku ukihifadhi jina la msingi linalodhibitiwa na mshambuliaji kwa ajili ya uenezaji wa kando unaofuata.<sup>[[5]](#references)</sup>
2. Fungua saraka kwa ruhusa pana za kushiriki na `FILE_OPEN_REPARSE_POINT`, kisha uombe oplock ya RH ya kisawazishi kwenye kichochezi kwa kutumia `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE`, na `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Subiri tukio la operesheni iliyofunikwa na utumie kukamilika kwake kama ishara ya kubadilisha njia. Arifa ya kuvunjika kwa oplock ya RH ni ya ushauri, si uthibitisho kwamba kila operesheni inayokinzana imezuiwa, kwa hivyo uwezekano wa kutumiwa vibaya bado hutegemea mfuatano kamili wa kufungua/kurekebisha wa mchakato lengwa.<sup>[[5]](#references)[[7]](#references)</sup>
3. Baada ya kuvunjika, ondoa saraka ya mwisho kwa `FileDispositionInformationEx` (darasa la taarifa 64) kwa kutumia alama za kufuta pamoja na semantiki za POSIX, funga kipini chake, kisha weka `IO_REPARSE_TAG_MOUNT_POINT` kwenye mzazi ambao sasa hauna kitu kwa kutumia `FSCTL_SET_REPARSE_POINT_EX`. Sehemu ya kupachika huelekeza kiambishi tamati kisichobadilika ndani ya mti uliolindwa kama vile `\\SystemRoot\\System32\\WindowsPowerShell`; kuweka sehemu ya reparse hushindikana ikiwa saraka haina utupu, jambo linaloeleza hatua ya awali ya kufuta.<sup>[[5]](#references)[[8]](#references)</sup>
4. Endeleza mtiririko wa kazi wenye mapendeleo ya juu. Ikiwa utatatua mfuatano huo tena bila kuthibitisha kwamba mnyororo wa saraka na kitu cha mwisho ni vile vilivyokaguliwa awali, njia ileile ya kimantiki sasa itafikia saraka iliyolindwa iliyochaguliwa na mshambuliaji. Katika mfano huu, mafanikio hupimwa kwa kufungua tena `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` kwa ruhusa ya kusoma/kuandika kutoka kwa mchakato asilia; hili hutofautisha mbinu ya kuandika ya kutumia vibaya mamlaka ya mpatanishi na hatua ya baadaye ya utekelezaji wa msimbo.<sup>[[5]](#references)</sup>
5. Badilisha faili lililotokana na hilo kwa DLL halisi na uwashe kipakiaji chenye mapendeleo. PoC hutumia `CreateTransaction` + `CreateFileTransacted`, hukata faili, hupanga badala yake yenye ukubwa wa DLL, hunakili PE, kisha hufanya commit; TxF hufunga kishikio cha faili na shughuli zinazofuata zinazotegemea kishikio kwenye muamala, lakini hii ni njia ya kubadilisha faili baada ya shindano, si chanzo cha hitilafu ya mpaka wa mapendeleo.<sup>[[5]](#references)[[9]](#references)</sup>
6. Hatimaye, endesha kazi iliyopo ya mpangilio yenye mapendeleo ambayo kitekelezi chake huchunguza jina la faili jirani lililopandikizwa. FalconFlank huomba `\\Microsoft\\Windows\\Application Experience\\MareBackup`, husubiri DLL iunganishe kwenye `\\??\\pipe\\FALCONFLANK`, kisha hufuta faili lililopandikizwa. Usikisie tokeni itakayopatikana kwa kutegemea jina la kazi pekee—thibitisha mchakato ulioanzishwa, njia ya moduli, kiwango cha uadilifu na tokeni kwenye toleo lililojaribiwa.<sup>[[5]](#references)</sup>

Kwa hiyo, swali kuu la ukaguzi si “je, huduma huthibitisha njia asili ya ingizo?” bali ni “je, kila mabadiliko yenye mapendeleo hubaki yamefungamanishwa na faili na vitu vilevile vya saraka vilivyofunguliwa na kuthibitishwa?” Kuhifadhi vishikio kuanzia ukaguzi hadi matumizi, kufungua vitu vya watoto kuhusiana na kishikio cha saraka inayoaminika, kukataa lebo zisizotarajiwa za reparse, na kuthibitisha upya utambulisho wa faili kabla ya kulibadilisha huzuia aina hii ya hitilafu ya kubadilisha jina la njia.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Ugunduzi na uchunguzi wa PoC

Ugunduzi wenye ishara thabiti huunganisha mabadiliko ya nafasi ya majina na mtumiaji mwenye mapendeleo: kichwa cha OLE chini ya jina la DLL kwenye mti wa muda uliopewa jina la GUID, kuvunjika kwa oplock, kuondolewa kwa mtindo wa POSIX kwa saraka ya mwisho, kuundwa kwa mount point inayoelekeza kwenye saraka ya Windows iliyolindwa, na kuundwa au kurekebishwa kwa faili lenye jina hilohilo chini ya lengwa hilo. Kwa mfano wa umma, ongeza `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, uendeshaji wa mkono wa `MareBackup`, na bomba lenye jina `FALCONFLANK` kama vielekezi mahususi zaidi; hakuna kimoja kinachotosha peke yake.<sup>[[5]](#references)</sup>

Unapozalisha upya PoC, zingatia kasoro tatu za uaminifu katika msimbo wa chanzo uliochapishwa: huita `FlushFileBuffers` kwa kutumia kielekezi cha safu ya baiti iliyopachikwa badala ya kishikio cha faili, hukagua `HRESULT` ya zamani baada ya `GetFolder`, `GetTask` na `Run`, na hutumia mizunguko ya majaribio/upangaji wa kusubiri isiyo na kikomo kwa ajili ya kufuta saraka, kuunda reparse, tukio la oplock na muunganisho wa bomba.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Mazingatio ya kiutendaji

- **Changanya mbinu msingi** – Unaweza kutumia jina refu *kwa kila ngazi* katika mnyororo wa saraka ili kuongeza muda wa kusubiri zaidi, hadi ufikie kikomo cha ukubwa wa `UNICODE_STRING`.
- **Hitilafu za jaribio moja** – Dirisha lililopanuliwa (makumi ya mikrosekunde hadi dakika) hufanya hitilafu za “kichocheo kimoja” ziwezekane zikioanishwa na kufunga mshikamano wa CPU au kusimamisha utekelezaji kwa usaidizi wa hypervisor.
- **Madhara** – Kupungua kwa kasi huathiri njia hasidi pekee, kwa hiyo utendaji wa mfumo kwa jumla hauathiriki; watetezi hawataligundua mara chache isipokuwa wafuatilie ukuaji wa nafasi ya majina.
- **Usafishaji** – Hifadhi vishikio vya kila saraka/kitu unachounda ili baadaye uweze kuita `NtMakeTemporaryObject`/`NtClose`. Vinginevyo, minyororo ya saraka isiyo na kikomo inaweza kubaki hata baada ya kuwasha upya.
- **Mashindano ya mfumo wa faili** – Ikiwa njia iliyo katika hatari hatimaye hupitia NTFS, unaweza kuweka Oplock (kwa mfano, `SetOpLock.exe` kutoka kwenye zana hiyo hiyo) kwenye faili tegemezi wakati upunguzaji kasi wa OM unaendelea, na kumzuia mtumiaji kwa milisekunde za ziada bila kubadilisha grafu ya OM.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Maelezo ya kujilinda

- Msimbo wa kernel unaotegemea vitu vyenye majina unapaswa kuthibitisha upya hali nyeti kwa usalama *baada ya* kufungua, au kupata rejeleo kabla ya ukaguzi (kufunga pengo la TOCTOU).
- Weka vikomo vya juu vya kina/urefu wa njia za OM kabla ya kuelekeza kwa majina yanayodhibitiwa na mtumiaji. Kukataa majina marefu kupita kiasi huwalazimisha washambuliaji kurejea kwenye dirisha la mikrosekunde.
- Fuatilia ukuaji wa nafasi ya majina ya msimamizi wa vitu (ETW `Microsoft-Windows-Kernel-Object`) ili kugundua minyororo inayotia shaka yenye maelfu ya vipengele chini ya `\BaseNamedObjects`.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Project Zero – Mbinu za Unyonyaji wa Windows: Kushinda Masharti ya Mashindano kwa Kutafuta Njia](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (mabadiliko be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (wasilisho 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Jifunze Microsoft - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Mafunzo ya Microsoft - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - Jinsi ya Kutumia NTFS ya Muamala](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
