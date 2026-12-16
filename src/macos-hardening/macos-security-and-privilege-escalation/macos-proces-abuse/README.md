# <span class="translation-source-anchor" id="macos-process-abuse"></span>Matumizi Mabaya ya Michakato ya macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Taarifa za Msingi kuhusu Michakato

Mchakato ni mfano wa programu inayotekelezwa, hata hivyo michakato haitekelezi msimbo; nyuzi ndizo hufanya hivyo. Kwa hiyo **michakato ni vyombo tu vya kuendeshea nyuzi** , vinavyotoa kumbukumbu, vifafanuzi, milango, ruhusa...

Kwa kawaida, michakato ilianzishwa ndani ya michakato mingine (isipokuwa PID 1) kwa kuita **`fork`** , ambayo ingeunda nakala halisi ya mchakato wa sasa, kisha **mchakato mtoto** kwa kawaida ungeita **`execve`** ili kupakia programu mpya na kuiendesha. Kisha, **`vfork`** ilianzishwa ili kuharakisha mchakato huu bila kunakili kumbukumbu.\
Kisha **`posix_spawn`** ilianzishwa ili kuunganisha **`vfork`** na **`execve`** katika mwito mmoja na kupokea alama:

- `POSIX_SPAWN_RESETIDS`: Weka upya vitambulisho vinavyotumika viwe sawa na vitambulisho halisi
- `POSIX_SPAWN_SETPGROUP`: Weka uanachama wa kikundi cha mchakato
- `POSUX_SPAWN_SETSIGDEF`: Weka tabia chaguomsingi ya ishara
- `POSIX_SPAWN_SETSIGMASK`: Weka barakoa ya ishara
- `POSIX_SPAWN_SETEXEC`: Tekeleza katika mchakato huohuo (kama `execve` iliyo na chaguo zaidi)
- `POSIX_SPAWN_START_SUSPENDED`: Anza ikiwa imesitishwa
- `_POSIX_SPAWN_DISABLE_ASLR`: Anza bila ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Tumia kigawaji cha Nano cha libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Ruhusu `rwx` kwenye sehemu za data
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Funga maelezo yote ya faili kwa chaguomsingi wakati wa exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Fanya biti za juu za mtelezo wa ASLR ziwe za nasibu

Zaidi ya hayo, `posix_spawn` hupokea mipangilio ya **`posix_spawnattr`** inayodhibiti vipengele vya mchakato ulioanzishwa na maingizo ya **`posix_spawn_file_actions`** yanayorekebisha vifafanuzi vya faili.

Mchakato unapokufa, hutuma **msimbo wa kurejesha kwa mchakato mzazi** (ikiwa mzazi amekufa, mzazi mpya huwa PID 1) kupitia ishara `SIGCHLD`. Mzazi huhitaji kupata thamani hii kwa kuita `wait4()` au `waitid()`, na hadi hilo litokee, mtoto hubaki katika hali ya zombie, ambapo bado huorodheshwa lakini hautumii rasilimali.

### <span class="translation-source-anchor" id="pids"></span>PID

PID, yaani vitambulishi vya michakato, hutambulisha mchakato mmoja wa kipekee. Katika XNU, **PID** zina **biti 64** , huongezeka kwa mfuatano usiokatika na **hazizunguki kamwe** (ili kuzuia matumizi mabaya).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Vikundi vya Michakato, Vikao na Miungano

**Michakato** inaweza kuwekwa katika **vikundi** ili kurahisisha kuisimamia. Kwa mfano, amri katika hati ya shell zitakuwa katika kikundi kimoja cha michakato, kwa hiyo inawezekana **kuzitumia ishara pamoja** kwa kutumia kill, kwa mfano.\
Pia inawezekana **kupanga michakato katika vipindi**. Mchakato unapoanzisha kipindi (`setsid(2)`), michakato yake ya watoto huwekwa ndani ya kipindi hicho, isipokuwa ianzishe vipindi vyake yenyewe.

Coalition ni njia nyingine ya kupanga michakato katika Darwin. Mchakato unapojiunga na coalition, unaweza kufikia rasilimali za kundi, kushiriki ledger au kukabili Jetsam. Coalitions zina majukumu tofauti: Kiongozi, huduma ya XPC, Kiendelezi.

### <span class="translation-source-anchor" id="credentials--personae"></span>Vitambulisho na Personae

Kila mchakato huwa na **vitambulisho** vinavyo **ainisha mapendeleo yake** katika mfumo. Kila mchakato huwa na `uid` moja ya msingi na `gid` moja ya msingi (ingawa unaweza kuwa mwanachama wa vikundi kadhaa).\
Pia inawezekana kubadilisha kitambulisho cha mtumiaji na kikundi ikiwa programu ya mfumo ina biti ya `setuid/setgid`.\
Kuna vitendaji kadhaa vya **kuweka uid/gid mpya**.

Simu ya mfumo ya **`persona`** hutoa seti **mbadala** ya **vitambulisho**. Kuchukua persona kunatumia uid, gid na uanachama wa vikundi vyake **kwa wakati mmoja**. Katika [**msimbo chanzo**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h), inawezekana kupata muundo:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Taarifa za Msingi za Threads

1. **POSIX Threads (pthreads):** macOS hutumia threads za POSIX (`pthreads`), ambazo ni sehemu ya API sanifu ya threading kwa C/C++. Utekelezaji wa pthreads katika macOS unapatikana katika `/usr/lib/system/libsystem_pthread.dylib`, ambao unatokana na mradi wa `libpthread` unaopatikana hadharani. Maktaba hii hutoa vitendaji vinavyohitajika kuunda na kudhibiti threads.
2. **Kuunda Threads:** Kitendaji cha `pthread_create()` hutumiwa kuunda threads mpya. Kwa ndani, kitendaji hiki huita `bsdthread_create()`, ambayo ni simu ya mfumo ya kiwango cha chini iliyo mahususi kwa kernel ya XNU (kernel ambayo macOS imejengwa juu yake). Simu hii ya mfumo hupokea alama mbalimbali zinazotokana na `pthread_attr` (sifa), ambazo hubainisha tabia ya thread, ikijumuisha sera za upangaji na ukubwa wa stack.
   - **Ukubwa Chaguomsingi wa Stack:** Ukubwa chaguomsingi wa stack kwa threads mpya ni KB 512, ambao unatosha kwa shughuli za kawaida lakini unaweza kurekebishwa kupitia sifa za thread ikiwa nafasi zaidi au kidogo inahitajika.
3. **Uanzishaji wa Thread:** Kitendaji cha `__pthread_init()` ni muhimu wakati wa kusanidi thread, na hutumia hoja ya `env[]` kuchanganua vigezo vya mazingira vinavyoweza kujumuisha maelezo kuhusu mahali na ukubwa wa stack.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Kusitishwa kwa Threads katika macOS

1. **Kumaliza Threads:** Kwa kawaida threads husitishwa kwa kuita `pthread_exit()`. Kitendaji hiki huruhusu thread kutoka kwa usafi, kikifanya usafishaji unaohitajika na kuiruhusu thread kutuma thamani ya marejesho kwa thread zozote zinazojiunga nayo.
2. **Usafishaji wa Thread:** Baada ya kuita `pthread_exit()`, kitendaji cha `pthread_terminate()` huitwa, na hushughulikia uondoaji wa miundo yote ya thread inayohusishwa. Hutoa nafasi iliyotengwa kwa milango ya thread ya Mach (Mach ni mfumo mdogo wa mawasiliano katika kernel ya XNU) na kuita `bsdthread_terminate`, simu ya mfumo inayoondoa miundo ya kiwango cha kernel inayohusishwa na thread.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Mifumo ya Usawazishaji

Ili kudhibiti ufikiaji wa rasilimali zinazoshirikiwa na kuepuka hali za mashindano, macOS hutoa primitivi kadhaa za usawazishaji. Hizi ni muhimu katika mazingira yenye nyuzi nyingi ili kuhakikisha uadilifu wa data na uthabiti wa mfumo:

1. **Muteksi:**
   - **Muteksi ya Kawaida (Sahihi: 0x4D555458):** Muteksi ya kawaida yenye matumizi ya kumbukumbu ya baiti 60 (baiti 56 za muteksi na baiti 4 za sahihi).
   - **Muteksi ya Haraka (Sahihi: 0x4d55545A):** Inafanana na muteksi ya kawaida lakini imeboreshwa kwa operesheni za haraka zaidi, na pia ina ukubwa wa baiti 60.
2. **Vigeu vya Masharti:**
   - Hutumika kusubiri masharti fulani yatokee, na vina ukubwa wa baiti 44 (baiti 40 pamoja na sahihi ya baiti 4).
   - **Sifa za Kigeu cha Masharti (Sahihi: 0x434e4441):** Sifa za usanidi wa vigeu vya masharti, zenye ukubwa wa baiti 12.
3. **Kigeu cha Mara Moja (Sahihi: 0x4f4e4345):**
   - Huhakikisha kwamba kipande cha msimbo wa uanzishaji kinaendeshwa mara moja tu. Ukubwa wake ni baiti 12.
4. **Vifuli vya Kusoma-Kuandika:**
   - Huruhusu wasomaji wengi au mwandishi mmoja kwa wakati mmoja, hivyo kuwezesha ufikiaji bora wa data inayoshirikiwa.
   - **Kifuli cha Kusoma-Kuandika (Sahihi: 0x52574c4b):** Kina ukubwa wa baiti 196.
   - **Sifa za Kifuli cha Kusoma-Kuandika (Sahihi: 0x52574c41):** Sifa za vifuli vya kusoma-kuandika, zenye ukubwa wa baiti 20.

> [!TIP]
> Baiti 4 za mwisho za vitu hivyo hutumika kugundua kufurika kwa bafa.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Vigeu vya Ndani vya Nyuzi (TLV)

**Vigeu vya Ndani vya Nyuzi (TLV)** katika muktadha wa faili za Mach-O (umbizo la vitekelezwa katika macOS) hutumika kutangaza vigeu vinavyohusu **kila nyuzi** katika programu yenye nyuzi nyingi. Hii huhakikisha kwamba kila nyuzi ina nakala yake tofauti ya kigeu, na kutoa njia ya kuepuka migongano na kudumisha uadilifu wa data bila kuhitaji mifumo ya wazi ya usawazishaji kama vile muteksi.

Katika C na lugha zinazohusiana, unaweza kutangaza kigeu cha ndani cha nyuzi kwa kutumia neno kuu **`__thread`** . Hivi ndivyo kinavyofanya kazi katika mfano wako:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Kipande hiki cha msimbo kinafafanua `tlv_var` kama kigeu cha ndani cha nyuzi. Kila nyuzi inayoendesha msimbo huu itakuwa na `tlv_var` yake, na mabadiliko yanayofanywa na nyuzi moja kwenye `tlv_var` hayataathiri `tlv_var` katika nyuzi nyingine.

Katika programu ya Mach-O, data inayohusiana na vigeu vya ndani vya nyuzi hupangwa katika sehemu maalum:

- **`__DATA.__thread_vars`**: Sehemu hii ina metadata kuhusu vigeu vya ndani vya nyuzi, kama vile aina zake na hali ya uanzishaji.
- **`__DATA.__thread_bss`**: Sehemu hii hutumika kwa vigeu vya ndani vya nyuzi ambavyo havijaanzishwa waziwazi. Ni sehemu ya kumbukumbu iliyotengwa kwa data inayoanzishwa kuwa sufuri.

Mach-O pia hutoa API maalum inayoitwa **`tlv_atexit`** ya kudhibiti vigeu vya ndani vya nyuzi nyuzi inapotoka. API hii hukuruhusu **kusajili vitendaji vya uharibifu**—vitendaji maalum vinavyosafisha data ya ndani ya nyuzi wakati nyuzi inapokoma.

### <span class="translation-source-anchor" id="threading-priorities"></span>Vipaumbele vya nyuzi za utekelezaji

Kuelewa vipaumbele vya nyuzi za utekelezaji kunahusisha kuchunguza jinsi mfumo wa uendeshaji unavyoamua ni nyuzi zipi zitekelezwe na wakati gani. Uamuzi huu huathiriwa na kiwango cha kipaumbele kilichowekwa kwa kila uzi. Katika mifumo ya macOS na inayofanana na Unix, hili hushughulikiwa kwa kutumia dhana kama `nice`, `renice` na madarasa ya Ubora wa Huduma (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice na Renice

1. **Nzuri:**
   - Thamani ya `nice` ya mchakato ni nambari inayoathiri kipaumbele chake. Kila mchakato una thamani ya nice kuanzia -20 (kipaumbele cha juu zaidi) hadi 19 (kipaumbele cha chini zaidi). Kwa kawaida, thamani ya nice ya chaguomsingi wakati mchakato unapoundwa ni 0.
   - Thamani ya chini ya nice (iliyo karibu zaidi na -20) huufanya mchakato kuwa na «ubinafsi» zaidi, na kuupa muda zaidi wa CPU ikilinganishwa na michakato mingine yenye thamani za juu za nice.
2. **Badilisha kipaumbele:**
   - `renice` ni amri inayotumiwa kubadilisha thamani ya nice ya mchakato ambao tayari unaendeshwa. Inaweza kutumiwa kurekebisha kipaumbele cha michakato kwa wakati halisi, kwa kuongeza au kupunguza mgao wake wa muda wa CPU kulingana na thamani mpya za nice.
   - Kwa mfano, ikiwa mchakato unahitaji rasilimali zaidi za CPU kwa muda, unaweza kupunguza thamani yake ya nice kwa kutumia `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Madarasa ya Ubora wa Huduma (QoS)

Madarasa ya QoS ni mbinu ya kisasa zaidi ya kushughulikia vipaumbele vya nyuzi za utekelezaji, hasa katika mifumo kama macOS inayotumia **Grand Central Dispatch (GCD)**. Madarasa ya QoS huwawezesha wasanidi programu **kuainisha** kazi katika viwango tofauti kulingana na umuhimu au uharaka wake. macOS hudhibiti upangaji wa vipaumbele vya nyuzi kiotomatiki kulingana na madarasa haya ya QoS:

1. **Mwingiliano na Mtumiaji:**
   - Darasa hili ni la kazi zinazoingiliana na mtumiaji kwa sasa au zinazohitaji matokeo ya haraka ili kutoa matumizi mazuri kwa mtumiaji. Kazi hizi hupewa kipaumbele cha juu zaidi ili kiolesura kiendelee kuitikia (kwa mfano, uhuishaji au ushughulikiaji wa matukio).
2. **Imeanzishwa na Mtumiaji:**
   - Kazi ambazo mtumiaji huzianzisha na kutarajia matokeo ya haraka, kama vile kufungua hati au kubofya kitufe kinachohitaji ukokotoaji. Hizi zina kipaumbele cha juu, lakini chini ya kazi za mwingiliano na mtumiaji.
3. **Huduma:**
   - Kazi hizi huchukua muda mrefu na kwa kawaida huonyesha kiashiria cha maendeleo (kwa mfano, kupakua faili au kuleta data). Zina kipaumbele cha chini kuliko kazi zilizoanzishwa na mtumiaji na si lazima zikamilike mara moja.
4. **Usuli:**
   - Darasa hili ni la kazi zinazofanya kazi chinichini na hazionekani kwa mtumiaji. Hizi zinaweza kuwa kazi kama kuorodhesha, kusawazisha au kuhifadhi nakala rudufu. Zina kipaumbele cha chini zaidi na athari ndogo sana kwenye utendaji wa mfumo.

Kwa kutumia madarasa ya QoS, wasanidi programu hawahitaji kudhibiti nambari mahususi za vipaumbele; badala yake, wanaweza kuzingatia aina ya kazi, huku mfumo ukiboresha rasilimali za CPU ipasavyo.

Zaidi ya hayo, kuna **sera tofauti za upangaji wa nyuzi** zinazotumiwa kubainisha seti ya vigezo vya upangaji ambavyo kipangaji kitazingatia. Hili linaweza kufanywa kwa kutumia `thread_policy_[set/get]`. Hili linaweza kuwa na manufaa katika mashambulizi ya hali ya mbio.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Matumizi Mabaya ya Michakato ya macOS

macOS hutoa mbinu nyingi za **michakato kuingiliana, kuwasiliana na kushiriki data**. Ingawa mbinu hizi ni muhimu kwa utendaji wa kawaida wa mfumo, washambuliaji wanaweza kuzitumia vibaya kwa ajili ya kudunga msimbo, kutekeleza msimbo au kufikia data.

### <span class="translation-source-anchor" id="library-injection"></span>Uingizaji wa Maktaba

Uingizaji wa maktaba ni mbinu ambayo mshambuliaji **hulazimisha mchakato kupakia maktaba hasidi**. Baada ya kuingizwa, maktaba hiyo hutekelezwa katika muktadha wa mchakato lengwa, na kumpa mshambuliaji ruhusa na ufikiaji sawa na wa mchakato huo.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Upakiaji wa Mach-O wa Tafakari

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Utekelezaji wa Hook za Kazi

Utekelezaji wa hook za kazi huhusisha **kunasa miito ya kazi** au ujumbe ndani ya msimbo wa programu. Kwa kuweka hook kwenye kazi, mshambuliaji anaweza **kubadilisha tabia** ya mchakato, kuchunguza data nyeti, au hata kudhibiti mtiririko wa utekelezaji.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Ughushi wa Rafu ya Miito ya ARM64/ARM64e

Ukurasa huu unahusu metadata ya unwind ya ARM64, vizuizi vya PAC vya arm64e, na minyororo ya miito ya sanisia.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Mawasiliano baina ya Michakato

Mawasiliano baina ya michakato (IPC) hurejelea mbinu mbalimbali ambazo michakato tofauti **hutumia kushiriki na kubadilishana data**. Ingawa IPC ni muhimu kwa programu nyingi halali, inaweza pia kutumiwa vibaya kuvuruga utengano wa michakato, kufichua taarifa nyeti, au kutekeleza vitendo visivyoidhinishwa.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Uingizaji katika Programu za Electron

Programu za Electron zinazoendeshwa zikiwa na vigezo maalum vya mazingira zinaweza kuwa katika hatari ya uingizaji wa michakato:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Uingizaji wa Chromium

Inawezekana kutumia alama `--load-extension` na `--use-fake-ui-for-media-stream` kutekeleza **shambulio la mtu-katikati-ya-kivinjari** linalowezesha kuiba mibofyo ya vitufe, trafiki, vidakuzi, kuingiza hati kwenye kurasa...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>NIB Hasidi

Faili za NIB **hufafanua vipengele vya kiolesura cha mtumiaji (UI)** na mwingiliano wake ndani ya programu. Hata hivyo, zinaweza **kutekeleza amri kiholela** , na **Gatekeeper haizuii** programu iliyotekelezwa tayari kutekelezwa tena ikiwa **faili ya NIB imebadilishwa**. Kwa hiyo, zinaweza kutumiwa kusababisha programu yoyote kutekeleza amri kiholela:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Uingizaji katika Programu za Java

Inawezekana kuingiza chaguo za JVM kupitia **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`**, au **`JDK_JAVA_OPTIONS`** na kupakia wakala wa Java au wa mfumo asilia kabla ya programu kuanza.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Uingizaji wa Node.js

**`NODE_OPTIONS`** hupakia mapema JavaScript ya mshambuliaji kupitia `--require` (faili) au `--import data:text/javascript,…` (bila faili, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** hupakia moduli kwenye REPL shirikishi, na **`ELECTRON_RUN_AS_NODE`** huwasha tena vipengele hivi vyote kwenye programu za Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Uingizaji katika Programu za .Net

Inawezekana kuingiza msimbo kwenye programu za .NET kupitia **`DOTNET_STARTUP_HOOKS`** kabla ya `Main`, au kutumia vibaya utendakazi wa utatuzi wa hitilafu wa .NET wakati masharti yake ya awali yametimizwa.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Uingizaji wa Amri za Shell

Bash isiyoingiliana husoma **`BASH_ENV`**; shell za POSIX zinazoingiliana husoma **`ENV`**; zsh husoma **`$ZDOTDIR/.zshenv`**; na fish husoma usanidi ulio chini ya **`XDG_CONFIG_HOME`** au **`XDG_DATA_DIRS`**. Kila moja inaweza kutekeleza faili ya uanzishaji inayodhibitiwa kabla ya amri iliyokusudiwa. Bash pia huendesha ubadilishaji wa amri uliowekwa katika **`PS4`** kila mara xtrace inapowashwa (kwa mfano, **`SHELLOPTS=xtrace`** iliyorithiwa):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Ikiwa huduma yenye mapendeleo itaingiza njia ya tukio la mfumo wa faili kwenye amri ya ganda, angalia [njia za mfumo wa faili zinazopitishwa kwenye ganda la root](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Hili ni tofauti na uingizaji wa maudhui kwenye faili za uanzishaji wa ganda.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Kuingiza amri za Shell kupitia stdin

Kuanzisha `/bin/zsh -s` husababisha shell kusoma programu kutoka kwenye ingizo la kawaida. Kwa hiyo, kipakua kinachonakili hati iliyopangwa isiyoaminika hadi kwenye stdin ya mchakato tanzu bila kuichanganua kwanza hugeuza hati nzima kuwa msimbo chanzo wa shell. Kipakiaji kimoja kilichoonekana kilipitisha faili ya umma ya iCalendar kupitia bomba lisilo na jina, mstari kwa mstari. Metadata ya kalenda ilishindwa kutekelezwa kama amri, lakini zsh iliendelea hadi ilipofikia mistari inayoweza kutekelezwa iliyowekwa baada ya `DESCRIPTION:`. Mistari hiyo ilipakua na kuzindua kifurushi kilichofuata cha programu. Aina ya maudhui iliyotarajiwa ya chombo hicho na upangishaji wake unaoaminika havikukifanya kiwe salama; mpaka hatari ulikuwa kupeleka baiti zake kwa kitafsiri.<sup>[[5]](#references)</sup>

Hatua zinazohusiana zimefafanuliwa katika [viwekeleo vya Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper na karantini](../macos-security-protections/macos-gatekeeper.md), na [maeneo ya kujianzisha kiotomatiki ya macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Uingizaji wa PHP

**`PHPRC`** au **`PHP_INI_SCAN_DIR`** zinaweza kupakia usanidi wa PHP unaodhibitiwa ambao **`auto_prepend_file`** yake hutekelezwa kabla ya hati lengwa.

[Usanidi wa PHP na uingizaji wa uanzishaji kupitia `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Uingizaji wa Lua

Kitafsiri cha Lua kinachojitegemea hutekeleza msimbo au `@file` kutoka **`LUA_INIT`** (au toleo lake mahususi) kabla ya kuchakata hati lengwa.

[Uingizaji wa uanzishaji wa Lua kupitia `LUA_INIT` (faili na msimbo wa ndani)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Uingizaji wa R

**`R_PROFILE_USER`** na **`R_PROFILE`** huelekeza upya wasifu wa uanzishaji ulio na msimbo wa R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** pamoja na njia ya maktaba ya R vinaweza badala yake kupakia kiotomatiki kifurushi kilichosakinishwa.

[Wasifu wa uanzishaji wa R na upakiaji wa vifurushi](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Uingizaji wa Julia

**`JULIA_DEPOT_PATH`** huelekeza upya hazina ambayo `config/startup.jl` yake hutekelezwa kiotomatiki.

[Kuingiza msimbo kupitia Julia `JULIA_DEPOT_PATH` na `startup.jl`](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Uingizaji Msimbo kupitia Erlang na Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`**, au **`ERL_ZFLAGS`** zinaweza kuingiza usemi wa Erlang VM wa **`-eval`** bila kuhitaji faili ya mzigo ; programu za Elixir kwa kawaida huanzisha VM hiyo hiyo.

[Uingizaji wa alama za VM ya Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Uingizaji Msimbo kupitia GNU Octave

**`OCTAVE_SITE_INITFILE`** na **`OCTAVE_VERSION_INITFILE`** huelekeza upya hati za uanzishaji za Octave.

[Uingizaji msimbo kupitia faili ya uanzishaji ya GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Uingizaji Msimbo kupitia PowerShell

`pwsh` ni programu ya .NET inayotumika kwenye majukwaa mbalimbali, kwa hiyo vigeu kadhaa vya mazingira huruhusu utekelezaji kabla ya amri: **`XDG_CONFIG_HOME`** huelekeza upya hati za wasifu zinazoendeshwa wakati wa uanzishaji, **`PSModulePath`** huteka nyara upakiaji wa kiotomatiki wa moduli (faili ya `.psm1` iliyopandikizwa huendeshwa wakati wa kuingiza moduli na inaweza kufunika cmdlet zilizojengewa ndani), na vigeu vya .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** na **`DOTNET_STARTUP_HOOKS`** hupakia msimbo wa mshambuliaji kwenye mchakato kabla ya `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Uingizaji Msimbo kupitia Perl

Angalia chaguo mbalimbali za kufanya hati ya Perl itekeleze msimbo wowote katika:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Uingizaji Msimbo kupitia Ruby

Pia inawezekana kutumia vibaya vigeu vya mazingira vya ruby (**`RUBYOPT`**, **`RUBYLIB`**) ili hati yoyote itekeleze msimbo wowote:


[Chaguo za kipakiaji za Ruby `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Uingizaji Msimbo kupitia Python

Mnyororo wa maktaba ya kawaida wa **`PYTHONWARNINGS`** na **`BROWSER`** unaweza kutekeleza amri wakati wa kuchanganua kichujio cha maonyo. Njia mbadala inayotumia faili huweka `sitecustomize.py` kwenye **`PYTHONPATH`** ili uanzishaji wa kawaida wa `site` uiingize kabla ya hati lengwa. **`PYTHONBREAKPOINT`** huendesha callable/moduli iliyochaguliwa msimbo unapofikia `breakpoint()`.

Kwenye CPython 3.13+, **`PYTHONINSPECT`** inaweza pia kuendesha faili ya **`PYTHONSTARTUP`** baada ya hati, PyREPL yake inapoanza kwenye terminal.<sup>[[6]](#references)</sup>

Kumbuka kwamba vitekelezaji vilivyokusanywa kwa kutumia **`pyinstaller`** havitatumia vigeu hivi vya mazingira, hata kama vinaendeshwa kwa kutumia Python iliyopachikwa.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Uingizaji Msimbo kupitia Vim/Neovim

**`VIMINIT`** (na mbadala wake wa `EXINIT`) hutekelezwa kama amri za Ex wakati wa uanzishaji wa kawaida, kwa hivyo `:!cmd` / `:call system(...)` husababisha utekelezaji wa msimbo mwathiriwa anapofungua Vim/Neovim katika mazingira yaliyodhibitiwa:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Kando na hilo, Homebrew kwa kawaida husakinisha Python chini ya `/opt/homebrew`, ambako washiriki wa kikundi cha ndani cha `admin` wanaweza kuwa na uwezo wa kubadilisha programu ya kuanzisha. Huu ni utekaji wa jozi inayoweza kuandikwa badala ya uingizaji kupitia vigeu vya mazingira; thibitisha umiliki na ACL kabla ya kuuchukulia kuwa unaweza kutumiwa vibaya.


## <span class="translation-source-anchor" id="detection"></span>Ugunduzi

### <span class="translation-source-anchor" id="shield"></span>Ngao

[**Shield**](https://github.com/theevilbit/Shield) ni programu huria inayotegemea **EndpointSecurity**, ambayo hutambua na kuzuia udungaji wa michakato. Ni marejeo mazuri ya kuelewa ishara zinazoweza kuonekana kupitia Endpoint Security, kwa kuwa hutoa arifa kuhusu:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Vigeu vya mazingira vya udungaji** wakati wa kuanzisha mchakato: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` na `ELECTRON_RUN_AS_NODE`.
- **Miito ya `task_for_pid`** — mchakato mmoja unapoomba mlango wa kazi wa mwingine, jambo ambalo ni sharti la kuudungia.
- **Hoja za utatuzi wa Electron** — `--inspect`, `--inspect-brk` na `--remote-debugging-port`, ambazo huanzisha programu ya Electron katika hali ya utatuzi na kuruhusu mtu yeyote kuiunganisha na kuendesha msimbo ndani yake.<sup>[[3]](#references)</sup>
- **Uundaji wa viungo vya ishara/vigumu kati ya viwango vya mapendeleo** — mbinu ya kawaida ya "kuunda kiungo kama mtumiaji wa kawaida, kisha kukielekeza kwenye eneo lenye mapendeleo ya juu". Kumbuka kuwa **viungo vya ishara vinaweza kuripotiwa lakini haviwezi kuzuiwa**: EndpointSecurity haionyeshi lengwa la kiungo kabla ya kuundwa.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Miito inayofanywa na michakato mingine

Katika [**chapisho hili la blogu**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) unaweza kupata maelezo kuhusu jinsi ya kutumia chaguo la kukokotoa **`task_name_for_pid`** kupata maelezo kuhusu **michakato inayodunga msimbo ndani ya mchakato** na kisha kupata maelezo kuhusu mchakato huo mwingine.<sup>[[4]](#references)</sup>

Kumbuka kuwa ili kuita chaguo hilo la kukokotoa, lazima uwe na **uid ileile** na ile inayoendesha mchakato, au uwe **root** (na hurejesha maelezo kuhusu mchakato, si njia ya kudunga msimbo).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Shield — utambuzi wa udungaji wa michakato ya macOS wa programu huria (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — mfumo wa EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew - Kwa nini programu za Electron haziwezi kuhifadhi siri zako kwa usiri: chaguo la --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight - Kutambua mabadiliko ya kazi](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist - Toleo jipya la mwizi wa macOS MacSync linalenga wapenda sarafu za kripto na wasanidi programu](https://securelist.com/macsync-new-version/121383/)
- [6] [Mstari wa amri wa Python na mazingira — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
