# <span class="translation-source-anchor" id="macos-process-abuse"></span>Misbruik van macOS-prosesse

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Basiese inligting oor prosesse

’n Proses is ’n instansie van ’n lopende uitvoerbare lêer, maar prosesse voer nie kode uit nie; dit is drade. Daarom is **prosesse bloot houers vir lopende drade** wat geheue, beskrywers, poorte, toestemmings … verskaf.

Tradisioneel is prosesse binne ander prosesse begin (behalwe PID 1) deur **`fork`** aan te roep, wat ’n presiese kopie van die huidige proses sou skep. Daarna sou die **kindproses** gewoonlik **`execve`** aanroep om die nuwe uitvoerbare lêer te laai en uit te voer. Daarna is **`vfork`** bekendgestel om hierdie proses vinniger te maak sonder enige geheuekopiëring.\
Daarna is **`posix_spawn`** bekendgestel, wat **`vfork`** en **`execve`** in een oproep kombineer en vlae aanvaar:

- `POSIX_SPAWN_RESETIDS`: Stel effektiewe ID’s terug na werklike ID’s
- `POSIX_SPAWN_SETPGROUP`: Stel die prosesgroep-affiliasie in
- `POSUX_SPAWN_SETSIGDEF`: Stel die verstekgedrag van seine in
- `POSIX_SPAWN_SETSIGMASK`: Stel die seinmasker in
- `POSIX_SPAWN_SETEXEC`: Voer uit in dieselfde proses (soos `execve` met meer opsies)
- `POSIX_SPAWN_START_SUSPENDED`: Begin opgeskort
- `_POSIX_SPAWN_DISABLE_ASLR`: Begin sonder ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Gebruik libmalloc se Nano-toekenner
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Laat `rwx` op datasegmente toe
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Sluit alle lêerbeskrywings by verstek met exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Randomiseer die hoë bisse van die ASLR-verskuiwing

Boonop aanvaar `posix_spawn` **`posix_spawnattr`** -instellings wat aspekte van die geskepte proses beheer, asook **`posix_spawn_file_actions`** -inskrywings wat lêerbeskrywers wysig.

Wanneer ’n proses sterf, stuur dit die **terugkeerkode na die ouerproses** (as die ouerproses gesterf het, is die nuwe ouer PID 1) met die sein `SIGCHLD`. Die ouerproses moet hierdie waarde verkry deur `wait4()` of `waitid()` aan te roep; totdat dit gebeur, bly die kind in ’n zombie-toestand waarin dit steeds gelys word, maar geen hulpbronne verbruik nie.

### PID’s

PID’s, oftewel prosesidentifiseerders, identifiseer ’n unieke proses. In XNU is die **PID’s** **64 bis** lank, neem hulle monotoon toe en **oorloop hulle nooit** (om misbruik te voorkom).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Prosesgroepe, sessies en koalisies

**Prosesse** kan in **groepe** geplaas word om dit makliker te maak om hulle te hanteer. Byvoorbeeld, opdragte in ’n dopskrif sal in dieselfde prosesgroep wees, sodat dit moontlik is om hulle **saam te sein** met byvoorbeeld kill.\
Dit is ook moontlik om **prosesse in sessies te groepeer**. Wanneer ’n proses ’n sessie begin (`setsid(2)`), word die kinderprosesse binne die sessie geplaas, tensy hulle hul eie sessie begin.

Koalisie is nog ’n manier om prosesse in Darwin te groepeer. Wanneer ’n proses by ’n koalisie aansluit, kan dit toegang tot hulpbronpoele kry, ’n grootboek deel of deur Jetsam beëindig word. Koalisies het verskillende rolle: leier, XPC-diens en uitbreiding.

### <span class="translation-source-anchor" id="credentials--personae"></span>Geloofsbriewe en persona’s

Elke proses het **geloofsbriewe** wat **sy voorregte identifiseer** in die stelsel. Elke proses het een primêre `uid` en een primêre `gid` (hoewel dit aan verskeie groepe kan behoort).\
Dit is ook moontlik om die gebruiker- en groep-ID te verander as die binêre lêer die `setuid/setgid`-bis het.\
Daar is verskeie funksies om **nuwe uid’s/gid’s in te stel**.

Die stelseloproep **`persona`** bied ’n **alternatiewe** stel **geloofsbriewe**. Wanneer ’n persona aangeneem word, word sy uid, gid en groeplidmaatskappe **terselfdertyd** aangeneem. In die [**bronkode**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) is dit moontlik om die struktuur te vind:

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

## <span class="translation-source-anchor" id="threads-basic-information"></span>Basiese inligting oor drade

1. **POSIX-drade (pthreads):** macOS ondersteun POSIX-drade (`pthreads`), wat deel vorm van ’n standaard draad-API vir C/C++. Die implementering van pthreads in macOS is in `/usr/lib/system/libsystem_pthread.dylib` te vind; dit kom uit die publiek beskikbare `libpthread`-projek. Hierdie biblioteek bied die nodige funksies om drade te skep en te bestuur.
2. **Drade skep:** Die funksie `pthread_create()` word gebruik om nuwe drade te skep. Intern roep hierdie funksie `bsdthread_create()` aan, ’n laervlakstelseloproep wat spesifiek vir die XNU-kern is (die kern waarop macOS gebaseer is). Hierdie stelseloproep neem verskeie vlae, afgelei van `pthread_attr` (eienskappe), wat draadgedrag spesifiseer, insluitend skeduleringsbeleide en stapelgrootte.
   - **Verstekstapelgrootte:** Die verstekstapelgrootte vir nuwe drade is 512 KB, wat voldoende is vir tipiese bewerkings, maar via draadeienskappe aangepas kan word indien meer of minder ruimte nodig is.
3. **Draadinisialisering:** Die funksie `__pthread_init()` is noodsaaklik tydens die opstelling van ’n draad. Dit gebruik die `env[]`-argument om omgewingsveranderlikes te ontleed, wat besonderhede oor die ligging en grootte van die stapel kan insluit.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Draadbeëindiging in macOS

1. **Drade verlaat:** Drade word gewoonlik beëindig deur `pthread_exit()` aan te roep. Hierdie funksie laat ’n draad skoon afsluit, die nodige opruiming uitvoer en ’n terugkeerwaarde aan enige drade wat daarop wag, stuur.
2. **Draadopruiming:** Wanneer `pthread_exit()` aangeroep word, word die funksie `pthread_terminate()` aangeroep, wat alle verwante draadstrukture verwyder. Dit deallokeer Mach-draadpoorte (Mach is die kommunikasiesubstelsel in die XNU-kern) en roep `bsdthread_terminate` aan, ’n stelseloproep wat die kernvlakstrukture wat met die draad verband hou, verwyder.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Sinchronisasiemeganismes

Om toegang tot gedeelde hulpbronne te bestuur en wedrentetoestande te vermy, bied macOS verskeie sinchronisasie-primitiewe. Dit is noodsaaklik in multithread-omgewings om data-integriteit en stelselstabiliteit te verseker:

1. **Mutexe:**
   - **Gewone mutex (handtekening: 0x4D555458):** Standaardmutex met ’n geheuevoetspoor van 60 grepe (56 grepe vir die mutex en 4 grepe vir die handtekening).
   - **Vinnige mutex (handtekening: 0x4d55545A):** Soortgelyk aan ’n gewone mutex, maar geoptimaliseer vir vinniger bewerkings; dit is ook 60 grepe groot.
2. **Voorwaardeveranderlikes:**
   - Word gebruik om vir sekere toestande te wag, en is 44 grepe groot (40 grepe plus ’n handtekening van 4 grepe).
   - **Voorwaardeveranderlike-kenmerke (handtekening: 0x434e4441):** Konfigurasiekenmerke vir voorwaardeveranderlikes, met ’n grootte van 12 grepe.
3. **Eenmalige veranderlike (handtekening: 0x4f4e4345):**
   - Verseker dat ’n stuk initialiseringskode slegs een keer uitgevoer word. Dit is 12 grepe groot.
4. **Lees-skryf-slotte:**
   - Laat verskeie lesers of een skrywer op ’n slag toe, wat doeltreffende toegang tot gedeelde data moontlik maak.
   - **Lees-skryf-slot (handtekening: 0x52574c4b):** 196 grepe groot.
   - **Lees-skryf-slotkenmerke (handtekening: 0x52574c41):** Kenmerke vir lees-skryf-slotte, 20 grepe groot.

> [!TIP]
> Die laaste 4 grepe van daardie voorwerpe word gebruik om oorlope op te spoor.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Draadplaaslike veranderlikes (TLV)

**Draadplaaslike veranderlikes (TLV)** word in die konteks van Mach-O-lêers (die formaat vir uitvoerbare lêers in macOS) gebruik om veranderlikes te verklaar wat spesifiek vir **elke draad** in ’n multithread-toepassing is. Dit verseker dat elke draad sy eie afsonderlike instansie van ’n veranderlike het, en bied ’n manier om konflik te vermy en data-integriteit te handhaaf sonder eksplisiete sinchronisasiemeganismes soos mutexes.

In C en verwante tale kan jy ’n draadplaaslike veranderlike verklaar deur die sleutelwoord **`__thread`** te gebruik. So werk dit in jou voorbeeld:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Hierdie kodebrokkie definieer `tlv_var` as ’n draadplaaslike veranderlike. Elke draad wat hierdie kode uitvoer, sal sy eie `tlv_var` hê, en veranderinge wat een draad aan `tlv_var` maak, sal nie `tlv_var` in ’n ander draad beïnvloed nie.

In die Mach-O-binêre lêer word die data wat met draadplaaslike veranderlikes verband hou, in spesifieke afdelings georganiseer:

- **`__DATA.__thread_vars`**: Hierdie afdeling bevat metadata oor die draadplaaslike veranderlikes, soos hul tipes en initialiseringstatus.
- **`__DATA.__thread_bss`**: Hierdie afdeling word gebruik vir draadplaaslike veranderlikes wat nie eksplisiet geïnitialiseer is nie. Dit is ’n deel van die geheue wat vir data wat met nulle geïnitialiseer is, gereserveer word.

Mach-O bied ook ’n spesifieke API genaamd **`tlv_atexit`** om draadplaaslike veranderlikes te bestuur wanneer ’n draad afsluit. Met hierdie API kan jy **destruktors registreer**—spesiale funksies wat draadplaaslike data opruim wanneer ’n draad beëindig word.

### <span class="translation-source-anchor" id="threading-priorities"></span>Draadprioriteite

Om draadprioriteite te verstaan, moet ’n mens kyk na hoe die bedryfstelsel besluit watter drade om te laat loop en wanneer. Hierdie besluit word beïnvloed deur die prioriteitsvlak wat aan elke draad toegeken is. In macOS- en Unix-agtige stelsels word dit hanteer met konsepte soos `nice`, `renice` en Quality of Service (QoS)-klasse.

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice en Renice

1. **Mooi:**
   - Die `nice`-waarde van ’n proses is ’n getal wat die prioriteit daarvan beïnvloed. Elke proses het ’n nice-waarde wat wissel van -20 (die hoogste prioriteit) tot 19 (die laagste prioriteit). Die verstekwaarde vir nice wanneer ’n proses geskep word, is gewoonlik 0.
   - ’n Laer nice-waarde (nader aan -20) maak ’n proses meer “selfsugtig” en gee dit meer SVE-tyd as ander prosesse met hoër nice-waardes.
2. **Stel weer die prioriteit in:**
   - `renice` is ’n opdrag wat gebruik word om die nice-waarde van ’n proses wat reeds loop, te verander. Dit kan gebruik word om die prioriteit van prosesse dinamies aan te pas deur hul SVE-tydtoewysing te verhoog of te verlaag op grond van nuwe nice-waardes.
   - As ’n proses byvoorbeeld tydelik meer SVE-hulpbronne benodig, kan jy sy nice-waarde met `renice` verlaag.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Quality of Service (QoS)-klasse

QoS-klasse is ’n meer moderne benadering tot die hantering van draadprioriteite, veral in stelsels soos macOS wat **Grand Central Dispatch (GCD)** ondersteun. QoS-klasse stel ontwikkelaars in staat om werk volgens die belangrikheid of dringendheid daarvan in verskillende vlakke te **kategoriseer** . macOS bestuur draadprioritisering outomaties op grond van hierdie QoS-klasse:

1. **Gebruikerinteraktief:**
   - Hierdie klas is vir take wat tans met die gebruiker in wisselwerking is of onmiddellike resultate vereis om ’n goeie gebruikerservaring te bied. Hierdie take kry die hoogste prioriteit om die koppelvlak responsief te hou (bv. animasies of gebeurtenishantering).
2. **Gebruikergeïnisieer:**
   - Take wat die gebruiker begin en waarvoor onmiddellike resultate verwag word, soos om ’n dokument oop te maak of ’n knoppie te klik wat berekeninge vereis. Dit geniet hoë prioriteit, maar is minder prioritêr as gebruikerinteraktiewe take.
3. **Nutswerk:**
   - Hierdie take loop lank en vertoon gewoonlik ’n vorderingsaanwyser (bv. die aflaai van lêers of die invoer van data). Hulle het ’n laer prioriteit as gebruiker-geïnisieerde take en hoef nie onmiddellik voltooi te word nie.
4. **Agtergrond:**
   - Hierdie klas is vir take wat in die agtergrond loop en nie vir die gebruiker sigbaar is nie. Dit kan take soos indeksering, sinkronisering of rugsteun insluit. Hulle het die laagste prioriteit en minimale impak op stelselwerkverrigting.

Deur QoS-klasse te gebruik, hoef ontwikkelaars nie die presiese prioriteitsgetalle te bestuur nie, maar kan hulle eerder op die aard van die taak fokus; die stelsel optimaliseer dan die SVE-hulpbronne dienooreenkomstig.

Daar is ook verskillende **draadskeduleringsbeleide** wat ’n stel skeduleringsparameters spesifiseer wat die skeduleerder in ag sal neem. Dit kan met `thread_policy_[set/get]` gedoen word. Dit kan nuttig wees in aanvalle wat wedrentoestande uitbuit.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Misbruik van macOS-prosesse

macOS bied baie meganismes waardeur **prosesse kan wisselwerk, kommunikeer en data deel**. Hoewel hierdie meganismes noodsaaklik is vir normale stelselwerking, kan aanvallers dit misbruik vir inspuiting, kode-uitvoering of datatoegang.

### <span class="translation-source-anchor" id="library-injection"></span>Biblioteekinspuiting

Biblioteekinspuiting is ’n tegniek waar ’n aanvaller **’n proses dwing om ’n kwaadwillige biblioteek te laai**. Nadat dit ingespuit is, loop die biblioteek binne die konteks van die teikenproses en gee dit die aanvaller dieselfde toestemmings en toegang as die proses.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Reflektiewe Mach-O-laai

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Funksiehaakwerk

Funksiehaakwerk behels **die onderskepping van funksie-oproepe** of boodskappe binne sagtewarekode. Deur funksies te haak, kan ’n aanvaller **die gedrag verander** van ’n proses, sensitiewe data waarneem, of selfs beheer oor die uitvoeringsvloei verkry.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>ARM64/ARM64e-oproepstapelvervalsing

Hierdie bladsy behandel ARM64-ontwindmetadata, arm64e-PAC-beperkings en sintetiese oproepkettings.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Interproseskommunikasie

Interproseskommunikasie (IPC) verwys na verskillende metodes waardeur afsonderlike prosesse **data deel en uitruil**. Hoewel IPC fundamenteel is vir baie wettige toepassings, kan dit ook misbruik word om proses-isolasie te ondermyn, sensitiewe inligting te laat uitlek of ongemagtigde handelinge uit te voer.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Inspuiting in Electron-toepassings

Electron-toepassings wat met spesifieke omgewingsveranderlikes uitgevoer word, kan kwesbaar wees vir prosesinspuiting:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Chromium-inspuiting

Dit is moontlik om die vlae `--load-extension` en `--use-fake-ui-for-media-stream` te gebruik om ’n **man-in-die-blaaier-aanval** uit te voer, wat dit moontlik maak om toetsaanslae, verkeer en koekies te steel en skrifte in bladsye in te spuit...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>Vuil NIB

NIB-lêers **definieer gebruikerskoppelvlak-elemente** en hul interaksies binne ’n toepassing. Hulle kan egter **willekeurige opdragte uitvoer** , en **Gatekeeper keer nie** dat ’n reeds uitgevoerde toepassing weer uitgevoer word as ’n **NIB-lêer gewysig word** nie. Daarom kan hulle gebruik word om willekeurige programme willekeurige opdragte te laat uitvoer:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Inspuiting in Java-toepassings

Dit is moontlik om JVM-opsies in te spuit deur **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** of **`JDK_JAVA_OPTIONS`** en ’n Java- of inheemse agent te laai voordat die toepassing begin.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Node.js-inspuiting

**`NODE_OPTIONS`** laai aanvaller-JavaScript vooraf deur middel van `--require` (lêer) of `--import data:text/javascript,…` (sonder lêer, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** laai ’n module in ’n interaktiewe REPL, en **`ELECTRON_RUN_AS_NODE`** aktiveer dit alles weer op Electron-binêre lêers.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>.Net-toepassingsinspuiting

Dit is moontlik om kode in .NET-toepassings in te spuit deur **`DOTNET_STARTUP_HOOKS`** voor `Main`, of deur die .NET-ontfoutingsfunksionaliteit te misbruik wanneer aan die voorvereistes daarvoor voldoen word.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Dop van dop-inspuiting

Nie-interaktiewe Bash lees **`BASH_ENV`**; interaktiewe POSIX-skulpe lees **`ENV`**; zsh lees **`$ZDOTDIR/.zshenv`**; en fish lees konfigurasie onder **`XDG_CONFIG_HOME`** of **`XDG_DATA_DIRS`**. Elkeen kan ’n beheerde opstartlêer uitvoer voordat die bedoelde opdrag uitgevoer word. Bash voer ook ’n opdragvervanging in **`PS4`** uit wanneer xtrace geaktiveer is (bv. oorgeërfde **`SHELLOPTS=xtrace`**):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

As ’n bevoorregte diens ’n lêerstelselgebeurtenis se pad in ’n shell-opdrag invoeg, sien [lêerstelselpaadjies wat aan ’n root-shell deurgegee word](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Dit verskil van inspuiting in ’n shell se opstartlêer.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Dop-stdin-opdraginsmokkelary

As jy `/bin/zsh -s` begin, lees die dop ’n program vanaf standaardinvoer. Daarom verander ’n aflaaier wat ’n onbetroubare gestruktureerde dokument na die kindproses se stdin kopieer sonder om dit eers te ontleed, die hele dokument in dopbronkode. Een waargenome laaier het ’n openbare iCalendar-lêer reël vir reël deur ’n anonieme pyp gevoer. Kalendermetadata het as opdragte misluk, maar zsh het voortgegaan totdat dit uitvoerbare reëls bereik het wat ná `DESCRIPTION:` geplaas is. Daardie reëls het die volgende toepassingsbundel afgelaai en begin. Die draer se verwagte inhoudstipe en betroubare gasheer het dit nie veilig gemaak nie; die gevaarlike grens was om die grepe aan ’n tolk deur te gee.<sup>[[5]](#references)</sup>

Verwante stadiums word behandel in [Mach-O-oorleggings](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper en kwarantyn](../macos-security-protections/macos-gatekeeper.md), en [macOS-outomatiese beginliggings](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>PHP-inspuiting

**`PHPRC`** of **`PHP_INI_SCAN_DIR`** kan beheerde PHP-konfigurasie laai waarvan **`auto_prepend_file`** uitgevoer word voordat die teikenskrip begin.

[PHP-konfigurasie en opstartinspuiting met `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Lua-inspuiting

Die selfstandige Lua-tolk voer kode of ’n `@file` uit **`LUA_INIT`** (of sy weergawe-spesifieke variant) uit voordat die teikenskrip verwerk word.

[Lua-opstartinspuiting met `LUA_INIT` (lêer en ingeslote kode)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>R-inspuiting

**`R_PROFILE_USER`** en **`R_PROFILE`** herlei na opstartprofiele wat R-kode bevat. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** kan saam met ’n R-biblioteekpad eerder ’n geïnstalleerde pakket outomaties laai.

[R-opstartprofiele en pakketlaai](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Julia-inspuiting

**`JULIA_DEPOT_PATH`** herlei die depot waarvan `config/startup.jl` outomaties uitgevoer word.

[Julia `JULIA_DEPOT_PATH` en `startup.jl`-inspuiting](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Erlang- en Elixir-inspuiting

**`ERL_AFLAGS`**, **`ERL_FLAGS`** of **`ERL_ZFLAGS`** kan ’n Erlang-VM-**`-eval`** -uitdrukking inspuit sonder dat ’n loonvraglêer nodig is ; Elixir-werkladings begin dikwels dieselfde VM.

[Erlang-/Elixir-VM-vlaginspuiting](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>GNU Octave-inspuiting

**`OCTAVE_SITE_INITFILE`** en **`OCTAVE_VERSION_INITFILE`** herlei Octave-opstartskripte.

[GNU Octave-opstartlêerinspuiting](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>PowerShell-inspuiting

`pwsh` is ’n kruisplatform-.NET-toepassing, dus maak verskeie omgewingsveranderlikes uitvoering vóór die opdrag moontlik: **`XDG_CONFIG_HOME`** herlei die profielskripte wat tydens opstart loop, **`PSModulePath`** kaap die outomatiese laai van modules (’n geplante `.psm1` loop tydens invoer en kan ingeboude cmdlets oorskadu), en die .NET-veranderlikes **`CORECLR_PROFILER`**/**`COR_PROFILER`** en **`DOTNET_STARTUP_HOOKS`** laai aanvallerskode in die proses voordat `Main` begin.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Perl-inspuiting

Kyk na verskillende maniere om ’n Perl-skrip arbitrêre kode te laat uitvoer in:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Ruby-inspuiting

Dit is ook moontlik om Ruby-omgewingsveranderlikes (**`RUBYOPT`**, **`RUBYLIB`**) te misbruik om arbitrêre skripte arbitrêre kode te laat uitvoer:


[Ruby-laaieropsies `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Python-inspuiting

Die standaardbiblioteek-ketting **`PYTHONWARNINGS`** en **`BROWSER`** kan ’n opdrag uitvoer tydens die ontleding van waarskuwingsfilters. ’n Lêergebaseerde alternatief plaas `sitecustomize.py` op **`PYTHONPATH`** , sodat normale `site`-initialisering dit invoer voordat die teikenskrip begin. **`PYTHONBREAKPOINT`** voer ’n gekose oproepbare funksie/module uit wanneer die kode `breakpoint()` bereik.

Op CPython 3.13+, kan **`PYTHONINSPECT`** ook ’n **`PYTHONSTARTUP`** -lêer uitvoer nadat ’n skrip klaar is, wanneer sy PyREPL op ’n terminaal begin.<sup>[[6]](#references)</sup>

Let daarop dat uitvoerbare lêers wat met **`pyinstaller`** saamgestel is, nie hierdie omgewingsveranderlikes gebruik nie, selfs al loop hulle met ’n ingebedde Python.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Vim-/Neovim-inspuiting

**`VIMINIT`** (en die `EXINIT`-terugvalopsie) word tydens ’n normale opstart as Ex-opdragte uitgevoer, dus lei `:!cmd` / `:call system(...)` tot kode-uitvoering wanneer ’n slagoffer Vim/Neovim met ’n beheerde omgewing oopmaak:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Homebrew installeer Python dikwels onder `/opt/homebrew`, waar lede van die plaaslike `admin`-groep moontlik die lanseerder kan vervang. Dit is ’n kaping van ’n skryfbare binêre lêer, nie inspuiting via omgewingsveranderlikes nie; verifieer eienaarskap en ACL’s voordat jy dit as uitbuitbaar beskou.


## <span class="translation-source-anchor" id="detection"></span>Opsporing

### <span class="translation-source-anchor" id="shield"></span>Skild

[**Shield**](https://github.com/theevilbit/Shield) is ’n oopbron-toepassing wat op **EndpointSecurity** gebaseer is en prosesinspuiting opspoor en blokkeer. Dit is ’n goeie verwysing na die seine wat via Endpoint Security waarneembaar is, aangesien dit waarsku oor:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Inspuiting-omgewingsveranderlikes** tydens prosesuitvoering: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` en `ELECTRON_RUN_AS_NODE`.
- **`task_for_pid`** -aanroepe — een proses wat ’n ander se taakpoort aanvra, wat ’n voorvereiste is om kode daarin in te spuit.
- **Electron-ontfoutingsargumente** — `--inspect`, `--inspect-brk` en `--remote-debugging-port`, wat ’n Electron-toepassing in ontfoutingsmodus begin en enigiemand toelaat om daaraan te koppel en kode daarin uit te voer.<sup>[[3]](#references)</sup>
- **Skep van simboliese/harde skakels oor voorregvlakke heen** — die klassieke primitief: “skep ’n skakel as ’n gewone gebruiker en laat dit na ’n bevoorregte ligging wys”. Let daarop dat **simboliese skakels opgespoor, maar nie geblokkeer kan word nie**: EndpointSecurity stel nie die skakelbestemming bloot voordat dit geskep is nie.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Aanroepe deur ander prosesse

In [**hierdie blogplasing**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) kan jy vind hoe dit moontlik is om die funksie **`task_name_for_pid`** te gebruik om inligting oor ander **prosesse wat kode in ’n proses inspuit** te kry, en dan inligting oor daardie ander proses te bekom.<sup>[[4]](#references)</sup>

Let daarop dat jy **dieselfde uid** as die een wat die proses uitvoer, of **root** moet wees om daardie funksie aan te roep (en dit gee inligting oor die proses terug, nie ’n manier om kode in te spuit nie).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Shield — oopbron-opsporing van macOS-prosesinspuiting (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — EndpointSecurity-raamwerk](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew – Waarom Electron-toepassings nie jou geheime vertroulik kan hou nie: --inspect-opsie](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight – Opsporing van taakwysigings](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist – ’n Nuwe weergawe van die MacSync-macOS-diefstalprogram teiken kripto-entoesiaste en ontwikkelaars](https://securelist.com/macsync-new-version/121383/)
- [6] [Python-opdragreël en omgewing — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
