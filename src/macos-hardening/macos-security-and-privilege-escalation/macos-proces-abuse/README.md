# <span class="translation-source-anchor" id="macos-process-abuse"></span>Злоупотреба процеса у macOS-у

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Osnovne informacije o procesima

Proces je instanca izvršnog programa koji se izvršava, međutim, procesi ne izvršavaju kod — to rade niti. Zato su **procesi samo kontejneri za niti koje se izvršavaju** , a obezbeđuju memoriju, deskriptore, portove, dozvole...

Tradicionalno, procesi su pokretani unutar drugih procesa (osim PID-a 1) pozivom **`fork`** , koji bi stvorio tačnu kopiju trenutnog procesa, a zatim bi **podređeni proces** obično pozvao **`execve`** da učita novi izvršni program i pokrene ga. Zatim je uveden **`vfork`** kako bi se ubrzao ovaj proces bez kopiranja memorije.\
Potom je uveden **`posix_spawn`** , koji objedinjuje **`vfork`** i **`execve`** u jednom pozivu i prihvata zastavice:

- `POSIX_SPAWN_RESETIDS`: Resetovanje efektivnih ID-ova na stvarne ID-ove
- `POSIX_SPAWN_SETPGROUP`: Postavljanje pripadnosti grupi procesa
- `POSUX_SPAWN_SETSIGDEF`: Postavljanje podrazumevanog ponašanja signala
- `POSIX_SPAWN_SETSIGMASK`: Postavljanje maske signala
- `POSIX_SPAWN_SETEXEC`: Izvršavanje u istom procesu (kao `execve`, ali sa više opcija)
- `POSIX_SPAWN_START_SUSPENDED`: Pokretanje u suspendovanom stanju
- `_POSIX_SPAWN_DISABLE_ASLR`: Pokretanje bez ASLR-a
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Korišćenje Nano alokatora iz libmalloc-a
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Dozvola za `rwx` nad segmentima podataka
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Podrazumevano zatvaranje svih opisa datoteka pri exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Nasumična promena viših bitova pomeraja ASLR-a

Pored toga, `posix_spawn` prihvata podešavanja **`posix_spawnattr`** , koja kontrolišu određene aspekte pokrenutog procesa, kao i stavke **`posix_spawn_file_actions`** , koje menjaju deskriptore datoteka.

Kada proces završi, šalje **povratni kod roditeljskom procesu** (ako je roditeljski proces završio, novi roditelj je PID 1) signalom `SIGCHLD`. Roditeljski proces mora da preuzme ovu vrednost pozivom `wait4()` ili `waitid()`; do tada podređeni proces ostaje u zombi stanju, u kojem je i dalje na spisku, ali ne troši resurse.

### <span class="translation-source-anchor" id="pids"></span>PID-ovi

PID-ovi, odnosno identifikatori procesa, identifikuju jedinstven proces. U XNU-u, **PID-ovi** su **64-bitni** , rastu monotono i **nikada se ne vraćaju na početak** (kako bi se sprečile zloupotrebe).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Grupe procesa, sesije i koalicije

**Procesi** mogu biti organizovani u **grupe** kako bi se njima lakše upravljalo. На пример, команде у скрипти љуске биће у истој групи процеса, па је могуће **послати им сигнал заједно** , на пример, помоћу команде kill.\
Такође је могуће **груписати процесе у сесије**. Када процес започне сесију (`setsid(2)`), његови подређени процеси припадају тој сесији, осим ако не започну сопствену сесију.

Коалиција је још један начин груписања процеса у Дарвину. Када се процес придружи коалицији, добија приступ ресурсима скупа, дели књигу евиденције или може бити мета механизма Jetsam. Коалиције имају различите улоге: вођа, XPC услуга, проширење.

### <span class="translation-source-anchor" id="credentials--personae"></span>Акредитиви и персоне

Сваки процес поседује **акредитиве** који **одређују његове привилегије** у систему. Сваки процес има један примарни `uid` и један примарни `gid` (иако може припадати већем броју група).\
Такође је могуће променити ID корисника и групе ако бинарна датотека има бит `setuid/setgid`.\
Постоји неколико функција за **постављање нових uid/gid вредности**.

Системски позив **`persona`** обезбеђује **алтернативни** скуп **акредитива**. Прихватањем персоне истовремено се преузимају њен uid, gid и чланство у групама **одједном**. У [**изворном коду**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) могуће је пронаћи структуру:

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

## <span class="translation-source-anchor" id="threads-basic-information"></span>Основне информације о нитима

1. **POSIX нити (pthreads):** macOS подржава POSIX нити (`pthreads`), које су део стандардног API-ја за нити за C/C++. Имплементација pthreads-а у macOS-у налази се у `/usr/lib/system/libsystem_pthread.dylib`, а потиче из јавно доступног пројекта `libpthread`. Ова библиотека пружа неопходне функције за креирање и управљање нитима.
2. **Креирање нити:** Функција `pthread_create()` служи за креирање нових нити. Интерно, ова функција позива `bsdthread_create()`, системски позив нижег нивоа специфичан за XNU језгро (језгро на којем је заснован macOS). Овај системски позив прихвата разне заставице изведене из `pthread_attr` (атрибута) које одређују понашање нити, укључујући политике распоређивања и величину стека.
   - **Подразумевана величина стека:** Подразумевана величина стека за нове нити је 512 KB, што је довољно за уобичајене операције, али се може подесити помоћу атрибута нити ако је потребно више или мање простора.
3. **Иницијализација нити:** Функција `__pthread_init()` је кључна током подешавања нити и користи аргумент `env[]` за обраду променљивих окружења, које могу да садрже податке о локацији и величини стека.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Завршавање нити у macOS-у

1. **Излазак нити:** Нити се обично завршавају позивом функције `pthread_exit()`. Ова функција омогућава нити да се уредно заврши, обави неопходно чишћење и врати вредност повратка нитима које је придружују.
2. **Чишћење нити:** Након позива функције `pthread_exit()`, позива се функција `pthread_terminate()`, која уклања све повезане структуре нити. Она ослобађа портове Mach нити (Mach је подсистем за комуникацију у језгру XNU) и позива `bsdthread_terminate`, системски позив који уклања структуре на нивоу језгра повезане са нити.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Механизми синхронизације

За управљање приступом дељеним ресурсима и спречавање стања трке, macOS пружа неколико примитива за синхронизацију. Они су кључни у окружењима са више нити како би се обезбедили интегритет података и стабилност система:

1. **Мјутекси:**
   - **Обичан мјутекс (потпис: 0x4D555458):** Стандардни мјутекс са меморијским отиском од 60 бајтова (56 бајтова за мјутекс и 4 бајта за потпис).
   - **Брзи мјутекс (потпис: 0x4d55545A):** Сличан обичном мјутексу, али оптимизован за брже операције; такође је величине 60 бајтова.
2. **Променљиве услова:**
   - Користе се за чекање да наступе одређени услови, а величина им је 44 бајта (40 бајтова плус потпис од 4 бајта).
   - **Атрибути променљиве услова (потпис: 0x434e4441):** Атрибути за конфигурисање променљивих услова, величине 12 бајтова.
3. **Променљива за једнократно извршавање (потпис: 0x4f4e4345):**
   - Обезбеђује да се део кода за иницијализацију изврши само једном. Величина јој је 12 бајтова.
4. **Закључавања за читање и писање:**
   - Омогућавају више читалаца или једног писца истовремено, чиме се олакшава ефикасан приступ дељеним подацима.
   - **Закључавање за читање и писање (потпис: 0x52574c4b):** Величине је 196 бајтова.
   - **Атрибути закључавања за читање и писање (потпис: 0x52574c41):** Атрибути за закључавања за читање и писање, величине 20 бајтова.

> [!TIP]
> Последња 4 бајта тих објеката користе се за откривање прекорачења.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Локалне променљиве нити (TLV)

**Локалне променљиве нити (TLV)** у контексту Mach-O датотека (формата извршних датотека у macOS-у) служе за декларисање променљивих специфичних за **сваку нит** у апликацији са више нити. Тиме се обезбеђује да свака нит има сопствену засебну инстанцу променљиве, што омогућава избегавање сукоба и очување интегритета података без потребе за експлицитним механизмима синхронизације као што су мјутекси.

У језику C и сродним језицима, локалну променљиву нити можете декларисати помоћу кључне речи **`__thread`** . Ево како то функционише у вашем примеру:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Овај исечак дефинише `tlv_var` као локалну променљиву нити. Свака нит која извршава овај код имаће сопствену променљиву `tlv_var`, а измене које једна нит направи у `tlv_var` неће утицати на `tlv_var` у другој нити.

У Mach-O бинарној датотеци, подаци који се односе на локалне променљиве нити организовани су у посебне секције:

- **`__DATA.__thread_vars`**: Ова секција садржи метаподатке о локалним променљивама нити, као што су њихови типови и статус иницијализације.
- **`__DATA.__thread_bss`**: Ова секција се користи за локалне променљиве нити које нису експлицитно иницијализоване. То је део меморије резервисан за податке иницијализоване нулом.

Mach-O такође пружа посебан API под називом **`tlv_atexit`** за управљање локалним променљивама нити при завршетку нити. Овај API вам омогућава да **региструјете деструкторе** — посебне функције које чисте податке локалне нити када се она заврши.

### <span class="translation-source-anchor" id="threading-priorities"></span>Приоритети нити

Разумевање приоритета нити подразумева сагледавање начина на који оперативни систем одлучује које ће нити покренути и када. На ту одлуку утиче ниво приоритета додељен свакој нити. У macOS и системима сличним Unix-у, за то се користе концепти као што су `nice`, `renice` и класе квалитета услуге (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice и Renice

1. **Lepo:**
   - Вредност `nice` процеса је број који утиче на његов приоритет. Сваки процес има вредност nice у распону од -20 (највиши приоритет) до 19 (најнижи приоритет). Подразумевана вредност nice-а при креирању процеса обично је 0.
   - Нижа вредност nice (ближа -20) чини процес „себичнијим“, дајући му више процесорског времена у поређењу са другим процесима са вишим вредностима nice.
2. **Promeni prioritet:**
   - `renice` је команда која се користи за промену вредности nice већ покренутог процеса. Ово омогућава динамичко прилагођавање приоритета процеса, повећавањем или смањивањем додељеног процесорског времена на основу нових вредности nice.
   - На пример, ако је процесу привремено потребно више процесорских ресурса, можете да му смањите вредност nice помоћу команде `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Класе квалитета услуге (QoS)

Класе QoS представљају савременији приступ управљању приоритетима нити, посебно у системима попут macOS-а који подржавају **Grand Central Dispatch (GCD)**. Класе QoS омогућавају програмерима да **категоризују** рад у различите нивое на основу важности или хитности. macOS аутоматски управља одређивањем приоритета нити на основу ових QoS класа:

1. **Интерактивно са корисником:**
   - Ова класа је намењена задацима који тренутно остварују интеракцију са корисником или захтевају непосредне резултате како би се обезбедило добро корисничко искуство. Овим задацима додељује се највиши приоритет како би интерфејс остао брз и одзиван (нпр. анимације или обрада догађаја).
2. **Покренуо корисник:**
   - Задаци које покреће корисник и за које очекује непосредне резултате, као што су отварање документа или клик на дугме који захтева израчунавања. Ови задаци имају висок приоритет, али нижи од задатака интерактивних са корисником.
3. **Помоћни:**
   - Ови задаци дуго трају и обично приказују индикатор напретка (нпр. преузимање датотека или увоз података). Имају нижи приоритет од задатака које покреће корисник и не морају одмах да се заврше.
4. **Позадински:**
   - Ова класа је намењена задацима који се извршавају у позадини и нису видљиви кориснику. То могу бити задаци као што су индексирање, синхронизација или прављење резервних копија. Имају најнижи приоритет и минималан утицај на перформансе система.

Коришћењем QoS класа, програмери не морају да управљају тачним бројевима приоритета, већ се могу усредсредити на природу задатка, док систем у складу с тим оптимизује процесорске ресурсе.

Поред тога, постоје различите **политике распоређивања нити** које омогућавају процесима да одреде скуп параметара распоређивања које ће планер узети у обзир. То се може урадити помоћу `thread_policy_[set/get]`. Ово може бити корисно у нападима који искоришћавају услове трке.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Злоупотреба процеса у macOS-у

macOS пружа бројне механизме за **интеракцију, комуникацију и дељење података између процеса**. Иако су ови механизми неопходни за нормалан рад система, нападачи могу да их злоупотребе за убацивање кода, његово извршавање или приступ подацима.

### <span class="translation-source-anchor" id="library-injection"></span>Ubrizgavanje biblioteke

Ubrizgavanje biblioteke je tehnika kojom napadač **prisiljava proces da učita zlonamernu biblioteku**. Kada se ubaci, biblioteka se izvršava u kontekstu ciljnog procesa, čime napadač dobija iste dozvole i pristup kao i taj proces.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Reflektivno učitavanje Mach-O datoteka

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Presretanje funkcija

Presretanje funkcija podrazumeva **presretanje poziva funkcija** ili poruka unutar softverskog koda. Presretanjem funkcija napadač može da **izmeni ponašanje** procesa, posmatra osetljive podatke ili čak preuzme kontrolu nad tokom izvršavanja.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Lažiranje steka poziva ARM64/ARM64e

Ova stranica obrađuje metapodatke za razvijanje steka ARM64, ograničenja PAC-a za arm64e i sintetičke lance poziva.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Međuprocesna komunikacija

Međuprocesna komunikacija (IPC) odnosi se na različite metode kojima odvojeni procesi **dele i razmenjuju podatke**. Iako je IPC ključan za mnoge legitimne aplikacije, može se i zloupotrebiti za narušavanje izolacije procesa, curenje osetljivih informacija ili izvršavanje neovlašćenih radnji.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Ubrizgavanje u Electron aplikacije

Electron aplikacije koje se pokreću sa određenim promenljivama okruženja mogu biti ranjive na ubrizgavanje procesa:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Ubrizgavanje u Chromium

Moguće je upotrebiti zastavice `--load-extension` i `--use-fake-ui-for-media-stream` za izvođenje **napada posrednika u pregledaču** , čime se omogućava krađa pritisaka na tastere, saobraćaja i kolačića, kao i ubacivanje skripti u stranice...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>Zlonamerna NIB datoteka

NIB datoteke **definišu elemente korisničkog interfejsa (UI)** i njihove interakcije unutar aplikacije. Međutim, mogu da **izvršavaju proizvoljne komande** , a **Gatekeeper ne sprečava** ponovno pokretanje već izvršene aplikacije ako je **NIB datoteka izmenjena**. Zato bi se mogle koristiti za pokretanje proizvoljnih programa koji izvršavaju proizvoljne komande:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Ubrizgavanje u Java aplikacije

Moguće je ubrizgati JVM opcije pomoću **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** ili **`JDK_JAVA_OPTIONS`** i učitati Java ili izvorni agent pre pokretanja aplikacije.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Ubrizgavanje u Node.js

**`NODE_OPTIONS`** unapred učitava JavaScript napadača preko opcije `--require` (datoteka) ili `--import data:text/javascript,…` (bez datoteke, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** učitava modul u interaktivni REPL, a **`ELECTRON_RUN_AS_NODE`** ponovo omogućava sve ovo u Electron binarnim datotekama.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Ubrizgavanje u .Net aplikacije

Moguće je ubrizgati kod u .NET aplikacije pomoću **`DOTNET_STARTUP_HOOKS`** pre funkcije `Main` ili zloupotrebom funkcionalnosti za otklanjanje grešaka u .NET-u kada su ispunjeni preduslovi.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Ubrizgavanje u Shell

Neinteraktivni Bash čita **`BASH_ENV`**; interaktivne POSIX ljuske čitaju **`ENV`**; zsh čita **`$ZDOTDIR/.zshenv`**; a fish čita konfiguraciju iz direktorijuma ispod **`XDG_CONFIG_HOME`** ili **`XDG_DATA_DIRS`**. Svaki od njih može da izvrši kontrolisanu datoteku za pokretanje pre predviđene komande. Bash takođe pokreće zamenu komande smeštenu u **`PS4`** kad god je omogućen xtrace (npr. nasleđeni **`SHELLOPTS=xtrace`**):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Ako privilegovana usluga umeće putanju do događaja sistema datoteka u komandu ljuske, pogledajte [putanje sistema datoteka prosleđene ljusci sa administratorskim privilegijama](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). Ovo se razlikuje od ubacivanja sadržaja u datoteku za pokretanje ljuske.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Ubacivanje komandi preko standardnog ulaza ljuske

Pokretanjem `/bin/zsh -s` ljuska čita program sa standardnog ulaza. Prema tome, program za preuzimanje koji kopira nepouzdan strukturirani dokument u standardni ulaz podređenog procesa, a da ga prethodno ne obradi, pretvara ceo dokument u izvorni kod ljuske. U jednom uočenom slučaju, učitavač je red po red prosleđivao javnu iCalendar datoteku kroz anonimnu cev. Metapodaci kalendara nisu uspeli kao komande, ali je zsh nastavio sve dok nije naišao na izvršive redove postavljene posle `DESCRIPTION:`. Ti redovi su preuzeli i pokrenuli sledeći aplikativni paket. Očekivani tip sadržaja i pouzdano hostovanje nosioca nisu ga učinili bezbednim; opasna granica nastala je prosleđivanjem njegovih bajtova interpreteru.<sup>[[5]](#references)</sup>

Povezane faze obrađene su u odeljcima [Mach-O preklapanja](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper i karantin](../macos-security-protections/macos-gatekeeper.md) i [lokacije za automatsko pokretanje u macOS-u](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>PHP ubrizgavanje

**`PHPRC`** ili **`PHP_INI_SCAN_DIR`** mogu da učitaju kontrolisanu PHP konfiguraciju čiji **`auto_prepend_file`** izvršava kod pre ciljne skripte.

[Ubrizgavanje pri pokretanju putem PHP konfiguracije i `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Lua ubrizgavanje

Samostalni Lua interpreter izvršava kod ili `@file` iz promenljive **`LUA_INIT`** (ili njene varijante za određenu verziju) pre obrade ciljne skripte.

[Lua `LUA_INIT` ubrizgavanje pri pokretanju (datoteka i umetnuti kod)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>R ubrizgavanje

**`R_PROFILE_USER`** i **`R_PROFILE`** preusmeravaju na profile za pokretanje koji sadrže R kod. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** , zajedno sa putanjom do R biblioteke, mogu umesto toga automatski da učitaju instalirani paket.

[Profili za pokretanje R-a i učitavanje paketa](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Julia ubrizgavanje

**`JULIA_DEPOT_PATH`** preusmerava depo čiji se `config/startup.jl` automatski izvršava.

[Ubrizgavanje preko Julia promenljivih `JULIA_DEPOT_PATH` i `startup.jl`](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Ubrizgavanje u Erlang i Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** ili **`ERL_ZFLAGS`** mogu da ubrizgaju izraz Erlang VM-a **`-eval`** bez potrebe za datotekom sa korisnim sadržajem ; Elixir radna opterećenja često pokreću isti VM.

[Ubrizgavanje zastavica Erlang/Elixir VM-a](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Ubrizgavanje u GNU Octave

**`OCTAVE_SITE_INITFILE`** i **`OCTAVE_VERSION_INITFILE`** preusmeravaju Octave skripte za pokretanje.

[Ubrizgavanje u datoteku za pokretanje GNU Octave-a](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Ubrizgavanje u PowerShell

`pwsh` je .NET aplikacija za više platformi, pa nekoliko promenljivih okruženja omogućava izvršavanje pre komande: **`XDG_CONFIG_HOME`** preusmerava skripte profila koje se izvršavaju pri pokretanju, **`PSModulePath`** otima automatsko učitavanje modula (podmetnuta datoteka `.psm1` izvršava se prilikom uvoza i može da zameni ugrađene cmdlete), a .NET promenljive **`CORECLR_PROFILER`**/**`COR_PROFILER`** i **`DOTNET_STARTUP_HOOKS`** učitavaju napadački kod u proces pre `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Ubrizgavanje u Perl

Pogledajte različite načine da Perl skripta izvrši proizvoljan kod u:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Ubrizgavanje u Ruby

Moguće je i zloupotrebiti Ruby promenljive okruženja (**`RUBYOPT`**, **`RUBYLIB`**) kako bi proizvoljne skripte izvršavale proizvoljan kod:


[Opcije učitavača Ruby `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Ubrizgavanje u Python

Lanac standardne biblioteke **`PYTHONWARNINGS`** i **`BROWSER`** može da izvrši komandu tokom raščlanjivanja filtera upozorenja. Alternativa zasnovana na datoteci postavlja `sitecustomize.py` na putanju **`PYTHONPATH`** , tako da je pri uobičajenoj inicijalizaciji `site` uveze pre ciljne skripte. **`PYTHONBREAKPOINT`** pokreće izabranu funkciju ili modul kada kod stigne do `breakpoint()`.

Na CPython-u 3.13 i novijim verzijama, **`PYTHONINSPECT`** takođe može da pokrene datoteku **`PYTHONSTARTUP`** nakon skripte, kada se PyREPL pokrene u terminalu.<sup>[[6]](#references)</sup>

Imajte na umu da izvršne datoteke kompajlirane pomoću **`pyinstaller`** neće koristiti ove promenljive okruženja, čak ni kada se izvršavaju pomoću ugrađenog Pythona.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Ubrizgavanje u Vim/Neovim

**`VIMINIT`** (i njegova rezervna opcija `EXINIT`) izvršavaju se kao Ex komande pri uobičajenom pokretanju, pa `:!cmd` / `:call system(...)` omogućavaju izvršavanje koda kada žrtva otvori Vim/Neovim u kontrolisanom okruženju:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Homebrew takođe često instalira Python u `/opt/homebrew`, gde članovi lokalne grupe `admin` možda mogu da zamene pokretač. To je preuzimanje kontrole zamenom izvršne datoteke koja se može menjati, a ne ubacivanje preko promenljive okruženja; proverite vlasništvo i ACL-ove pre nego što to smatrate mogućom ranjivošću.


## <span class="translation-source-anchor" id="detection"></span>Otkrivanje

### <span class="translation-source-anchor" id="shield"></span>Štit

[**Shield**](https://github.com/theevilbit/Shield) je aplikacija otvorenog koda zasnovana na **EndpointSecurity** koja otkriva i blokira ubacivanje u procese. Dobar je referentni primer za signale koji su vidljivi preko Endpoint Security-ja, jer upozorava na sledeće:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Promenljive okruženja za ubacivanje** pri pokretanju procesa: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` i `ELECTRON_RUN_AS_NODE`.
- Pozivi **`task_for_pid`** — jedan proces traži port zadatka drugog procesa, što je preduslov za ubacivanje koda u njega.
- **Argumenti za otklanjanje grešaka u Electron-u** — `--inspect`, `--inspect-brk` i `--remote-debugging-port`, koji pokreću Electron aplikaciju u režimu za otklanjanje grešaka i omogućavaju bilo kome da se poveže s njom i izvršava kod.<sup>[[3]](#references)</sup>
- **Kreiranje simboličkih/tvrdih veza između nivoa privilegija** — klasična tehnika „napravi vezu kao običan korisnik i usmeri je na privilegovanu lokaciju“. Imajte na umu da se **simboličke veze mogu detektovati, ali ne i blokirati**: EndpointSecurity ne otkriva odredište veze pre njenog kreiranja.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Pozivi drugih procesa

U [**ovoj objavi na blogu**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) možete saznati kako je moguće koristiti funkciju **`task_name_for_pid`** da biste dobili informacije o drugim **procesima koji ubacuju kod u neki proces** , a zatim dobili informacije o tom drugom procesu.<sup>[[4]](#references)</sup>

Imajte na umu da za pozivanje te funkcije morate imati **isti UID** kao proces ili biti **root** (funkcija vraća informacije o procesu, ali ne omogućava ubacivanje koda u njega).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Shield — otkrivanje ubacivanja koda u macOS procese otvorenog koda (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — okvir EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew — Zašto Electron aplikacije ne mogu poverljivo da čuvaju vaše tajne: opcija --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight — Otkrivanje izmena zadataka](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist — Nova verzija kradljivca podataka MacSync za macOS cilja ljubitelje kriptovaluta i programere](https://securelist.com/macsync-new-version/121383/)
- [6] [Python komandna linija i okruženje — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
