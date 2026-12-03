# <span class="translation-source-anchor" id="macos-process-abuse"></span>Злоупотреба процесима у macOS-у

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Основне информације о процесима

Процес је инстанца покренутог извршног програма, али процеси не извршавају код — то раде нити. Стога су **процеси само контејнери за покренуте нити** који обезбеђују меморију, дескрипторе, портове, дозволе...

Традиционално, процеси су покретани унутар других процеса (осим PID-а 1) позивом **`fork`** , који би направио тачну копију тренутног процеса, а затим би **процес-потомак** обично позвао **`execve`** да учита нови извршни програм и покрене га. Затим је уведен **`vfork`** како би се овај процес убрзао, без копирања меморије.\
Затим је уведен **`posix_spawn`** , који обједињује **`vfork`** и **`execve`** у једном позиву и прихвата заставице:

- `POSIX_SPAWN_RESETIDS`: Ресетује ефективне идентификаторе на стварне идентификаторе
- `POSIX_SPAWN_SETPGROUP`: Поставља припадност групи процеса
- `POSUX_SPAWN_SETSIGDEF`: Поставља подразумевано понашање сигнала
- `POSIX_SPAWN_SETSIGMASK`: Поставља маску сигнала
- `POSIX_SPAWN_SETEXEC`: Извршава у истом процесу (попут `execve`, али са више опција)
- `POSIX_SPAWN_START_SUSPENDED`: Покреће обустављен процес
- `_POSIX_SPAWN_DISABLE_ASLR`: Покреће без ASLR-а
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Користи Nano алокатор из libmalloc-а
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Дозвољава `rwx` на сегментима података
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Подразумевано затвара све описе датотека при exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Насумично одређује више битове помераја ASLR-а

Поред тога, `posix_spawn` прихвата подешавања **`posix_spawnattr`** , која контролишу аспекте покренутог процеса, и уносе **`posix_spawn_file_actions`** , који мењају дескрипторе датотека.

Када процес заврши, он шаље **повратни код родитељском процесу** (ако је родитељ завршио, нови родитељ је PID 1) сигналом `SIGCHLD`. Родитељ мора да преузме ову вредност позивом `wait4()` или `waitid()`; док се то не догоди, дете остаје у зомби стању, у ком је и даље наведено, али не троши ресурсе.

### <span class="translation-source-anchor" id="pids"></span>PID-ови

PID-ови, односно идентификатори процеса, идентификују јединствен процес. У систему XNU, **PID-ови** су **64-битни** , монотоно расту и **никада се не враћају на почетну вредност** (како би се спречиле злоупотребе).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Групе процеса, сесије и коалиције

**Процеси** се могу удружити у **групе** ради лакшег управљања њима. На пример, команде у скрипту љуске биће у истој групи процеса, па их је могуће **заједно сигнализирати** , на пример помоћу команде kill.\
Процесе је такође могуће **груписати у сесије**. Када процес започне сесију (`setsid(2)`), његови процеси-потомци смештају се у ту сесију, осим ако не започну сопствену сесију.

Coalition је још један начин груписања процеса у Дарвину. Процес који се придружи коалицији добија приступ ресурсима скупа, дели књигу евиденције или може бити обухваћен механизмом Jetsam. Коалиције имају различите улоге: вођа, XPC услуга, проширење.

### <span class="translation-source-anchor" id="credentials--personae"></span>Акредитиви и персоне

Сваки процес поседује **акредитиве** који **одређују његове привилегије** у систему. Сваки процес има један примарни `uid` и један примарни `gid` (иако може припадати већем броју група).\
Кориснички и групни ID могу се променити и ако бинарна датотека има бит `setuid/setgid`.\
Постоји неколико функција за **постављање нових uid/gid вредности**.

Системски позив **`persona`** обезбеђује **алтернативни** скуп **акредитива**. Преузимање персоне истовремено преузима њен uid, gid и чланство у групама **одједном**. У [**изворном коду**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) могуће је пронаћи структуру:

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

1. **POSIX нити (pthreads):** macOS подржава POSIX нити (`pthreads`), које су део стандардног API-ја за нити у језицима C/C++. Имплементација pthreads-а у macOS-у налази се у `/usr/lib/system/libsystem_pthread.dylib`, а потиче из јавно доступног пројекта `libpthread`. Ова библиотека пружа неопходне функције за креирање и управљање нитима.
2. **Креирање нити:** Функција `pthread_create()` користи се за креирање нових нити. Интерно, ова функција позива `bsdthread_create()`, системски позив нижег нивоа специфичан за XNU кернел (кернел на којем је заснован macOS). Овај системски позив прима различите заставице изведене из `pthread_attr` (атрибути), које одређују понашање нити, укључујући смернице за распоређивање и величину стека.
   - **Подразумевана величина стека:** Подразумевана величина стека за нове нити је 512 KB, што је довољно за уобичајене операције, али се може подесити преко атрибута нити ако је потребно више или мање простора.
3. **Иницијализација нити:** Функција `__pthread_init()` од кључне је важности током постављања нити и користи аргумент `env[]` за обраду променљивих окружења, које могу да садрже податке о локацији и величини стека.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Завршавање нити у macOS-у

1. **Излазак из нити:** Нити се обично завршавају позивом `pthread_exit()`. Ова функција омогућава нити да се уредно заврши, обави неопходно чишћење и пошаље повратну вредност нитима које чекају на њу.
2. **Чишћење нити:** При позиву функције `pthread_exit()` позива се функција `pthread_terminate()`, која уклања све придружене структуре нити. Она ослобађа портове Mach нити (Mach је подсистем за комуникацију у кернелу XNU) и позива `bsdthread_terminate`, системски позив који уклања структуре на нивоу кернела повезане са нити.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Mehanizmi sinhronizacije

Za upravljanje pristupom zajedničkim resursima i izbegavanje trka u izvršavanju, macOS pruža nekoliko primitiva za sinhronizaciju. Oni su ključni u višenitnim okruženjima kako bi se obezbedili integritet podataka i stabilnost sistema:

1. **Mutex-i:**
   - **Običan mutex (potpis: 0x4D555458):** Standardni mutex sa memorijskim otiskom od 60 bajtova (56 bajtova za mutex i 4 bajta za potpis).
   - **Brzi mutex (potpis: 0x4d55545A):** Sličan običnom mutexu, ali optimizovan za brže operacije; takođe zauzima 60 bajtova.
2. **Uslovne promenljive:**
   - Koriste se za čekanje da se ispune određeni uslovi; zauzimaju 44 bajta (40 bajtova i potpis od 4 bajta).
   - **Atributi uslovne promenljive (potpis: 0x434e4441):** Atributi za podešavanje uslovnih promenljivih, veličine 12 bajtova.
3. **Once promenljiva (potpis: 0x4f4e4345):**
   - Obezbeđuje da se deo koda za inicijalizaciju izvrši samo jednom. Zauzima 12 bajtova.
4. **Brave za čitanje i pisanje:**
   - Omogućavaju pristup većem broju čitalaca ili jednom piscu u datom trenutku, čime se omogućava efikasan pristup zajedničkim podacima.
   - **Brava za čitanje i pisanje (potpis: 0x52574c4b):** Veličine je 196 bajtova.
   - **Atributi brave za čitanje i pisanje (potpis: 0x52574c41):** Atributi za brave za čitanje i pisanje, veličine 20 bajtova.

> [!TIP]
> Poslednja 4 bajta tih objekata služe za otkrivanje prekoračenja.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Lokalne promenljive niti (TLV)

**Lokalne promenljive niti (TLV)** u kontekstu Mach-O datoteka (formata izvršnih datoteka u macOS-u) služe za deklarisanje promenljivih koje su specifične za **svaku nit** u višenitnoj aplikaciji. Time se obezbeđuje da svaka nit ima sopstveni primerak promenljive, što omogućava izbegavanje konflikata i očuvanje integriteta podataka bez potrebe za eksplicitnim mehanizmima sinhronizacije, kao što su mutex-i.

U jeziku C i srodnim jezicima, lokalnu promenljivu niti možete deklarisati pomoću ključne reči **`__thread`** . Evo kako to funkcioniše u vašem primeru:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Ovaj isečak definiše `tlv_var` kao lokalnu promenljivu niti. Svaka nit koja izvršava ovaj kod imaće sopstveni primerak promenljive `tlv_var`, a izmene koje jedna nit napravi u promenljivoj `tlv_var` neće uticati na promenljivu `tlv_var` u drugoj niti.

U Mach-O binarnoj datoteci podaci koji se odnose na lokalne promenljive niti organizovani su u posebne odeljke:

- **`__DATA.__thread_vars`**: Ovaj odeljak sadrži metapodatke o lokalnim promenljivama niti, kao što su njihovi tipovi i status inicijalizacije.
- **`__DATA.__thread_bss`**: Ovaj odeljak se koristi za lokalne promenljive niti koje nisu eksplicitno inicijalizovane. To je deo memorije namenjen podacima inicijalizovanim nulom.

Mach-O takođe pruža poseban API pod nazivom **`tlv_atexit`** za upravljanje lokalnim promenljivama niti pri završetku niti. Ovaj API omogućava da **registrujete destruktore** — posebne funkcije koje čiste lokalne podatke niti kada se nit završi.

### <span class="translation-source-anchor" id="threading-priorities"></span>Prioriteti niti

Razumevanje prioriteta niti podrazumeva razmatranje načina na koji operativni sistem odlučuje koje niti će pokrenuti i kada. Na ovu odluku utiče nivo prioriteta dodeljen svakoj niti. U macOS-u i sistemima sličnim Unixu, time se upravlja pomoću koncepata kao što su `nice`, `renice` i klase kvaliteta usluge (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice i renice

1. **Lepo:**
   - Vrednost `nice` procesa je broj koji utiče na njegov prioritet. Svaki proces ima vrednost nice u rasponu od -20 (najviši prioritet) do 19 (najniži prioritet). Podrazumevana vrednost nice-a pri kreiranju procesa obično je 0.
   - Niža vrednost nice-a (bliža -20) čini proces „sebičnijim“, dajući mu više procesorskog vremena u poređenju s drugim procesima s višim vrednostima nice-a.
2. **Ponovo lepo:**
   - `renice` je komanda koja se koristi za promenu vrednosti nice-a već pokrenutog procesa. Njome se prioritet procesa može dinamički prilagoditi, tako što se povećava ili smanjuje dodeljeno procesorsko vreme na osnovu novih vrednosti nice-a.
   - Na primer, ako je procesu privremeno potrebno više procesorskih resursa, možete smanjiti njegovu vrednost nice-a pomoću komande `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Klase kvaliteta usluge (QoS)

Klase QoS-a predstavljaju savremeniji pristup upravljanju prioritetima niti, naročito u sistemima kao što je macOS, koji podržavaju **Grand Central Dispatch (GCD)**. Klase QoS-a omogućavaju programerima da **razvrstaju** zadatke u različite nivoe prema njihovoj važnosti ili hitnosti. macOS automatski upravlja određivanjem prioriteta niti na osnovu ovih klasa QoS-a:

1. **Interaktivno za korisnika:**
   - Ova klasa je namenjena zadacima koji trenutno komuniciraju s korisnikom ili zahtevaju neposredne rezultate kako bi se obezbedilo dobro korisničko iskustvo. Ovi zadaci imaju najviši prioritet da bi interfejs ostao odzivan (npr. animacije ili obrada događaja).
2. **Pokrenuto od korisnika:**
   - Zadaci koje korisnik pokreće i za koje očekuje neposredne rezultate, kao što su otvaranje dokumenta ili klik na dugme koje zahteva proračune. Imaju visok prioritet, ali niži od zadataka interaktivnih za korisnika.
3. **Pomoćni zadaci:**
   - Ovi zadaci dugo traju i obično prikazuju indikator napretka (npr. preuzimanje datoteka ili uvoz podataka). Imaju niži prioritet od zadataka pokrenutih od korisnika i ne moraju odmah da se završe.
4. **Pozadinski zadaci:**
   - Ova klasa je namenjena zadacima koji se obavljaju u pozadini i nisu vidljivi korisniku. To mogu biti zadaci kao što su indeksiranje, sinhronizacija ili pravljenje rezervnih kopija. Imaju najniži prioritet i minimalno utiču na performanse sistema.

Korišćenjem klasa QoS-a, programeri ne moraju da upravljaju konkretnim brojevima prioriteta, već mogu da se usredsrede na prirodu zadatka, dok sistem u skladu s tim optimizuje procesorske resurse.

Pored toga, postoje različite **politike raspoređivanja niti** kojima se zadaje skup parametara za raspoređivanje koje će raspoređivač uzeti u obzir. To se može uraditi pomoću `thread_policy_[set/get]`. Ovo može biti korisno u napadima koji iskorišćavaju uslove utrke.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Zloupotreba procesa u macOS-u

macOS pruža brojne mehanizme za **međusobnu interakciju i komunikaciju procesa i deljenje podataka**. Iako su ovi mehanizmi neophodni za uobičajen rad sistema, napadači ih mogu zloupotrebiti za ubacivanje koda, njegovo izvršavanje ili pristup podacima.

### <span class="translation-source-anchor" id="library-injection"></span>Ubrizgavanje biblioteke

Ubrizgavanje biblioteke je tehnika u kojoj napadač **primorava proces da učita zlonamernu biblioteku**. Nakon ubrizgavanja, biblioteka se izvršava u kontekstu ciljnog procesa, dajući napadaču iste dozvole i pristup kao tom procesu.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Reflektivno učitavanje Mach-O datoteke

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Presretanje funkcija

Presretanje funkcija podrazumeva **presretanje poziva funkcija** ili poruka unutar softverskog koda. Presretanjem funkcija napadač može da **izmeni ponašanje** procesa, nadgleda osetljive podatke ili čak preuzme kontrolu nad tokom izvršavanja.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Lažiranje steka poziva za ARM64/ARM64e

Ova stranica obrađuje ARM64 metapodatke za razmotavanje steka, PAC ograničenja za arm64e i sintetičke lance poziva.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Međuprocesna komunikacija

Međuprocesna komunikacija (IPC) obuhvata različite metode kojima odvojeni procesi **dele i razmenjuju podatke**. Iako je IPC ključan za mnoge legitimne aplikacije, može se i zloupotrebiti za narušavanje izolacije procesa, curenje osetljivih informacija ili izvršavanje neovlašćenih radnji.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Ubrizgavanje u Electron aplikacije

Electron aplikacije pokrenute sa određenim promenljivama okruženja mogu biti ranjive na ubrizgavanje u proces:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Ubrizgavanje u Chromium

Moguće je koristiti zastavice `--load-extension` i `--use-fake-ui-for-media-stream` za izvođenje **napada čoveka u pregledaču** , što omogućava krađu pritisaka na tastere, saobraćaja i kolačića, kao i ubacivanje skripti na stranice...:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>Prljavi NIB

NIB datoteke **definišu elemente korisničkog interfejsa (UI)** i njihove interakcije unutar aplikacije. Međutim, mogu da **izvršavaju proizvoljne komande** , a **Gatekeeper ne sprečava** ponovno izvršavanje već pokrenute aplikacije ako je **NIB datoteka izmenjena**. Stoga se mogu koristiti da bi proizvoljni programi izvršavali proizvoljne komande:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Ubrizgavanje u Java aplikacije

Moguće je ubaciti JVM opcije pomoću **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** ili **`JDK_JAVA_OPTIONS`** i učitati Java ili nativni agent pre pokretanja aplikacije.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Ubrizgavanje u Node.js

**`NODE_OPTIONS`** unapred učitava napadačev JavaScript pomoću `--require` (datoteka) ili `--import data:text/javascript,…` (bez datoteke, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** učitava modul u interaktivni REPL, a **`ELECTRON_RUN_AS_NODE`** ponovo omogućava sve ovo u Electron binarnim datotekama.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Ubrizgavanje u .NET aplikacije

Moguće je ubaciti kod u .NET aplikacije pomoću **`DOTNET_STARTUP_HOOKS`** pre funkcije `Main` ili zloupotrebom .NET funkcionalnosti za otklanjanje grešaka kada su ispunjeni njeni preduslovi.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Injekcija u shell

Neinteraktivni Bash čita **`BASH_ENV`**; interaktivne POSIX ljuske čitaju **`ENV`**; zsh čita **`$ZDOTDIR/.zshenv`**; a fish čita konfiguraciju iz direktorijuma ispod **`XDG_CONFIG_HOME`** ili **`XDG_DATA_DIRS`**. Svaka od njih može da izvrši kontrolisanu datoteku za pokretanje pre predviđene komande. Bash takođe izvršava zamenu komande smeštenu u **`PS4`** svaki put kada je xtrace omogućen (npr. nasleđeni **`SHELLOPTS=xtrace`**):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Podmetanje komandi kroz standardni ulaz ljuske

Pokretanjem `/bin/zsh -s` ljuska čita program sa standardnog ulaza. Zato program za preuzimanje koji bez prethodne obrade kopira nepouzdan strukturirani dokument u standardni ulaz podređenog procesa pretvara ceo dokument u izvorni kod ljuske. Jedan zabeleženi učitavač prosleđivao je javnu iCalendar datoteku kroz anonimnu cev, red po red. Metapodaci kalendara nisu funkcionisali kao komande, ali je zsh nastavio da radi dok nije naišao na izvršive redove postavljene posle `DESCRIPTION:`. Ti redovi su preuzeli i pokrenuli sledeći paket aplikacije. Očekivani tip sadržaja i pouzdano hosting okruženje nisu učinili ovaj postupak bezbednim; opasna granica bila je prosleđivanje njegovih bajtova interpreteru.<sup>[[5]](#references)</sup>

Povezane faze obrađene su u odeljcima [Mach-O preklapanja](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper i karantin](../macos-security-protections/macos-gatekeeper.md) i [lokacije za automatsko pokretanje u macOS-u](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>PHP injekcija

**`PHPRC`** ili **`PHP_INI_SCAN_DIR`** mogu da učitaju kontrolisanu PHP konfiguraciju čiji **`auto_prepend_file`** izvršava kod pre ciljne skripte.

[Injekcija pri pokretanju putem PHP konfiguracije i `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Lua injekcija

Samostalni interpreter Lua izvršava kod ili datoteku navedenu sa `@file` iz promenljive **`LUA_INIT`** (ili njene varijante za određenu verziju) pre obrade ciljne skripte.

[Injekcija pri pokretanju Lua-e pomoću `LUA_INIT` (datoteka i umetnuti kod)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>R injekcija

**`R_PROFILE_USER`** i **`R_PROFILE`** preusmeravaju na profile za pokretanje koji sadrže R kod. Umesto toga, **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** zajedno sa putanjom do R biblioteke mogu automatski da učitaju instalirani paket.

[Profili za pokretanje R-a i učitavanje paketa](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Julia injekcija

**`JULIA_DEPOT_PATH`** преусмерава складиште чији се `config/startup.jl` аутоматски извршава.

[Убацивање кода у Julia помоћу `JULIA_DEPOT_PATH` и `startup.jl`](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Убацивање кода у Erlang и Elixir

**`ERL_AFLAGS`**, **`ERL_FLAGS`** или **`ERL_ZFLAGS`** могу да убаце израз **`-eval`** за Erlang VM без потребе за датотеком са корисним садржајем ; радне верзије Elixir-а обично покрећу исту VM.

[Убацивање заставица у VM за Erlang/Elixir](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Убацивање кода у GNU Octave

**`OCTAVE_SITE_INITFILE`** и **`OCTAVE_VERSION_INITFILE`** преусмеравају Octave скрипте за покретање.

[Убацивање кода путем датотеке за покретање GNU Octave-а](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Убацивање кода у PowerShell

`pwsh` је вишеплатформска .NET апликација, па неколико променљивих окружења омогућава извршавање пре команде: **`XDG_CONFIG_HOME`** преусмерава скрипте профила које се покрећу при покретању, **`PSModulePath`** отима аутоматско учитавање модула (постављена датотека `.psm1` покреће се при увозу и може да замени уграђене cmdlet команде), а променљиве .NET-а **`CORECLR_PROFILER`**/**`COR_PROFILER`** и **`DOTNET_STARTUP_HOOKS`** учитавају нападачев код у процес пре `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Убацивање кода у Perl

Погледајте различите начине да натерате Perl скрипту да изврши произвољан код у:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Убацивање кода у Ruby

Могуће је и злоупотребити Ruby променљиве окружења (**`RUBYOPT`**, **`RUBYLIB`**) како би произвољне скрипте извршавале произвољан код:


[Опције учитавача за Ruby: `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Убацивање кода у Python

Ланац стандардних библиотека **`PYTHONWARNINGS`** и **`BROWSER`** може да изврши команду приликом рашчлањивања филтера упозорења. Алтернатива која користи датотеку поставља `sitecustomize.py` на **`PYTHONPATH`** , тако да је уобичајена иницијализација `site` увезе пре циљне скрипте. **`PYTHONBREAKPOINT`** покреће изабрани позивни објекат/модул када код дође до `breakpoint()`.

На CPython-у 3.13 и новијим верзијама, **`PYTHONINSPECT`** такође може да покрене датотеку **`PYTHONSTARTUP`** након скрипте, када се његов PyREPL покрене у терминалу.<sup>[[6]](#references)</sup>

Имајте на уму да извршне датотеке компајлиране помоћу **`pyinstaller`** не користе ове променљиве окружења, чак ни када раде помоћу уграђеног Python-а.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Убацивање кода у Vim/Neovim

**`VIMINIT`** (и его резервный вариант `EXINIT`) выполняются как команды Ex при обычном запуске, поэтому `:!cmd` / `:call system(...)` приводят к выполнению кода, если жертва запускает Vim/Neovim с контролируемым окружением:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Кроме того, Homebrew обычно устанавливает Python в `/opt/homebrew`, где участники локальной группы `admin` могут иметь возможность заменить программу запуска. Это захват через подмену исполняемого файла с правами на запись, а не внедрение через переменную окружения; прежде чем считать это уязвимостью, проверьте владельца и списки контроля доступа.


## <span class="translation-source-anchor" id="detection"></span>Otkrivanje

### <span class="translation-source-anchor" id="shield"></span>Štit

[**Shield**](https://github.com/theevilbit/Shield) — приложение с открытым исходным кодом на базе **EndpointSecurity**, которое обнаруживает и блокирует внедрение в процессы. Оно служит хорошим ориентиром для понимания того, какие сигналы доступны через Endpoint Security, поскольку оповещает о следующем:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Переменные окружения для внедрения** при запуске процесса: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` и `ELECTRON_RUN_AS_NODE`.
- Вызовы **`task_for_pid`** — запрос одного процесса к порту задачи другого; это необходимое условие для внедрения в него.
- **Аргументы отладки Electron** — `--inspect`, `--inspect-brk` и `--remote-debugging-port`, которые запускают приложение Electron в режиме отладки и позволяют любому подключиться к нему и выполнять в нём код.<sup>[[3]](#references)</sup>
- **Создание символических/жёстких ссылок между уровнями привилегий** — классический приём: «создать ссылку от имени обычного пользователя и направить её на привилегированное расположение». Учтите, что о **символических ссылках можно получать оповещения, но их нельзя блокировать**: EndpointSecurity не предоставляет целевой путь ссылки до её создания.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Вызовы, выполняемые другими процессами

В [**этой записи в блоге**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) можно узнать, как использовать функцию **`task_name_for_pid`** , чтобы получить информацию о других **процессах, внедряющих код в процесс** , а затем получить информацию об этом другом процессе.<sup>[[4]](#references)</sup>

Учтите, что для вызова этой функции нужно иметь **тот же uid** , что и процесс, либо быть **root** (она возвращает сведения о процессе, но не позволяет внедрять код).



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Shield — обнаружение внедрения в процессы macOS с открытым исходным кодом (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — фреймворк EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew — Почему приложения Electron не могут хранить ваши секреты конфиденциально: параметр --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight — Обнаружение изменений задач](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist — Новая версия похитителя данных MacSync для macOS нацелена на криптоэнтузиастов и разработчиков](https://securelist.com/macsync-new-version/121383/)
- [6] [Командная строка и окружение Python — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
{{#include ../../../banners/hacktricks-training.md}}
