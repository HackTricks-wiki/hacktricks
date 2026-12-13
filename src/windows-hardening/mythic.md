# <span class="translation-source-anchor" id="mythic"></span>Mitik

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Šta je Mythic?

Mythic je modularni okvir otvorenog koda za komandovanje i kontrolu (C2), namenjen red timu i saradničkom radu. Omogućava operaterima da upravljaju agentima (payload-ima) i raspoređuju ih na različitim operativnim sistemima, uključujući Windows, Linux i macOS. Mythic nudi veb-interfejs za zadavanje zadataka više operatera, rad sa datotekama, upravljanje SOCKS/rpfwd prosleđivanjem i generisanje payload-a.

Za razliku od monolitnih okvira, Mythic repozitorijum **ne** isporučuje tipove payload-a niti C2 profile. Agenti, omotači i C2 profili obično se instaliraju kao spoljne komponente i mogu se ažurirati nezavisno od jezgra Mythic-a.

### <span class="translation-source-anchor" id="installation"></span>Instalacija

Da biste instalirali Mythic, pratite uputstva u zvaničnom **[Mythic repozitorijumu](https://github.com/its-a-feature/Mythic)**. Uobičajeno početno podešavanje iz Mythic direktorijuma izgleda ovako:

```bash
sudo make
sudo ./mythic-cli start
```

Ako je Mythic već pokrenut, obično možete dodati novog agenta ili profil pomoću komande `./mythic-cli install github ...`, a zatim ponovo pokrenuti Mythic ili samo pokrenuti novu komponentu.

### <span class="translation-source-anchor" id="agents"></span>Agenti

Mythic podržava više agenata, odnosno **payload-e koji izvršavaju zadatke na kompromitovanim sistemima**. Svaki agent može se prilagoditi određenim potrebama i raditi na različitim operativnim sistemima.

Mythic po podrazumevanim podešavanjima nema instalirane agente. Agenti zajednice otvorenog koda nalaze se na [**https://github.com/MythicAgents**](https://github.com/MythicAgents), a [**matrica mogućnosti zajednice**](https://mythicmeta.github.io/overview/agent_matrix.html) korisna je za brzu proveru podržanih operativnih sistema, formata payload-a, omotača i C2 profila.<sup>[[1]](#references)</sup>

Da biste instalirali agenta iz te organizacije, možete pokrenuti:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

Oblik `sudo -E` koristan je kada instalirate iz okruženja koje nije root. Nove agente možete dodati prethodnom komandom čak i ako je Mythic već pokrenut.

### <span class="translation-source-anchor" id="c2-profiles"></span>C2 profili

C2 profili u Mythic-u definišu **način na koji agenti komuniciraju sa Mythic serverom**. Oni određuju komunikacioni protokol, metode šifrovanja i druga podešavanja. C2 profile možete kreirati i njima upravljati putem Mythic veb-interfejsa.

Mythic se podrazumevano instalira bez profila; međutim, neke profile iz repozitorijuma možete preuzeti pokretanjem komande [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles):

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Trenutni profili koje operateri treba da imaju u vidu:

- [`http`](https://github.com/MythicC2Profiles/http): osnovni asinhroni GET/POST saobraćaj.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): fleksibilniji HTTP saobraćaj sa više domena za povratnu vezu, prebacivanjem u slučaju otkaza/rotacijom po principu round-robin, prilagođenim zaglavljima i parametrima upita, kao i transformacijama poruka (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) koje se primenjuju na kolačiće, zaglavlja, parametre upita ili telo poruke.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): oblikovanje HTTP poruka pomoću JSON/TOML-a, kada je statički profil `http` previše prepoznatljiv.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Napomene o trenutnim platformama

- Многи јавни агенти и профили сада се инсталирају са унапред изграђеним удаљеним сликама контејнера.
  Ако форкујете компоненту или је локално измените, а Mythic настави да користи старо
  понашање, проверите генерисане ставке у датотеци `.env` за `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` и `*_USE_VOLUME`; омогућавање опције
  `*_USE_BUILD_CONTEXT="true"` обично је оно што наводи Mythic да поново изгради слику из вашег
  локалног Docker контекста, уместо да неприметно поново користи удаљену слику.
- Скрипте за прегледач су једна од најкориснијих функција Mythic-а за олакшавање рада оператера
  : могу да претворе необрађени излаз команди у табеле, прегледаче
  снимака екрана, везе за преузимање и претрагу, као и дугмад која из корисничког интерфејса директно покрећу
  накнадне задатке. У актуелним верзијама Mythic-а сваки оператер може да задржи
  сопствене скрипте, да их укључи или искључи глобално или за појединачни задатак, а најбољи резултати се постижу
  када агенти враћају структуриран JSON уместо обичног текста. Ово је нарочито
  корисно за понављајуће радне токове са командама `ls`, `ps`, почетном анализом и прегледањем датотека.<sup>[[4]](#references)[[6]](#references)</sup>
- Новије верзије Mythic-а подржавају и интерактивно задавање задатака и обрасце Push C2
  који смањују потребу за проверавањем помоћу `sleep 0` током операција које интензивно користе PTY/SOCKS/rpfwd
  . Када агент/профил то подржава, ово обично мање оптерећује систем
  него непрестано проверавање сервера само да би интерактивни
  канал остао употребљив.<sup>[[3]](#references)</sup>
- Актуелни Mythic алати за изградњу из ере 3.4 узимају више контекста него што старији описи
  наводе: параметри изградње сада могу да се групишу или сакрију у зависности од изабраног ОС-а
  или других опција изградње, а типови корисног садржаја могу да наведу да ли подржавају
  више C2 профила или више инстанци истог C2 у једној изградњи, а одступања параметара C2 омогућавају агенту да сакрије поља која заиста не
  имплементира. Ово је важно када прелазите између протокола `http`, `httpx`, `smb`,
  `tcp` и `websocket`, јер скуп безбедних/важећих опција за изградњу више није
  непроменљив образац.<sup>[[5]](#references)</sup>
- Ако правите прилагођени пар агента и профила и не желите Mythic-ов
  JSON формат порука или подразумевану криптографију у преносу, користите
  `translation_container`: Mythic уклања UUID и прослеђује шифровани садржај и
  кључни материјал преводиоцу преко gRPC-а, а очекује изворне бајтове агента
  као одговор. Ово је чисто решење за подршку бинарним протоколима, прилагођеном кадрирању или
  шифровању на страни агента, без преписивања целог сервера.
- Имајте на уму да повратни позиви повезани преко P2P-а не преносе само задатке. Mythic-ов
  `get_tasking` ток може да преноси и одговоре, као и податке `delegates`, `socks`,
  `rpfwd` и `interactive`. У пракси, један излазни повратни позив може да опслужује
  унутрашње повратне позиве и канале за прослеђивање у истој петљи провере; ако подређени
  агенти сами периодично успостављају везу, `get_delegate_tasks=false` спречава
  надређени агент да случајно преузме послове на чекању унутрашњег повратног позива.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Обухватни корисни садржаји

Обухватни корисни садржаји омогућавају да задржите исту логику агента, а да промените начин представљања на диску онога што се испоручује или чува.

- `service_wrapper`: претвара други корисни садржај у извршну датотеку Windows сервиса, што је корисно када путања извршавања захтева важећу бинарну датотеку сервиса.
- `scarecrow_wrapper`: обавија компатибилни шелкод учитавачем ScareCrow-а како би генерисао излазе које покреће учитавач, као што су EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Apollo агент](https://github.com/MythicAgents/Apollo)

Apollo је Windows агент написан у C#-у, користи .NET Framework 4.0 и намењен је за употребу у програмима обуке SpecterOps-а.<sup>[[2]](#references)</sup>

Инсталирајте га овако:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Напомене о тренутним верзијама и профилима

- Apollo тренутно може да генерише `WinExe`, `Shellcode`, `Service` и `Source` payload-е.
- Уобичајени Apollo профили су `http`, `httpx`, `smb`, `tcp` и `websocket`.
- `httpx` је обично флексибилнија опција када су вам потребни ротирање домена, подршка за прокси, прилагођено смештање порука и трансформације порука уместо старијег статичког профила `http`.
- Apollo је један од функционално најкомплетнијих агената у заједници и тренутно нуди интеграције на страни Mythic-а, као што су скрипте прегледача, прикази прегледача датотека/процеса, снимци екрана, бележење притисака тастера, SOCKS, rpfwd, Push C2 и P2P рутирање.
- Apollo подржава payload-е са омотачем, као што су `service_wrapper` и `scarecrow_wrapper`.
- Apollo подржава динамичко учитавање команди, па почетни payload можете задржати малим и касније учитати додатне команде или Forge модуле, уместо да компајлирате сваку могућност након експлоатације у прву верзију.
- При генерисању shellcode излаза, Apollo-ов тренутни алат за изградњу нуди и избор формата Donut-а (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) и понашање заобилажења у Donut-у (`None`, `Abort on fail`, `Continue on fail`). Ово је корисно ако је крајњи циљ да се shellcode поново упакује помоћу `service_wrapper`, `scarecrow_wrapper` или прилагођеног учитавача.
- `register_file` и `register_assembly` су примитиве за постављање датотека које користе `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` и `powerpick`. У тренутним Apollo верзијама, ти постављени артефакти се кеширају на клијентској страни као DPAPI-заштићени AES256 блокови.
- Резултати команди `ls` и `ps` нарочито добро се интегришу са Mythic-овим скриптама прегледача и прегледачем датотека/процеса, што знатно убрзава анализу оператера у сарадничким операцијама.
- Послови Apollo-овог покретања у засебном процесу наслеђују подешавања жртвеног процеса из
  `spawnto_x86` / `spawnto_x64`, избор родитеља наслеђују из `ppid`, а затим
  користе тренутно изабрану примитиву за убризгавање. У пракси то значи да
  ваше OPSEC подешавање за једну команду често утиче на `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` и `spawn` истовремено
  .
- Тренутно документоване Apollo позадинске компоненте за убризгавање обухватају `CreateRemoteThread`,
  `QueueUserAPC` (стил раног покретања) и `NtCreateThreadEx` преко системских позива. Користите
  `get_injection_techniques` пре бучних активности након експлоатације, а
  `set_injection_technique` ако треба да замените примитиву која
  није компатибилна са циљем или командом коју желите да покренете.
- `blockdlls` утиче само на жртвене процесе створене за послове
  након експлоатације. У комбинацији са мање сумњивим циљем `spawnto_x64` од подразумеваног
  голог `rundll32.exe`, ово је једна од најједноставнијих промена на Apollo страни које можете направити
  пре покретања задатака који интензивно користе assembly/PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Процес изградње .NET агента узимајући у обзир детекцију

Apollo форк који узима у обзир детекцију треба посматрати као **проблем целог система изградње**, а не као завршни корак `obfuscate.exe`. Ова студија случаја допуњује општу методологију за [заобилажење антивируса](av-bypass.md) и [алате за анализу .NET-а](../reversing/reversing-tools-basic-methods/README.md): промене идентификатора у протоколу, IL метаподатака, паковања зависности, рефлексије и динамички компајлираних задатака чине једну границу компатибилности.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Мутација протокола усклађена са YARA-ом

Пре измене кода проверите јавна правила за датотеке/меморију. На пример, правило Elastic-а `Multi_Trojan_Mythic_4beb7e17` подудара се када је присутно било којих **7 од 11** Mythic JSON/акционих низова, укључујући `task_id`, `post_response`, `c2_profile`, `get_tasking` и `get_delegate_tasks`. Преименовање довољног броја поља може да заобиђе тај праг, али то су вредности протокола, а не козметички симболи: агент и одговарајућа имплементација сервера/профила морају се изменити заједно.<sup>[[7]](#references)[[8]](#references)</sup>

Овим се уклања само један скуп статичких обележја. Учесталост провера, облик порука, ток задатака/одговора и реконструкција низова током извршавања и даље могу бити показатељи понашања или меморије; стога, проверите и изграђени артефакт и стварно активиран callback, уместо да чисто скенирање низова сматрате успехом.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Spojite pre primene globalnih transformacija

Ugrađivanje resursa pomoću alata kao što je Costura ostavlja prateće sklopove kao komprimovane resurse. Zbog toga ih alat za obfuskaciju koji obrađuje samo spoljašnji modul propušta njihove nazive tipova i metapodatke; zasebna obfuskacija svake DLL datoteke može, umesto toga, da dodeli neusklađene nazive ugovorima između sklopova. Najpre spojite izlaze iz izgradnje na nivou IL-a (na primer pomoću [ILRepack](https://github.com/gluck/il-repack)), a zatim primenite jednu mapu preimenovanja na rezultujući modul.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Prilagođeni prolaz može da koristi [dnlib](https://github.com/0xd4d/dnlib) za transformacije upravljanog IL-a/metapodataka, a [AsmResolver](https://github.com/Washi1337/AsmResolver) za naknadno krpljenje PE datoteke/resursa. U studiji slučaja, podobne instrukcije `ldstr` pretvorene su u pozive dešifratora sa celobrojnim tokenom, zasnovane na novom 16-bajtnom ključu za rotirajući XOR, dok su simboli i imenski prostori mapirani u uverljive nazive u poslovnom stilu, umesto u kratke uzastopne identifikatore. Drugi prolazi uklonili su odabrane atribute kompajlera/otklanjanja grešaka, očistili reference na spajanje/ugrađivanje, preimenovali resurse i zakrpili informacije o verziji. Za svaku nezavisnu izgradnju ponovo generišite nazive, mrtvi kod i materijal za šifrovanje: promena šifrovanog teksta uklanja stabilne bajtove, ali stabilan dešifrator ili prepoznatljiv obrazac transformacije sam po sebi predstavlja potpis.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Uskladite dinamičke zadatke sa sadržajem paketa

Apollo može da kompajlira izvorni kod zadatka na strani servera, pošalje bajtove DLL-a i učita ih pomoću `Assembly.Load()`. Kada se preimenuju javni tipovi osnovnog agenta, kasniji zadaci kompajlirani prema izvornom API-ju više se ne razrešavaju. Tretirajte izvezenu mapu preimenovanja kao ABI artefakt specifičan za paket:<sup>[[8]](#references)</sup>

1. Povežite mapu i kontekst tipova sa tačnim identifikatorom paketa/izgradnje.
2. Za svaku izgradnju zadatka preuzmite tu mapu i prepišite privremeno izvorno stablo.
3. Prepišite samo razrešene reference na imenske prostore, tipove, ugnježdene/generičke tipove, polja i svojstva, a zatim kompajlirajte prema spojenom, obfuskovanom sklopu.
4. Odbacite nedostajuće ili neusklađene mape pre isporuke zadatka i nakon kompajliranja pokrenite test inicijalizacije.

Slepa globalna zamena nije bezbedna jer se identifikator može pojaviti i u nizu znakova, lokalnoj deklaraciji, pristupu članu, tipu okvira ili nepovezanom imenskom prostoru. Ako zadržite prepisivač zasnovan na tekstu/regularnim izrazima, eksplicitno zaštitite te kontekste i ponovo testirajte regresije kad god se promene šema mape ili prolaz za preimenovanje.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Učinite ugovore refleksije nezavisnim od imenskog prostora

Kod za otkrivanje koji proverava `t.FullName.StartsWith("Tasks.")` čini imenski prostor ključnim za rad i prestaje da funkcioniše nakon preslikavanja imenskog prostora. Umesto toga, otkrivajte tipove na osnovu stabilne veze među njima, a nazive klasa komandi sačuvajte ako se za dispečiranje i dalje koristi `t.Name`:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Održavajte eksplicitnu listu dozvoljenih naziva vidljivih refleksiji, polja serijalizatora, ulaznih tačaka i API-ja između sklopova koje ne treba preimenovati. Na kraju, dekompajlirajte rezultat pomoću ILSpy/dnSpy, pregledajte i prikaz u datoteci i prikaz u memoriji i isprobajte svaku putanju komande/učitavača u EDR laboratoriji; izgradnja koja se uspešno pokrene i dalje može da sadrži zadatke pokvarene preimenovanjem ili ponašanje koje se otkriva tek nakon izvršavanja.<sup>[[8]](#references)</sup>

Ovaj agent ima mnogo komandi, zbog čega je veoma sličan Cobalt Strike Beacon-u, uz nekoliko dodatnih mogućnosti. Među njima su:

### <span class="translation-source-anchor" id="common-actions"></span>Уобичајене радње

- `cat`: Исписује садржај датотеке
- `cd`: Мења тренутни радни директоријум
- `cp`: Kopiranje datoteke s jedne lokacije na drugu
- `ls`: Prikažite datoteke i direktorijume u trenutnom direktorijumu ili navedenoj putanji
- `ifconfig`: Prikažite mrežne adaptere i interfejse
- `netstat`: Prikažite informacije o TCP i UDP vezama
- `pwd`: Ispišite trenutni radni direktorijum
- `ps`: Prikažite pokrenute procese na ciljnom sistemu (uz dodatne informacije)
- `jobs`: Prikažite sve pokrenute poslove povezane sa zadacima koji dugo traju
- `download`: Preuzimanje datoteke sa ciljnog sistema na lokalni računar
- `upload`: Otpremite datoteku sa lokalnog računara na ciljni sistem
- `reg_query`: Upitajte ključeve i vrednosti registra na ciljnom sistemu
- `reg_write_value`: Zapišite novu vrednost u navedeni ključ registra
- `sleep`: Promenite interval mirovanja agenta, koji određuje koliko često se javlja Mythic serveru
- I još mnogo toga; koristite `help` da biste videli pun spisak dostupnih komandi.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Eskalacija privilegija

- `getprivs`: Omogućite što je moguće više privilegija u tokenu trenutne niti
- `getsystem`: Otvorite ručicu za winlogon i duplicirajte token, čime se privilegije efektivno podižu na nivo SYSTEM
- `make_token`: Kreirajte novu sesiju prijavljivanja i primenite je na agenta, što omogućava lažno predstavljanje drugog korisnika
- `steal_token`: Ukradite primarni token iz drugog procesa, što agentu omogućava da se predstavlja kao korisnik tog procesa
- `pth`: Napad Pass-the-Hash, koji agentu omogućava da se autentifikuje kao korisnik pomoću njegovog NTLM heša, bez potrebe za lozinkom u čitljivom obliku
- `mimikatz`: Pokrenite Mimikatz komande da biste iz memorije ili SAM baze podataka izvukli akreditive, heševe i druge osetljive informacije
- `rev2self`: Vratite token agenta na njegov primarni token, čime se privilegije efektivno vraćaju na prvobitni nivo
- `ppid`: Promenite roditeljski proces za poslove nakon eksploatacije tako što ćete navesti novi ID roditeljskog procesa, čime se omogućava bolja kontrola nad kontekstom izvršavanja poslova
- `printspoofer`: Izvršite PrintSpoofer komande da biste zaobišli bezbednosne mere spulera štampača, što omogućava eskalaciju privilegija ili izvršavanje koda
- `dcsync`: Синхронизује Kerberos кључеве корисника са локалном машином, омогућавајући офлајн разбијање лозинке или даље нападе
- `ticket_cache_add`: Додаје Kerberos тикет у тренутну или наведену сесију пријаве, омогућавајући поновну употребу тикета или лажно представљање

### <span class="translation-source-anchor" id="process-execution"></span>Извршавање процеса

- `assembly_inject`: Омогућава убацивање .NET учитавача склопа у удаљени процес
- `blockdlls`: Блокира учитавање DLL-ова које није потписао Microsoft у послове након експлоатације
- `execute_assembly`: Извршава .NET склоп у контексту агента
- `execute_coff`: Извршава COFF датотеку у меморији, омогућавајући извршавање компајлираног кода у меморији
- `execute_pe`: Извршава неуправљану извршну датотеку (PE)
- `keylog_inject`: Убацује програм за бележење притисака на тастере у други процес и шаље притиске тастера у Mythic-ов приказ евиденције тастера
- `screenshot` / `screenshot_inject`: Снима тренутну радну површину директно или
  убацивањем склопа за снимање екрана у циљни процес/сесију
- `get_injection_techniques`: Приказује доступне технике убацивања и тренутно изабрану технику
- `inline_assembly`: Извршава .NET склоп у привременом AppDomain-у, омогућавајући привремено извршавање кода без утицаја на главни процес агента
- `register_assembly`: Региструје .NET склоп за касније извршавање
- `register_file`: Региструје датотеку у кешу агента за касније `execute_*` задатке или задатке PowerShell-а
- `run`: Извршава бинарну датотеку на циљном систему, користећи системски PATH за проналажење извршне датотеке
- `set_injection_technique`: Мења примитив за убацивање који користе послови након експлоатације
- `shinject`: Убацује шел-код у удаљени процес, омогућавајући извршавање произвољног кода у меморији
- `inject`: Убацује шел-код агента у удаљени процес, омогућавајући извршавање кода агента у меморији
- `spawn`: Покреће нову сесију агента у наведеној извршној датотеци, омогућавајући извршавање шел-кода у новом процесу
- `spawnto_x64` и `spawnto_x86`: Мењају подразумевану бинарну датотеку коју користе послови након експлоатације у наведену путању, уместо да користе `rundll32.exe` без параметара, што је веома упадљиво.

### <span class="translation-source-anchor" id="mythic-forge"></span>Митска ковачница

Ово омогућава **учитавање COFF/BOF** датотека из Mythic Forge-а, спремишта унапред компајлираних корисних садржаја и алата који се могу извршавати на циљном систему. Помоћу свих команди које се могу учитати биће могуће извршавати уобичајене радње као BOF-ове у тренутном процесу агента (обично уз бољи OPSEC него при покретању засебног процеса).

Започните њихову инсталацију помоћу:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Zatim upotrebite `forge_collections` da prikažete COFF/BOF module iz Mythic Forge-a, kako biste mogli da ih izaberete i učitate u memoriju agenta radi izvršavanja. Podrazumevano se u Apollo dodaju sledeće 2 kolekcije:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Kada se modul učita, pojaviće se na listi kao još jedna komanda, poput `forge_bof_sa-whoami` ili `forge_bof_sa-netuser`.

Kod BOF-ova imajte na umu da Forge **ne** prosleđuje Apollo-u samo jedan ravan niz argumenata
 . On mapira BOF parametre u Mythic-ov format tipiziranog niza, a zatim ih
 prosleđuje u Apollo-ov tok izvršavanja `execute_coff`. Ako se BOF učitan preko Forge-a ponaša
 neobično, proverite očekivane tipove BOF argumenata / ulaznu tačku, a ne samo
 komandnu liniju koju ste uneli. Takođe imajte na umu da je noviji Apollo-ov BOF učitavač promenio
 obradu argumenata u odnosu na znatno starije verzije iz ere 2.3.1, pa zastareli BOF-ovi ili
 stare kolekcije mogu da zakažu samo zato što su se promenila očekivanja u vezi sa maršalizacijom.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Izvršavanje PowerShell-a i skripti

- `powershell_import`: Uvozi novu PowerShell skriptu (.ps1) u keš agenta radi kasnijeg izvršavanja
- `powershell`: Izvršava PowerShell komandu u kontekstu agenta, omogućavajući napredno skriptovanje i automatizaciju
- `powerpick`: Ubacuje sklop PowerShell učitavača u žrtveni proces i izvršava PowerShell komandu (bez evidentiranja PowerShell aktivnosti).
- `psinject`: Izvršava PowerShell u navedenom procesu, omogućavajući ciljano izvršavanje skripti u kontekstu drugog procesa
- `shell`: Izvršava komandu ljuske u kontekstu agenta, slično izvršavanju komande u cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Lateralno kretanje

- `jump_psexec`: Koristi tehniku PsExec za lateralno premeštanje na novi računar tako što najpre kopira izvršnu datoteku Apollo agenta (apollo.exe) i zatim je izvršava.
- `jump_wmi`: Koristi tehniku WMI za lateralno premeštanje na novi računar tako što najpre kopira izvršnu datoteku Apollo agenta (apollo.exe) i zatim je izvršava.
- `link` i `unlink`: Uspostavljaju i prekidaju P2P veze (na primer preko SMB/TCP) između povratnih veza.
- `wmiexecute`: Izvršava komandu na lokalnom ili navedenom udaljenom sistemu pomoću WMI-ja, uz opcione akreditive za impersonaciju.
- `net_dclist`: Preuzima listu kontrolera domena za navedeni domen, što je korisno za prepoznavanje potencijalnih ciljeva za lateralno kretanje.
- `net_localgroup`: Prikazuje lokalne grupe na navedenom računaru; ako računar nije naveden, podrazumevano se koristi localhost.
- `net_localgroup_member`: Preuzima članstvo u lokalnoj grupi za navedenu grupu na lokalnom ili udaljenom računaru, omogućavajući popisivanje korisnika u određenim grupama.
- `net_shares`: Prikazuje udaljene deljene resurse i njihovu dostupnost na navedenom računaru, što je korisno za prepoznavanje potencijalnih ciljeva za lateralno kretanje.
- `socks`: Omogućava proksi usaglašen sa SOCKS 5 standardom u ciljnoj mreži, čime se omogućava tuneliranje saobraćaja kroz kompromitovani računar. Kompatibilan je sa alatima kao što je proxychains.
- `rpfwd`: Počinje da osluškuje na navedenom portu na ciljnom računaru i prosleđuje saobraćaj preko Mythic-a na udaljenu IP adresu i port, omogućavajući udaljeni pristup uslugama u ciljnoj mreži.
- `listpipes`: Prikazuje sve imenovane cevi na lokalnom sistemu, što može biti korisno za lateralno kretanje ili eskalaciju privilegija putem interakcije sa IPC mehanizmima.

За ниже-нивоске WMI примитиве извршавања који се користе испод `jump_wmi` или `wmiexecute`, погледајте [WmiExec](lateral-movement/wmiexec.md). За шире обрасце pivoting-а, погледајте [Tunneling and Port Forwarding](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Разне команде
- `help`: Приказује детаљне информације о одређеним командама или опште информације о свим доступним командама у агенту.
- `clear`: Означава задатке као „очишћене“ да их агенти не би могли преузети. Можете навести `all` да очистите све задатке или `task Num` да очистите одређени задатак.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Poseidon агент](https://github.com/MythicAgents/poseidon)

Poseidon је Golang агент који се компајлира у извршне датотеке за **Linux и macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Напомене о тренутним верзијама и профилима

- Тренутне верзије Poseidon-а циљају Linux и macOS на архитектурама `x86_64` и `arm64`.
- Подржани излазни формати укључују изворне извршне датотеке, као и излазе у облику дељених библиотека, попут `dylib` и `so`.
- Poseidon подржава `http`, `websocket`, `tcp` и `dynamichttp`, а тренутни алати за прављење излажу подешавања за више излазних веза, као што су `egress_order` и прагови преусмеравања у случају отказа.
- Метаподаци о могућностима тренутног Poseidon-а такође наводе скрипте прегледача, интеграцију прегледања датотека/процеса, интерактивно задавање задатака, бележење притисака тастера, снимке екрана, Push C2, SOCKS, rpfwd и P2P, што му омогућава да служи као права Linux/macOS pivot чворна тачка, а не само као једноставна удаљена љуска.
- Опције током изградње, као што су `proxy_bypass` и `garble`, вреди проверити када вам треба или чистије понашање на мрежи или додатно замагљивање Go бинарне датотеке.
- `pty` је једна од најкориснијих новијих команди за практичност при раду на Linux/macOS
  операцијама јер отвара интерактивни PTY и може да изложи порт на Mythic страни
  за потпунију интеракцију са терминалом без прибегавања старијем `sleep 0`
  + заобилазном решењу са SOCKS-ом.
- Актуелна документација за Poseidon посебно је занимљива за tradecraft усмерен на macOS
  : `jxa` извршава JavaScript for Automation у меморији,
  `screencapture` снима радну површину пријављеног корисника, а `clipboard_monitor` прослеђује
  промене у међуспремнику, `execute_library` учитава локални dylib и позива функцију из њега, а `libinject` приморава удаљени процес да учита dylib са диска.
- За послове који дуго трају, имајте на уму да Poseidon извршава постексплоатационе радње
  у goroutine-ама/нитима које сарађују, уместо да се могу насилно прекинути. У
  документацији се такође изричито наводи да тренутно не постоји уграђено
  замагљивање агента, па је tradecraft на нивоу изградње/профила важнији него код комерцијалних импланата са снажним
  замагљивањем.

За tradecraft специфичан за macOS у операцијама које подржава Mythic, злоупотребу JAMF-а или идеје о MDM-у као C2-у, погледајте [Red teaming за macOS](../macos-hardening/macos-red-teaming/README.md).

Када се користи на Linux-у или macOS-у, има неке занимљиве команде:

### <span class="translation-source-anchor" id="common-actions-1"></span>Уобичајене радње

- `cat`: Исписује садржај датотеке
- `cd`: Мења тренутни радни директоријум
- `chmod`: Мења дозволе датотеке
- `config`: Prikaz trenutne konfiguracije i informacija o hostu
- `cp`: Kopiranje datoteke s jedne lokacije na drugu
- `curl`: Izvršavanje jednog veb zahteva uz opcione zaglavlja i metod
- `upload`: Otpremanje datoteke na cilj
- `download`: Preuzimanje datoteke sa ciljnog sistema na lokalni računar
- I još mnogo toga

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Pretraživanje osetljivih informacija

- `triagedirectory`: Pronalaženje zanimljivih datoteka u direktorijumu na hostu, kao što su osetljive datoteke ili akreditivi.
- `getenv`: Preuzimanje svih trenutnih promenljivih okruženja.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Specifične tehnike za macOS

- `jxa`: Izvršavanje JavaScripta za automatizaciju u memoriji putem `OSAScript`, što je
  korisno za nativnu posteksploataciju macOS-a bez ostavljanja zasebnih datoteka
  skripti.
- `clipboard_monitor`: Proverava sadržaj ostave i prijavljuje izmene Mythicu,
  što je zgodno za scenarije krađe akreditiva i tokena koji se oslanjaju na kopiranje i lepljenje.
- `screencapture`: Snimanje radne površine korisnika na macOS-u.
- `execute_library`: Učitavanje dylib biblioteke sa diska i pozivanje određene izvezene funkcije.
- `libinject`: Ubrizgavanje shellcode segmenta koji prisiljava drugi macOS proces da učita dylib biblioteku sa diska.
- `persist_launchd`: Kreiranje postojanosti pomoću LaunchAgent / LaunchDaemon direktno iz agenta.

### <span class="translation-source-anchor" id="move-laterally"></span>Bočno kretanje

- `ssh`: Povezivanje na host putem SSH-a uz korišćenje naznačenih akreditiva i otvaranje PTY-ja bez pokretanja ssh procesa.
- `sshauth`: Povezivanje sa navedenim hostom/hostovima putem SSH-a uz korišćenje naznačenih akreditiva. Možete ga koristiti i za izvršavanje određene komande na udaljenim hostovima putem SSH-a ili za prenos datoteka pomoću SCP-a.
- `link_tcp`: Povezivanje sa drugim agentom preko TCP-a, čime se omogućava direktna komunikacija između agenata.
- `link_webshell`: Povezivanje sa agentom pomoću P2P profila webshell, čime se omogućava udaljeni pristup veb interfejsu agenta.
- `rpfwd`: Pokretanje ili zaustavljanje obrnutog prosleđivanja portova, čime se omogućava udaljeni pristup uslugama na ciljnoj mreži.
- `socks`: Pokretanje ili zaustavljanje SOCKS5 proksija na ciljnoj mreži, čime se omogućava tunelovanje saobraćaja kroz kompromitovani host. Kompatibilno je sa alatima kao što je proxychains.
- `portscan`: Skeniranje hosta/hostova radi pronalaženja otvorenih portova, što je korisno za prepoznavanje potencijalnih ciljeva za bočno kretanje ili dalje napade.

### <span class="translation-source-anchor" id="process-execution-1"></span>Извршавање процеса

- `shell`: Извршава једну команду у љусци преко /bin/sh, омогућавајући директно извршавање команди на циљном систему.
- `run`: Извршава команду са диска са аргументима, омогућавајући извршавање бинарних датотека или скрипти на циљном систему.
- `pty`: Отвара интерактивни PTY, омогућавајући директну интеракцију са љуском на циљном систему.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: надгледано задавање задатака кроз Mythic

[Sage](https://github.com/MythicAgents/sage) је Mythic контејнер за ћаскање, а не имплант нити алат за почетни приступ. Захтева Mythic v4.0.15 или новију верзију и акредитиве добављача модела или крајњу тачку компатибилну са OpenAI API-јем. Акције над циљем такође захтевају активан повратни позив корисног терета. Инсталирајте Sage из директоријума Mythic, направите канал за ћаскање са моделом `Sage` и подесите модел и акредитиве. Почните у режиму само за читање `conversation`; пређите на режим `supervised` тек када будете спремни да одобравате задавање задатака.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

За овлашћену AD операцију вођену циљевима користите овај ток рада:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Проверите да ли је предвиђени повратни позив активан. Повежите BloodHound ако Sage треба да испитује [путеве напада](active-directory-methodology/bloodhound.md); надгледано ћаскање може да ради и без њега. Могућност `collect-graph` прикупља податке директоријума преко повратног позива и уноси их у BloodHound, али аутоматизовано прикупљање захтева подржани профил корисног терета. Документовани профили су Apollo и Merlin; само је Apollo проверен уживо.
2. Подесите канал на `supervised` и користите `/goal <scoped objective>` да бисте задржали циљ током више захтева. За директан задатак прегледајте повратни позив, команду и аргументе на Mythic картици за одобравање. Картица могућности може да одобри више основних Mythic задатака, зато проверите њен обим пре прихватања. Избором „Reject“ прескаче се та радња; избором „Respond“ дају се смернице за нови предлог.
3. Прегледајте `/state` после сваког корака. Sage бележи могућност као остварену само када верификатор може да је повеже са излазом Mythic задатка, датотекама, акредитивима или записима повратног позива, односно са подацима BloodHound-а које је прикупио корисни терет. Ред на чекању не испуњава предуслов касније могућности. Ако одобрени задатак достигне рок чекања без потврђеног излаза, проверите ID Mythic задатка пре него што одобрите поновни покушај; исход је и даље непознат.

Sage открива инсталиране агенте и њихове шеме команди из Mythic-а, уместо да захтева фиксни корисни терет за директне задатке. Проверава предложену команду у односу на учитане команде повратног позива и шему параметара. Аутоматизоване могућности и даље зависе од адаптера специфичних за корисни терет; откривање команде не значи да свака могућност функционише са тим агентом.<sup>[[9]](#references)[[10]](#references)</sup> Измењена шема или веза са регистрованом датотеком зауставља директан задатак ради новог одобравања. Токену канала је такође потребан одговарајући Mythic опсег (`task.write` за задавање задатака, на пример), иначе је тај заштићени алат онемогућен.<sup>[[9]](#references)[[11]](#references)</sup>

Sage-ов слој могућности бира радње на основу уоченог стања система Mythic и BloodHound и бележи ефекте тек након провере. Могућности `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` и `dcsync-account` и даље захтевају одговарајући приступ; оне не замењују предуслове за злоупотребу основног [GPO-а](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) или [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

За радње које користе алате, поставите одобрени бинарни фајл у директоријум за смештање Sage алата `Payload_Type/sage/tools/`. Команда `/tools staged` приказује доступне фајлове. У надгледаном режиму, Sage може да смести недостајући фајл у складиште оперативних фајлова система Mythic помоћу команде `file.write`, без посебне картице за одобрење; тиме се фајл не отпрема у повратни позив нити извршава на циљном систему. За каснији задатак повратног позива потребно је одобрење.<sup>[[9]](#references)[[11]](#references)</sup>

Режим `auto` укида одобравање за сваку појединачну радњу и испробан је само у GOAD лабораторијском окружењу. Циљ канала у режиму `supervised` **не** укида одобрења.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Матрица функционалности агената за Mythic заједницу](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Датотека README за Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Mythic v3.2 — главне новине: интерактивно задавање задатака, Push C2 и динамички прегледач датотека](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Скрипте прегледача — документација за Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Ажурирања за Mythic 3.3->3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Унапређење операција црвеног тима скривеним драгуљима Mythic-а: скриптовање прегледача](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic protections-artifacts: YARA правила за Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Од форка до оквира: шта нас је модификовање Apollo-а научило о инфилтрацији агената](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Sage README](https://github.com/MythicAgents/sage)
- [10] [Sage: вештачка интелигенција за операције претпостављеног пробоја, уграђена у Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Преглед Sage алата и могућности](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
