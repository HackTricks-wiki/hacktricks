# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOS aplikacije – pregledanje, otklanjanje grešaka i fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Statička analiza

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump i nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (ranije jtool2)

Možete [**preuzeti disarm ovde**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Imajte na umu da **`disarm`** može da radi i sa kompresovanim IM4P datotekama (kao što je `kernelcache`) i da izdvoji samo potrebne delove ili čak analizira potrebni deo bez njegovog izdvajanja.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Потписивање кода / ldid

> [!TIP]
> **`Codesign`** je dostupan u **macOS-u** , dok je **`ldid`** dostupan u **iOS-u**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) je koristan alat za pregled **.pkg** datoteka (instalacionih paketa) i proveru njihovog sadržaja pre instaliranja.\
Ovi instalacioni paketi sadrže bash skripte `preinstall` i `postinstall`, koje autori malvera obično zloupotrebljavaju da bi **obezbedili opstanak** **tog** **malvera**.

### hdiutil

Ovaj alat **montira** Apple disk slike (`.dmg`) kako bi mogle da se pregledaju pre pokretanja bilo čega:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Biće montirana u `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Pakovane binarne datoteke

- Proverite da li je entropija visoka
- Proverite nizove znakova (ako gotovo da nema razumljivih nizova, datoteka je pakovana)
- UPX paker za macOS generiše sekciju pod nazivom `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Statička analiza Objective-C koda

### <span class="translation-source-anchor" id="metadata"></span>Metapodaci

> [!CAUTION]
> Imajte na umu da programi napisani u Objective-C-u **zadržavaju** deklaracije svojih klasa **kada se** **kompajliraju** u [Mach-O binarne datoteke](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Takve deklaracije klasa **uključuju** nazive i tipove:

- Definisanih interfejsa
- Metoda interfejsa
- Променљиве инстанце интерфејса
- Дефинисани протоколи

Имајте на уму да ови називи могу бити замагљени како би се отежала анализа бинарне датотеке.

### <span class="translation-source-anchor" id="function-calling"></span>Позивање функција

Када се позове функција у бинарној датотеци која користи Objective-C, компајлирани код уместо те функције позива **`objc_msgSend`**. Он ће позвати коначну функцију:

![Метаподаци — Позивање функција: Када се позове функција у бинарној датотеци која користи Objective-C, компајлирани код уместо те функције позива objc_msgSend. Он ће позвати...](<../../../images/image (305).png>)

Параметри које ова функција очекује су:

- Први параметар (**self**) је „показивач који упућује на **инстанцу класе која треба да прими поруку**“. Једноставније речено, то је објекат над којим се позива метода. Ако је метода класна метода, то ће бити инстанца објекта класе (као целине), док ће код методе инстанце self упућивати на инстанцирану инстанцу класе као објекат.
- Други параметар (**op**) је „селектор методе која обрађује поруку“. Једноставније речено, то је само **назив методе.**
- Преостали параметри су све **вредности које метода захтева** (op).

Погледајте како да **лако добијете ове информације помоћу `lldb` у ARM64** на овој страници:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Аргумент**      | **Регистар**                                                    | **(за) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1. аргумент**  | **rdi**                                                         | **self: објекат над којим се позива метода** |
| **2. аргумент**  | **rsi**                                                         | **op: назив методе**                             |
| **3. аргумент**  | **rdx**                                                         | **1. аргумент методе**                         |
| **4. аргумент**  | **rcx**                                                         | **2. аргумент методе**                         |
| **5. аргумент**  | **r8**                                                          | **3. аргумент методе**                         |
| **6. аргумент**  | **r9**                                                          | **4. аргумент методе**                         |
| **7. и наредни аргумент** | <p><strong>rsp+</strong><br><strong>(на стеку)</strong></p> | **5. и наредни аргумент методе**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Дамповање Objective-C метаподатака

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) је алат за извлачење декларација класа из Objective-C бинарних датотека. На GitHub-у се наводи да је намењен dylib библиотекама, али ради и са извршним датотекама.

```bash
./dynadump dump /path/to/bin
```

У време писања овог текста, ово је **тренутно алат који најбоље ради**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Уобичајени алати

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) је првобитни алат за генерисање декларација класа, категорија и протокола у коду форматираном за Objective-C.

Стар је и више се не одржава, па вероватно неће исправно радити.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) је савремени вишеплатформски алат за дамповање Objective-C класа. У поређењу са постојећим алатима, iCDump може да ради независно од Apple екосистема и нуди Python везе.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Статичка анализа Swift-а

Код Swift бинарних датотека, захваљујући компатибилности са Objective-C-ом, понекад можете да анализирате помоћу алатке [class-dump](https://github.com/nygard/class-dump/), али не увек.

Помоћу командних линија **`jtool -l`** или **`otool -l`** могуће је пронаћи неколико одељака чији називи почињу префиксом **`__swift5`** :

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Више информација о [**информацијама сачуваним у овим одељцима можете пронаћи у овом блог-посту**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Поред тога, **бинарне датотеке Swift-а могу да садрже симболе** (на пример, библиотеке морају да чувају симболе да би њихове функције могле да се позивају). **Симболи обично садрже информације о називу функције** и атрибутима на ружан начин, па су веома корисни; постоје и „**деманглери“** који могу да открију изворни назив:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Динамичка анализа

> [!WARNING]
> **Немојте подразумевано искључивати SIP као корак у отклањању грешака.** Развојне верзије са ентитлментом `com.apple.security.get-task-allow` могу да се отклањају уз укључен SIP. Проверите циљ помоћу команде `codesign -d --entitlements :- /path/to/binary` пре него што покренете LLDB. Сам ентитлмент за отклањање грешака не омогућава приступ циљевима заштићеним SIP-ом.<sup>[[15]](#references)</sup>
>
> Дистрибуирана апликација са ојачаним окружењем за извршавање обично нема ентитлмент `get-task-allow` и спречава прикачињање дебагера. Ако је могуће, користите развојну верзију за отклањање грешака коју је обезбедио програмер; поновно потписивање привремене копије може да промени понашање које испитујете. Ако је за приступ заштићеном циљу неопходно искључити SIP, користите наменски тестни рачунар или виртуелну машину, а не рачунар од ког зависите.<sup>[[16]](#references)</sup>
>
> Раније смернице за заштићени циљ у изолованом тестном окружењу наводиле су следеће алтернативе:
>
> Имајте на уму да је за отклањање грешака у бинарним датотекама потребно искључити SIP (`csrutil disable` или `csrutil enable --without debug`) или копирати бинарне датотеке у привремену фасциклу и уклонити потпис помоћу `codesign --remove-signature <binary-path>` или омогућити отклањање грешака у бинарној датотеци (можете да користите [ову скрипту](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Ово није општи захтев за SIP: предност дајте верзији за отклањање грешака и имајте на уму да копирање или промена потписа могу изменити понашање које испитујете.

> [!WARNING]
> Имајте на уму да за **инструментацију системских бинарних датотека** (као што је `cloudconfigurationd`) на macOS-у **SIP мора бити искључен** (само уклањање потписа није довољно).

### <span class="translation-source-anchor" id="apis"></span>API-ји

macOS пружа неке занимљиве API-је који дају информације о процесима:

- `proc_info`: Ово је главни интерфејс који пружа мноштво информација о сваком процесу. Морате имати права root корисника да бисте добили информације о другим процесима, али вам нису потребни посебни ентитлменти нити mach портови.
- `libsysmon.dylib`: Пружа информације о процесима преко XPC функција, али позиваоци морају да имају ентитлмент `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot и microstackshots

**Прављење stackshot-а** је техника за снимање стања процеса, укључујући стекове позива свих нити које су у току. Ово је нарочито корисно за отклањање грешака, анализу перформанси и разумевање понашања система у одређеном тренутку. На iOS-у и macOS-у stackshot се може направити помоћу различитих алатки и метода, као што су алатке **`sample`** и **`spindump`**.

### <span class="translation-source-anchor" id="sysdiagnose"></span>Dijagnostika sistema

Овај алат (`/usr/bini/ysdiagnose`) у основи прикупља много информација са вашег рачунара извршавајући десетине различитих команди, као што су `ps`, `zprint`...

Мора да се покрене као **root** , а демон `/usr/libexec/sysdiagnosed` има веома занимљива права приступа, као што су `com.apple.system-task-ports` и `get-task-allow`.

Његов plist се налази у `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, где су декларисана 3 MachService-а:

- `com.apple.sysdiagnose.CacheDelete`: Брише старе архиве у /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Специјални порт 23 (језгро)
- `com.apple.sysdiagnose.service.xpc`: Кориснички интерфејс преко класе `Libsysdiagnose` Obj-C. Могу се проследити три аргумента у речнику (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Јединствени записи евиденције

macOS генерише опширне записе евиденције који су корисни при анализи понашања апликације.

Нека поља у записима евиденције садрже ознаку `<private>` која скрива информације које могу да идентификују корисника или уређај. У старијим упутствима се понекад описује инсталирање сертификата ради откривања ових поља; актуелна упутства за отклањање грешака уместо тога користе профил конфигурације са изричито ограниченим опсегом и опцијом `Enable-Private-Data` или подешавање `OSLogPreferences` за сваку апликацију, а понашање може да се разликује у зависности од подсистема и издања macOS-а. Старија расправа о сертификатима и профилима сачувана је у референцама. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="hopper"></span>Hoper

#### <span class="translation-source-anchor" id="left-panel"></span>Леви панел

У левом панелу програма Hopper могу да се виде симболи (**Labels**) бинарне датотеке, листа процедура и функција (**Proc**) и ниске (**Str**). То нису све ниске, већ само оне дефинисане у неколико делова Mac-O датотеке (као што су _cstring или_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Средишњи панел

У средишњем панелу можете да видите **растављени код**. Можете да га прикажете као **сирови** растављени код, као **граф**, као **декомпиловани код** или као **бинарни код** , кликом на одговарајућу икону:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Кликом десним тастером миша на кодни објекат можете да видите **референце ка том објекту и од њега** , или чак да промените његово име (ово не функционише у декомпилованом псеудокоду):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Осим тога, у **доњем делу средишњег панела можете да уносите Python команде**.

#### <span class="translation-source-anchor" id="right-panel"></span>Десни панел

У десном панелу можете да видите корисне информације као што су **историја навигације** (па можете да видите како сте стигли до тренутног приказа), **граф позива**, који приказује све **функције које позивају ову функцију** и све функције које **ова функција позива**, као и информације о **локалним променљивама** .

### dtrace

Омогућава корисницима приступ апликацијама на изузетно **ниском нивоу** и пружа начин да **прате** **програме** , па чак и да мењају ток њиховог извршавања. Dtrace користи **сонде** које су **постављене широм језгра** , на местима као што су почетак и крај системских позива.

DTrace користи функцију **`dtrace_probe_create`** за креирање сонде за сваки системски позив. Ове сонде могу да се активирају на **улазној и излазној тачки сваког системског позива**. Интеракција са DTrace-ом одвија се преко датотеке /dev/dtrace, која је доступна само кориснику root.<sup>[[1]](#references)</sup>

> [!TIP]
> Да бисте омогућили Dtrace без потпуног искључивања SIP заштите, можете у режиму за опоравак да извршите: `csrutil enable --without dtrace`
>
> Такође можете да користите **`dtrace`** или **`dtruss`** над бинарним датотекама које сте **сами компајлирали**.

Доступне сонде за dtrace можете добити помоћу:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Назив сонде састоји се од четири дела: добављача, модула, функције и назива (`fbt:mach_kernel:ptrace:entry`). Ако не наведете неки део назива, Dtrace ће тај део третирати као џокер.

Да бисмо подесили DTrace тако да активира сонде и одредили које радње треба да изврши када се оне активирају, морамо да користимо језик D.

Детаљније објашњење и додатне примере можете пронаћи у [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Primeri

Покрените `man -k dtrace` да бисте приказали **доступне DTrace скрипте**. Пример: `sudo dtruss -n binary`

- Уграђена линија

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- скрипта

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

То је алатка за праћење у језгру. Документоване шифре можете пронаћи у датотеци **`/usr/share/misc/trace.codes`**.

Алати као што су `latency`, `sc_usage`, `fs_usage` и `trace` интерно га користе.

За рад са `kdebug` користи се `sysctl` у именском простору `kern.kdebug`, а MIB-ови које треба користити налазе се у `sys/sysctl.h`; функције су имплементиране у `bsd/kern/kdebug.c`.

За интеракцију са kdebug-ом помоћу прилагођеног клијента обично се предузимају следећи кораци:

- Уклоните постојећа подешавања помоћу KERN_KDSETREMOVE
- Подесите праћење помоћу KERN_KDSETBUF и KERN_KDSETUP
- Користите KERN_KDGETBUF да бисте добили број уноса у баферу
- Уклоните сопственог клијента из праћења помоћу KERN_KDPINDEX
- Omogućite praćenje pomoću KERN_KDENABLE
- Pročitajte bafer pozivom KERN_KDREADTR
- Da biste povezali svaku nit sa njenim procesom, pozovite KERN_KDTHRMAP.

Да бисте добили ове информације, можете да користите Apple алатку **`trace`** или прилагођену алатку [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Imajte na umu da je Kdebug dostupan samo jednom korisniku u datom trenutku.** Zato istovremeno može da radi samo jedan alat koji koristi k-debug.

### ktrace

API-ji `ktrace_*` potiču iz biblioteke `libktrace.dylib`, koja obavija funkcije biblioteke `Kdebug`. Klijent zato može samo da pozove `ktrace_session_create` i `ktrace_events_[single/class]` da bi podesio povratne pozive za određene kodove, a zatim da pokrene sesiju pomoću `ktrace_start`.

Ovaj alat možete da koristite i kada je **SIP aktiviran**

Kao klijentski program možete da koristite uslužni program `ktrace`:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Ili `tailspin`.

### kperf

Koristi se za profilisanje na nivou jezgra i napravljen je pomoću `Kdebug` poziva.

U osnovi, proverava se globalna promenljiva `kernel_debug_active` i, ako je postavljena, poziva se `kperf_kdebug_handler` sa kodom `Kdebug` i adresom okvira jezgra koji poziva. Ako se kod `Kdebug` poklapa sa jednim od izabranih, preuzimaju se „radnje“ konfigurisane kao bitmapa (dostupne opcije potražite u `osfmk/kperf/action.h`).

Kperf ima i sysctl MIB tabelu: (kao root) `sysctl kperf`. Ovi kodovi se nalaze u `osfmk/kperf/kperfbsd.c`.

Pored toga, deo funkcionalnosti Kperf-a nalazi se u `kpc`, koji pruža informacije o brojačima performansi računara.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) je veoma koristan alat za proveru radnji povezanih sa procesima koje neki proces obavlja (na primer, za praćenje procesa koje taj proces pokreće).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) je alat koji prikazuje odnose između procesa.\
Potrebno je da nadgledate svoj Mac pomoću naredbe kao što je **`sudo eslogger fork exec rename create > cap.json`** (terminal koji je pokreće mora imati FDA). Zatim možete da učitate JSON u ovaj alat da biste videli sve odnose:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) nadgleda događaje nad datotekama, kao što su kreiranje, izmena i brisanje.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) је GUI алат са изгледом и начином рада који корисници оперативног система Windows можда познају из Microsoft Sysinternals алата _Procmon_. Овај алат омогућава покретање и заустављање бележења различитих типова догађаја, филтрирање тих догађаја по категоријама као што су датотеке, процеси, мрежа итд. и чување забележених догађаја у JSON формату.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) је део Xcode-ових алата за програмере — користи се за праћење перформанси апликација, откривање цурења меморије и праћење активности система датотека.

![Crescendo - Apple Instruments: Apple Instruments је део Xcode-ових алата за програмере — користи се за праћење перформанси апликација, откривање цурења меморије и праћење активности система датотека](<../../../images/image (1138).png>)

### fs_usage

Омогућава праћење радњи које обављају процеси:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) је користан за преглед **библиотека** које користи бинарни фајл, **датотека** које користи и **мрежних** веза.\
Такође проверава бинарне процесе помоћу алата **virustotal** и приказује информације о бинарном фајлу.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

У [**овом чланку на блогу**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) можете наћи пример како да **отклоните грешке у покренутом демону** који је користио **`PT_DENY_ATTACH`** да би спречио отклањање грешака чак и када је SIP био онемогућен.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` је захтев за `ptrace(2)` специфичан за Darwin, са вредношћу **31** (`0x1f`); остали аргументи се занемарују. Процес га може позвати директно, без форкања, да би одбио касније праћење од стране родитељског процеса.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Стање XNU-а и редослед позива

Резултат зависи од тога који захтев `ptrace` први стигне до XNU-а:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB се први прикачи:** `debugserver` користи `PT_ATTACHEXC`; XNU га претвара у `PT_ATTACH`, спроводи проверу овлашћења `KAUTH_PROCESS_CANTRACE` и поставља `P_LTRACED` на циљном процесу. Накнадни `PT_DENY_ATTACH` уочава ту заставицу и прекида циљни процес са `W_EXITCODE(ENOTSUP, 0)`, што LLDB обично приказује као статус **45** (`0x2d`).
- **Циљни процес први одбија:** XNU поставља `P_LNOATTACH`. Касније прикачивање одбија се током провере овлашћења за праћење процеса; путања обраде грешке при прикачивању уочава `P_LNOATTACH` и шаље `SIGSEGV` процесу који покушава да се прикачи, што се у LLDB-у може приказати као губитак везе са процесом `debugserver`.

Да бисте разликовали ове путање, укључите евидентирање у `debugserver` пре покретања или прикачивања и прегледајте његове захтеве `ptrace`:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Статичка идентификација и заобилажење на ARM64 архитектури

За неометан ARM64 Mach-O пронађите увезени stub `_ptrace` и прегледајте места позива. Први целобројни аргумент прослеђује се у `w0`, тако да овај низ директно открива захтев за спречавање отклањања грешака. Одсуство увоза није коначан доказ, јер код може динамички да разреши `ptrace`. Uvezeni `_sysctl` može ukazivati i na provere protiv debagovanja, mada se i on može dinamički razrešavati.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

U prikazanom uzorku, izmena neposredne vrednosti sa `0x1f` na `0x0` menja zahtev u `PT_TRACE_ME` i omogućava programu da nastavi rad pod LLDB-om. Ovo je **zaobilazno rešenje specifično za uzorak**, a ne opšti no-op: pre nego što odlučite da li ćete promeniti zahtev, preskočiti poziv ili prinudno vratiti uspešan rezultat, pregledajte provere povratne vrednosti i tok kontrole u pozivaocu.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** je **de fakto alat** za **otklanjanje grešaka** u **macOS** binarnim datotekama.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Možete podesiti Intel format tako što ćete napraviti datoteku **`.lldbinit`** u svojoj matičnoj fascikli sa sledećim redom:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> U okviru lldb-a, izvezite proces komandom `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Команда (lldb)</strong></td><td><strong>Опис</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Покреће извршавање, које ће трајати док се не достигне тачка прекида или се процес не заврши.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Покреће извршавање и зауставља га на улазној тачки.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Наставља извршавање процеса који се отклања.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Извршава следећу инструкцију. Ова команда прескаче позиве функција.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Извршава следећу инструкцију. За разлику од команде <code>nexti</code>, ова команда улази у позиве функција.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Извршава преостале инструкције у тренутној функцији (оквиру), враћа се и зауставља.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Паузира извршавање. Ако је процес покренут (<code>r</code>) или настављен (<code>c</code>), зауставља га на месту на ком се тренутно извршава.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Свака функција под називом main</p>
<p><code>b &lt;binname&gt;`main</code> # Главна функција бинарне датотеке</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Главна функција наведене бинарне датотеке</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Било која метода NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Поставља тачку прекида у свим функцијама те библиотеке</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Списак тачака прекида</p>
<p><code>br e/dis &lt;num&gt;</code> # Омогућава/онемогућава тачку прекида</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Приказује помоћ за команду тачке прекида</p>
<p><code>help memory write</code> # Приказује помоћ за уписивање у меморију</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Приказује меморију као ниску завршену нултим знаком.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Приказује меморију као асемблерску инструкцију.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Приказује меморију као бајт.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Ово исписује објекат на који упућује параметар.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Већина Apple Objective-C API-ја или метода враћа објекте, па их зато треба приказивати помоћу команде „print object“ (<code>po</code>) Ако <code>po</code> не даје смислен излаз, употребите <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Упишите AAAA на тој адреси<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Упишите AAAA на адреси
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Дизасемблирајте тренутну функцију</p>
<p><code>dis -n &lt;funcname&gt;</code> # Дизасемблирајте функцију</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Дизасемблирајте функцију функцију<br>
<code>dis -c 6</code> # Дизасемблирајте шест линија<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Дизасемблирајте од једне адресе до друге<br>
<code>dis -p -c 4</code> # Почните дизасемблирање на тренутној адреси</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Испитајте низ од три компоненте у регистру <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Испишите мапу меморије тренутног процеса.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Добијте адресу сваког симбола из CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Pri pozivu funkcije **`objc_sendMsg`** , registar **rsi** sadrži **naziv metode** kao nisku završenu nulom („C“). Da biste ispisali naziv pomoću lldb-a, uradite sledeće:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Protivdinamička analiza

#### <span class="translation-source-anchor" id="vm-detection"></span>Otkrivanje virtuelne mašine

- Komanda **`sysctl hw.model`** obično vraća identifikator modela Mac računara na fizičkom hardveru, a u virtuelnoj mašini može vratiti drugačiju vrednost.<sup>[[3]](#references)</sup>
- Menjanjem vrednosti **`hw.logicalcpu`** i **`hw.physicalcpu`** , neki malveri pokušavaju da otkriju da li je sistem virtuelna mašina.<sup>[[4]](#references)</sup>
- Program za učitavanje može, pre raspakivanja sledeće faze, pomoću `sysctl` da proveri vrednosti `kern.hv_vmm_present` i `machdep.cpu.brand_string` kako bi utvrdio da li se izvršava u virtuelnoj mašini. Ove provere dopunjuju, ali ne zamenjuju, proveru priključenog debagera opisanu u nastavku.<sup>[[20]](#references)</sup>
- Neki malвери могу и да **открију** да је систем заснован на **VMware-у** на основу MAC адресе (00:50:56).
- Такође је могуће утврдити **да ли се процес дебагује** помоћу једноставног кода као што је:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Такође може да позове системски позив `ptrace` са заставицом `PT_DENY_ATTACH`. То спречава дебагер да се повеже и прати процес. Погледајте [одељак PT_DENY_ATTACH](#page-title) за понашање XNU-а које зависи од редоследа, евидентирање у `debugserver`-у и поступак закрпљивања за ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Такође може да позове системски позив **`ptrace`** са заставицом **`PT_DENY_ATTACH`** . Погледајте [одељак PT_DENY_ATTACH](#page-title) за понашање XNU-а које зависи од редоследа, евидентирање у `debugserver`-у и поступак закрпљивања за ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Можете проверити да ли су функције **`sysctl`** или **`ptrace`** **увезене** (али малвер их може увозити динамички).
  - Као што је наведено у овом тексту, „[Превазилажење техника против дебаговања: варијанте macOS-а ptrace](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)“ :<sup>[[7]](#references)</sup>\
    „_Порука Process # exited with **status = 45 (0x0000002d)** обично је јасан знак да циљ дебаговања користи **PT_DENY_ATTACH**_“
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Предаја процеса помоћу `fork()`

Процес може да избегне дебагер који остаје прикључен на оригинални PID тако што ће убрзо након покретања позвати `fork()`, окончати родитељски процес (`fork()` враћа позитиван PID детета) и наставити заштићену логику само у детету (`fork()` враћа `0`). Разрешавање функције `fork` помоћу `dlsym(RTLD_DEFAULT, "fork")` уклања и директно место позива `_fork`, али то је само препрека за анализу: ниска са именом симбола и ток података за динамичко разрешавање и даље су видљиви у Mach-O бинарној датотеци.<sup>[[13]](#references)[[14]](#references)</sup>

На arm64, откријте овај образац праћењем тока података, а не фиксних адреса: прва два аргумента функције `dlsym` прослеђују се у `x0` и `x1`, `RTLD_DEFAULT` може се појавити као `-2` (на пример, `movn x0, #1`), а пар `adrp`/`add` обично конструише адресу стринга `"fork"`. После позива `bl` ка изрезу функције `dlsym`, пратите показивач који је враћен у `x0` кроз проверу на null и његово складиштење до каснијег индиректног позива `blr`. Затим пратите резултат функције `fork()` у `w0`: нула води до наставка у детету, док позитивне вредности и вредност `-1` воде до путање родитеља/грешке.<sup>[[13]](#references)[[14]](#references)</sup>

Статичка заобилазна измена је да се потисне индиректни позив и примора постојећа провера резултата да одабере путању детета. На пример, ако је компајлер генерисао доњи низ инструкција, замените позив `blr` и упис резултата инструкцијом `nop`, обезбедите синтетички резултат нула и задржите логику поређења/гранања. Апликација затим наставља рад под оригиналним PID-ом, без креирања детета; регистре инструкција и одредишта гранања треба прилагодити анализираној верзији.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Исписи језгра

Исписи језгра се креирају ако:

- sysctl `kern.coredump` има вредност 1 (подразумевано)
- Процес није био suid/sgid или је `kern.sugid_coredump` подешен на 1 (подразумевано је 0)
- Ограничење `AS_CORE` дозвољава ову операцију. Креирање исписа језгра може се спречити позивом `ulimit -c 0`, а поново омогућити помоћу `ulimit -c unlimited`.

У тим случајевима, испис језгра се генерише у складу са sysctl поставком `kern.corefile` и обично се чува у `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Фазинг

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **анализира процесе који су се срушили и чува извештај о паду на диску**. Извештај о паду садржи информације које могу **помоћи програмеру да утврди** узрок пада.\
За апликације и друге процесе **који раде у launchd контексту корисника**, ReportCrash ради као LaunchAgent и чува извештаје о паду у директоријуму `~/Library/Logs/DiagnosticReports/` корисника.\
За демоне, друге процесе **који раде у системском launchd контексту** и друге привилеговане процесе, ReportCrash ради као LaunchDaemon и чува извештаје о паду у системском директоријуму `/Library/Logs/DiagnosticReports`

Ако сте забринути да се извештаји о паду **шаљу компанији Apple** , можете да их онемогућите. У супротном, извештаји о паду могу бити корисни за **откривање узрока пада сервера**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Спавање

Током фазинга на macOS-у спречите Mac да пређе у режим спавања:

- systemsetup -setsleep Nikada
- pmset, Системске поставке
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Прекид SSH везе

Ако тестирате фази методом fuzzing-а преко SSH везе, важно је да се уверите да се сесија неће прекинути. Зато измените датотеку sshd_config овако:

- TCPKeepAlive Да
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Интерни обрађивачи

**Погледајте следећу страницу** да бисте сазнали како да пронађете апликацију која је одговорна за **обраду наведене шеме или протокола:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Набрајање мрежних процеса

Ово је корисно за проналажење процеса који управљају мрежним подацима:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Или користите `netstat` или `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Фазно тестирање Mach IPC-а

Mach сервиси које излажу привилеговани демони корисне су мете за fuzzing када непривилеговани клијент или клијент у sandbox-у може да добије право слања. Почните од launchd уноса `MachServices` за тај демон и користите [ток рада за анализу MIG-а](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) да бисте повезали ID-ове порука са обрађивачима. Пре измене бајтова, поставите тачку прекида на серверску рутину MIG-а док уобичајени клијент користи сервис и сачувајте важеће захтеве као почетне уносе. Задржите обавезна поља заглавља, величине порука и распоред дескриптора како би измене стигле до обрађивача, уместо да одмах буду одбијене при диспечирању.<sup>[[17]](#references)</sup>

Многи обрађивачи зависе од претходних позива. Нека тестни оквир иницијализује стање сервиса, а затим нека сваку fuzz улазну вредност обрађује као низ **операција и аргумената**: шаљите захтеве за подешавање (као што су отварање или креирање), задржите враћене идентификаторе и користите их у каснијим захтевима. Тако повратне информације о покривености могу да истражују прелазе стања, уместо да стално наилазе на проверу неиницијализованог објекта.<sup>[[17]](#references)</sup>

За затворени циљ, тестни оквир унутар процеса који позива рутину за диспечирање MIG-а може се инструментирати помоћу алата Jackalope/TinyInst. [Тестни оквир CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) представља конкретну имплементацију, а не готов тестни оквир за друге сервисе.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Проверите свако рушење кроз стварну IPC путању.** Тестни оквир који директно позива диспечер заобилази проверу Mach порука у језгру и може да доведе до лажно позитивних резултата, нарочито када користи неважећу меморију ван процеса (OOL) или дескрипторе портова. У тестном оквиру доделите важећу резервну меморију за OOL, затим поново пустите редуковани тестни случај преко `mach_msg` од клијента са оригиналним приступом сервису и проверите да ли се демон и даље руши.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Фазери

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Ради са алатима командне линије

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

„**једноставно ради**“ са многим macOS графичким алатима. Неке апликације имају додатне захтеве, као што су јединствени називи датотека, одређена екстензија или читање датотека из свог контејнера у заштићеном окружењу (`~/Library/Containers/com.apple.Safari/Data`).

Неки примери:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Више информација о fuzzing-у за macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Одговор на инциденте у OS X-у: скриптовање и анализа](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Џереми Браун — Лето fuzzing-а: macOS — AppSec Village на DEF CON-у 29](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Умеће стварања злонамерног софтвера за Mac, том I: анализа](https://taomm.org/)
- [4] [No Starch Press — Умеће стварања злонамерног софтвера за Mac: водич за анализу злонамерног софтвера](https://nostarch.com/art-mac-malware)
- [5] [knight.sc — информације сачуване у овом одељку блог објаве](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc — отклањање грешака у Apple бинарним датотекама које користе Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com — заобилажење техника против отклањања грешака: варијанте macOS ptrace-а](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple Developer Forums — структурирани Xcode дневници и `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User — приказивање приватних података у обједињеном дневнику macOS-а](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Дефиниције захтева за Apple XNU `ptrace.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Имплементација Apple XNU `ptrace` у датотеци `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society — интерни механизми ptrace-а: како спречава припајање отклањача грешака](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples — примери коришћења fork-а](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society — техника спречавања отклањања грешака помоћу dlsym-а и fork-а](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple — право за алат за отклањање грешака](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple Developer Forums — отклањање грешака у ојачаној апликацији треће стране](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero — пробијање звучне баријере, I део: fuzzing CoreAudio-а помоћу Mach порука](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero — CoreAudioFuzz тестни програм](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero – fuzzer Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist – Nova verzija kradljivca za macOS, MacSync, cilja na entuzijaste kriptovaluta i programere](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
