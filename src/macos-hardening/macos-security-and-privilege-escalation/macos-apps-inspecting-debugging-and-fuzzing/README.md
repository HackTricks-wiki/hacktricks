# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>macOS-toepassings – inspeksie, ontfouting en fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Statiese analise

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool en objdump en nm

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

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (voorheen jtool2)

Jy kan [**disarm hier aflaai**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Let daarop dat **`disarm`** ook met saamgepersde IM4P-lêers (soos `kernelcache`) kan werk en slegs die vereiste dele kan onttrek, of selfs die vereiste deel kan ontleed sonder om dit te onttrek.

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


### <span class="translation-source-anchor" id="codesign--ldid"></span>Kodesignering / ldid

> [!TIP]
> **`Codesign`** is beskikbaar in **macOS** , terwyl **`ldid`** in **iOS** beskikbaar is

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

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) is ’n nuttige hulpmiddel om **.pkg** -lêers (installeerders) te inspekteer en te sien wat daarin is voordat jy dit installeer.\
Hierdie installeerders bevat `preinstall`- en `postinstall`-bash-skripte wat wanware-outeurs gewoonlik misbruik om **die** **wanware** **te laat voortbestaan**.

### hdiutil

Hierdie hulpmiddel **monteer** Apple-skyfbeeldlêers (`.dmg`) sodat hulle ondersoek kan word voordat enigiets uitgevoer word:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Dit sal in `/Volumes` gemonteer word

### <span class="translation-source-anchor" id="packed-binaries"></span>Verpakte binaries

- Kyk vir hoë entropie
- Gaan die stringe na (as daar byna geen verstaanbare stringe is nie, is dit verpak)
- Die UPX-pakker vir macOS genereer ’n afdeling genaamd `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Statiese Objective-C-analise

### Metadata

> [!CAUTION]
> Let daarop dat programme wat in Objective-C geskryf is, hul klasverklarings **behou** **wanneer** hulle in [Mach-O-binaries](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md) **saamgestel** word. Sulke klasverklarings **sluit** die naam en tipe van die volgende in:

- Die gedefinieerde koppelvlakke
- Die koppelvlakmetodes
- Die koppelvlakinstansieveranderlikes
- Die gedefinieerde protokolle

Let daarop dat hierdie name verbloem kan word om die omgekeerde ontleding van die binêre lêer moeiliker te maak.

### <span class="translation-source-anchor" id="function-calling"></span>Funksie-aanroepe

Wanneer ’n funksie in ’n binêre lêer wat Objective-C gebruik, aangeroep word, sal die gecompileerde kode eerder **`objc_msgSend`** aanroep as daardie funksie. Dit sal dan die finale funksie aanroep:

![Metadata - Funksie-aanroepe: Wanneer ’n funksie in ’n binêre lêer wat Objective-C gebruik, aangeroep word, sal die gecompileerde kode eerder objc msgSend aanroep as daardie funksie. Dit sal dan ...](<../../../images/image (305).png>)

Die parameters wat hierdie funksie verwag, is:

- Die eerste parameter (**self**) is “’n wyser wat verwys na die **instansie van die klas wat die boodskap moet ontvang**”. Of eenvoudiger gestel: dit is die objek waarop die metode aangeroep word. As die metode ’n klasklasmetode is, sal dit ’n instansie van die klasobjek (as geheel) wees, terwyl self vir ’n instansiemetode na ’n geïnstansieerde instansie van die klas as ’n objek sal verwys.
- Die tweede parameter (**op**) is “die selektor van die metode wat die boodskap hanteer”. Eenvoudiger gestel, dit is bloot die **naam van die metode.**
- Die oorblywende parameters is enige **waardes wat die metode vereis** (op).

Sien hoe om hierdie inligting maklik met **`lldb` in ARM64 te kry** op hierdie bladsy:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argument**      | **Register**                                                    | **(vir) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1ste argument**  | **rdi**                                                         | **self: objek waarop die metode aangeroep word** |
| **2de argument**  | **rsi**                                                         | **op: naam van die metode**                             |
| **3de argument**  | **rdx**                                                         | **1ste argument vir die metode**                         |
| **4de argument**  | **rcx**                                                         | **2de argument vir die metode**                         |
| **5de argument**  | **r8**                                                          | **3de argument vir die metode**                         |
| **6de argument**  | **r9**                                                          | **4de argument vir die metode**                         |
| **7de+ argument** | <p><strong>rsp+</strong><br><strong>(op die stapel)</strong></p> | **5de+ argument vir die metode**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Stort Objective-C-metadata

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) is ’n hulpmiddel om Objective-C-binêre lêers se klasse te onttrek. Die GitHub-bewaarplek spesifiseer dylibs, maar dit werk ook met uitvoerbare lêers.

```bash
./dynadump dump /path/to/bin
```

Ten tyde van die skryf hiervan is dit **tans die een wat die beste werk**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Gewone hulpmiddels

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) is die oorspronklike hulpmiddel om verklarings vir klasse, kategorieë en protokolle in Objective-C-geformateerde kode te genereer.

Dit is oud en word nie onderhou nie, so dit sal waarskynlik nie behoorlik werk nie.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) is ’n moderne, kruisplatform Objective-C-klasstortingshulpmiddel. In vergelyking met bestaande hulpmiddels kan iCDump onafhanklik van die Apple-ekosisteem loop en bied dit Python-bindings.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Statiese Swift-ontleding

Met Swift-binêre lêers kan jy, aangesien daar Objective-C-versoenbaarheid is, soms verklarings met [class-dump](https://github.com/nygard/class-dump/) onttrek, maar nie altyd nie.

Met die **`jtool -l`** - of **`otool -l`** -opdragreëls is dit moontlik om verskeie afdelings te vind wat met die **`__swift5`** -voorvoegsel begin:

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

Jy kan verdere inligting oor die [**inligting wat in hierdie afdelings gestoor word, in hierdie blogplasing vind**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Boonop kan **Swift-binêre lêers simbole bevat** (biblioteke moet byvoorbeeld simbole stoor sodat hul funksies aangeroep kan word). Die **simbole bevat gewoonlik inligting oor die funksienaam** en eienskappe op ’n lelike manier, daarom is hulle baie nuttig; daar is ook “**demanglers”** wat die oorspronklike naam kan terugkry:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Dinamiese ontleding

> [!WARNING]
> **Moenie SIP as ’n standaardstap vir ontfouting deaktiveer nie.** Ontwikkelingsbouwe met `com.apple.security.get-task-allow` kan met SIP geaktiveer ontfout word. Gaan die teiken na met `codesign -d --entitlements :- /path/to/binary` voordat jy LLDB probeer. ’n Ontfoutingsreg alleen verleen nie toegang tot SIP-beskermde teikens nie.<sup>[[15]](#references)</sup>
>
> ’n Verspreide toepassing met die geharde looptydomgewing laat gewoonlik `get-task-allow` weg en blokkeer aanhegting. Gebruik indien moontlik ’n ontfoutingsbou wat deur die ontwikkelaar verskaf is; die herondertekening van ’n weggooibare kopie kan die gedrag wat getoets word, verander. As ’n beskermde teiken vereis dat SIP gedeaktiveer word, gebruik ’n toegewyde toetsmasjien of VM eerder as ’n masjien waarop jy staatmaak.<sup>[[16]](#references)</sup>
>
> Vroeëre riglyne vir ’n beskermde teiken in ’n geïsoleerde toetsomgewing het hierdie alternatiewe gelys:
>
> Let daarop dat SIP gedeaktiveer moet word om binêre lêers te ontfout (`csrutil disable` of `csrutil enable --without debug`), of dat jy die binêre lêers na ’n tydelike vouer moet kopieer en die handtekening moet verwyder met `codesign --remove-signature <binary-path>` of ontfouting van die binêre lêer moet toelaat (jy kan [hierdie skrip](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b) gebruik)
>
> Dit is nie ’n algemene SIP-vereiste nie: verkies ’n ontfoutingsbou, en let daarop dat die kopiëring of verandering van ’n handtekening die gedrag wat getoets word, kan verander.

> [!WARNING]
> Let daarop dat **instrumentering van stelselbinêre lêers** (soos `cloudconfigurationd`) op macOS vereis dat **SIP gedeaktiveer word** (die verwydering van die handtekening alleen sal nie werk nie).

### API’s

macOS stel ’n paar interessante API’s beskikbaar wat inligting oor prosesse verskaf:

- `proc_info`: Dit is die belangrikste een en verskaf baie inligting oor elke proses. Jy moet worteltoegang hê om inligting oor ander prosesse te kry, maar jy het nie spesiale regte of mach-poorte nodig nie.
- `libsysmon.dylib`: Stel prosesinligting deur middel van XPC-funksies beskikbaar, maar oproepers benodig die `com.apple.sysmond.client`-reg.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot en microstackshots

**Stackshot-opname** is ’n tegniek waarmee die toestand van prosesse vasgelê word, insluitend die oproepstapels van alle lopende drade. Dit is veral nuttig vir ontfouting, prestasie-ontleding en om die stelsel se gedrag op ’n bepaalde tydstip te verstaan. Op iOS en macOS kan stackshot-opnames met verskeie nutsmiddels en metodes uitgevoer word, soos die **`sample`** - en **`spindump`**-nutsmiddels.

### Sysdiagnose

Hierdie hulpmiddel (`/usr/bini/ysdiagnose`) versamel basies baie inligting van jou rekenaar deur tientalle verskillende opdragte uit te voer, soos `ps`, `zprint`...

Dit moet as **root** uitgevoer word, en die daemon `/usr/libexec/sysdiagnosed` het baie interessante toestemmings, soos `com.apple.system-task-ports` en `get-task-allow`.

Die plist is geleë in `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, wat 3 MachServices verklaar:

- `com.apple.sysdiagnose.CacheDelete`: Skrap ou argiewe in /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Spesiale poort 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: Gebruikersmodus-koppelvlak via die Obj-C-klas `Libsysdiagnose`. Drie argumente in ’n dict kan deurgegee word (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Eenvormige logs

macOS genereer uitgebreide logs wat nuttig is wanneer ’n toepassing se gedrag ontleed word.

Sommige logvelde bevat die merker `<private>` om inligting wat die gebruiker of toestel kan identifiseer, te verberg. Ouer instruksies beskryf soms hoe om ’n sertifikaat te installeer om hierdie velde te onthul; huidige ontfoutingsriglyne gebruik eerder ’n uitdruklik afgebakende konfigurasieprofiel met `Enable-Private-Data`, of `OSLogPreferences` per toepassing, en gedrag kan per substelsel en macOS-vrystelling verskil. Die bespreking van die ouer sertifikaat/profiel word in die verwysings behou. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Linkerpaneel

In Hopper se linkerpaneel kan jy die binêre lêer se simbole (**Etikette**), die lys van prosedures en funksies (**Proc**) en die stringe (**Str**) sien. Dit is nie al die stringe nie, maar dié wat in verskeie dele van die Mac-O-lêer gedefinieer is (soos _cstring or_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Middelste paneel

In die middelste paneel kan jy die **gedisassembleerde kode** sien. Jy kan dit as ’n **rou** disassembly, as ’n **grafiek**, as **gedekompileer** en as **binêr** sien deur op die onderskeie ikoon te klik:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

As jy regs klik op ’n kodevoorwerp, kan jy **verwysings na/van daardie voorwerp** sien of selfs die naam daarvan verander (dit werk nie in gedekompileerde pseudokode nie):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Boonop kan jy **Python-opdragte onder in die middelste paneel skryf**.

#### <span class="translation-source-anchor" id="right-panel"></span>Regterpaneel

In die regterpaneel kan jy interessante inligting sien, soos die **navigasiegeskiedenis** (sodat jy weet hoe jy by die huidige situasie uitgekom het), die **oproepgrafiek** waarin jy al die **funksies wat hierdie funksie aanroep** en al die funksies wat **deur hierdie funksie aangeroep word**, asook inligting oor **plaaslike veranderlikes** , kan sien.

### dtrace

Dit gee gebruikers toegang tot toepassings op ’n uiters **lae vlak** en bied gebruikers ’n manier om **programme** te **naspoor** en selfs hul uitvoeringsvloei te verander. Dtrace gebruik **probeerpunte** wat **deur die kern versprei geplaas is** en op plekke soos die begin en einde van stelseloproepe voorkom.

DTrace gebruik die funksie **`dtrace_probe_create`** om ’n probeerpunt vir elke stelseloproep te skep. Hierdie probeerpunte kan by die **toetree- en uittreepunt van elke stelseloproep** geaktiveer word. Interaksie met DTrace vind plaas deur /dev/dtrace, wat slegs vir die wortelgebruiker beskikbaar is.<sup>[[1]](#references)</sup>

> [!TIP]
> Om Dtrace te aktiveer sonder om SIP-beskerming heeltemal af te skakel, kan jy in herstelmodus uitvoer: `csrutil enable --without dtrace`
>
> Jy kan ook binaries wat **jy saamgestel het**, met **`dtrace`** of **`dtruss`** naspoor.

Die beskikbare probeerpunte van dtrace kan verkry word met:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Die naam van die probeerpunt bestaan uit vier dele: die verskaffer, module, funksie en naam (`fbt:mach_kernel:ptrace:entry`). As jy nie ’n deel van die naam spesifiseer nie, sal Dtrace daardie deel as ’n jokerteken hanteer.

Om DTrace op te stel sodat probeerpunte geaktiveer word en te spesifiseer watter aksies uitgevoer moet word wanneer hulle afgaan, moet ons die D-taal gebruik.

’n Meer gedetailleerde verduideliking en meer voorbeelde kan gevind word in [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Voorbeelde

Voer `man -k dtrace` uit om die **beskikbare DTrace-skripte** te lys. Voorbeeld: `sudo dtruss -n binary`

- Inlyn

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- skrip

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

Dit is ’n kernnasporingsfasiliteit. Die gedokumenteerde kodes kan gevind word in **`/usr/share/misc/trace.codes`**.

Gereedskap soos `latency`, `sc_usage`, `fs_usage` en `trace` gebruik dit intern.

Om met `kdebug` te koppel, word `sysctl` oor die `kern.kdebug`-naamruimte gebruik; die MIB’s wat gebruik moet word, kan in `sys/sysctl.h` gevind word, met die funksies geïmplementeer in `bsd/kern/kdebug.c`.

Om met ’n pasgemaakte kliënt met kdebug te kommunikeer, is dit gewoonlik die stappe:

- Verwyder bestaande instellings met KERN_KDSETREMOVE
- Stel nasporing in met KERN_KDSETBUF en KERN_KDSETUP
- Gebruik KERN_KDGETBUF om die aantal bufferinskrywings te kry
- Verwyder die eie kliënt uit die nasporing met KERN_KDPINDEX
- Aktiveer nasporing met KERN_KDENABLE
- Lees die buffer deur KERN_KDREADTR aan te roep
- Om elke draad aan sy proses te koppel, roep KERN_KDTHRMAP aan.

Om hierdie inligting te verkry, kan jy die Apple-nutsding **`trace`** of die pasgemaakte nutsding [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html) gebruik.

**Let daarop dat Kdebug slegs vir 1 klant op ’n slag beskikbaar is.** Daarom kan slegs een Kdebug-aangedrewe nutsding op dieselfde tyd uitgevoer word.

### ktrace

Die `ktrace_*`-API's kom van `libktrace.dylib`, wat dié van `Kdebug` omhul. ’n Kliënt kan dan eenvoudig `ktrace_session_create` en `ktrace_events_[single/class]` aanroep om terugroepe vir spesifieke kodes in te stel, en dit dan met `ktrace_start` begin.

Jy kan hierdie een selfs met **SIP geaktiveer** gebruik.

Jy kan die nutsding `ktrace` as kliënt gebruik:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Of `tailspin`.

### kperf

Dit word gebruik om profilering op kernvlak te doen en is gebou met `Kdebug`-terugroepfunksies.

Basies word die globale veranderlike `kernel_debug_active` nagegaan, en as dit gestel is, roep dit `kperf_kdebug_handler` aan met die `Kdebug`-kode en die adres van die kernraamwerk wat aanroep. As die `Kdebug`-kode ooreenstem met een wat gekies is, word die "aksies" verkry wat as ’n biskaart gekonfigureer is (kyk na `osfmk/kperf/action.h` vir die opsies).

Kperf het ook ’n sysctl-MIB-tabel: (as wortelgebruiker) `sysctl kperf`. Hierdie kode kan gevind word in `osfmk/kperf/kperfbsd.c`.

Verder is ’n deelversameling van Kperf se funksionaliteit in `kpc` geleë, wat inligting oor masjienwerkverrigtingtellers verskaf.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) is ’n baie nuttige nutsding om prosesverwante aksies wat ’n proses uitvoer, na te gaan (byvoorbeeld om te monitor watter nuwe prosesse ’n proses skep).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) is ’n nutsding wat die verwantskappe tussen prosesse vertoon.\
Jy moet jou Mac monitor met ’n opdrag soos **`sudo eslogger fork exec rename create > cap.json`** (die terminaal wat dit begin, vereis FDA). Daarna kan jy die JSON in hierdie nutsding laai om al die verwantskappe te sien:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) monitor lêergebeurtenisse soos skepping, wysiging en uitvee.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) is ’n GUI-program met die voorkoms en gevoel van Windows wat gebruikers dalk van Microsoft Sysinternal se _Procmon_ ken. Met hierdie program kan die opname van verskillende gebeurtenistipes begin en gestop word, kan hierdie gebeurtenisse volgens kategorieë soos lêers, prosesse, netwerk, ensovoorts gefiltreer word, en kan die aangetekende gebeurtenisse in JSON-formaat gestoor word.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) is deel van Xcode se ontwikkelaarnutsgoed – dit word gebruik om toepassingswerkverrigting te monitor, geheuelekkasies te identifiseer en lêerstelselaktiwiteit na te spoor.

![Crescendo - Apple Instruments: Apple Instruments is deel van Xcode se ontwikkelaarnutsgoed – dit word gebruik om toepassingswerkverrigting te monitor, geheuelekkasies te identifiseer en lêerstelselaktiwiteit na te spoor](<../../../images/image (1138).png>)

### fs_usage

Maak dit moontlik om aksies wat deur prosesse uitgevoer word, na te spoor:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) is nuttig om die **biblioteke** te sien wat ’n binêre lêer gebruik, die **lêers** wat dit gebruik en die **netwerk** verbindings.\
Dit kontroleer ook die binêre prosesse teen **virustotal** en vertoon inligting oor die binêre lêer.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

In [**hierdie blogplasing**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) vind jy ’n voorbeeld van hoe om ’n **lopende daemon te ontfout** wat **`PT_DENY_ATTACH`** gebruik het om ontfouting te voorkom, selfs al was SIP gedeaktiveer.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` is ’n Darwin-spesifieke `ptrace(2)`-versoek met waarde **31** (`0x1f`); die ander argumente word geïgnoreer. ’n Proses kan dit direk aanroep, sonder ’n fork, om latere nasporing deur die ouerproses te weier.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>XNU-toestand en oproepvolgorde

Die resultaat hang af van watter `ptrace`-versoek XNU eerste bereik:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB koppel eerste:** `debugserver` gebruik `PT_ATTACHEXC`; XNU skakel dit om na `PT_ATTACH`, voer `KAUTH_PROCESS_CANTRACE`-magtiging uit en stel `P_LTRACED` op die teiken. ’n Daaropvolgende `PT_DENY_ATTACH` bespeur daardie vlag en beëindig die teiken met `W_EXITCODE(ENOTSUP, 0)`, wat LLDB gewoonlik as status **45** (`0x2d`) vertoon.
- **Die teiken weier eerste:** XNU stel `P_LNOATTACH`. ’n Latere koppelversoek word deur prosesnasporingmagtiging geweier; die foutpad vir die koppelversoek bespeur `P_LNOATTACH` en stuur `SIGSEGV` na die proses wat probeer koppel, wat in LLDB kan verskyn as ’n verlore `debugserver`-verbinding.

Om hierdie paaie te onderskei, aktiveer `debugserver`-registrasie voordat jy begin of koppel, en ondersoek die `ptrace`-versoeke daarvan:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Statiese identifikasie en omseiling op ARM64

Vir ’n nie-verdoeselde ARM64 Mach-O, vind die ingevoerde `_ptrace`-stomp en ondersoek die oproepplekke. Die eerste heelgetalargument word in `w0` deurgegee, dus maak hierdie volgorde die anti-ontfoutingsversoek direk sigbaar. Die afwesigheid van die invoer is nie afdoende nie, want kode kan `ptrace` dinamies oplos. ’n Ingevoerde `_sysctl` kan ook op anti-ontfouteringstoetse dui, hoewel dit ook dinamies opgelos kan word.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

In die gedemonstreerde voorbeeld verander die pleister van die onmiddellike waarde van `0x1f` na `0x0` die versoek na `PT_TRACE_ME` en laat dit die program toe om onder LLDB voort te gaan. Dit is ’n **omseiling spesifiek vir hierdie voorbeeld**, nie ’n algemene geen-operasie nie: ondersoek die oproeper se terugkeerwaardekontroles en beheervloei voordat jy besluit of jy die versoek moet verander, die oproep moet oorslaan, of ’n suksesvolle terugkeer moet afdwing.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** is die **de facto-instrument** vir **macOS** -binêre **ontfouting**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Jy kan die Intel-geur instel wanneer jy lldb gebruik deur ’n lêer met die naam **`.lldbinit`** in jou tuisgids te skep met die volgende reël:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Stort ’n proses in lldb met `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>(lldb) Opdrag</strong></td><td><strong>Beskrywing</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Begin uitvoering; dit gaan voort totdat ’n breekpunt bereik word of die proses beëindig.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Begin uitvoering en stop by die toegangspunt.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Gaan voort met die uitvoering van die proses wat ontfout word.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Voer die volgende instruksie uit. Hierdie opdrag slaan funksie-aanroepe oor.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Voer die volgende instruksie uit. Anders as die <code>nexti</code>-opdrag, stap hierdie opdrag binne funksie-aanroepe in.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Voer die oorblywende instruksies in die huidige funksie (raam) uit, keer terug en stop.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Laat uitvoering wag. As die proses uitgevoer is (<code>r</code>) of voortgesit is (<code>c</code>), laat dit die uitvoering stop waar dit tans is.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Enige funksie genaamd main</p>
<p><code>b &lt;binname&gt;`main</code> # Hooffunksie van die binêre lêer</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Hooffunksie van die aangeduide binêre lêer</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Enige NSFileManager-metode</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Breek in al die funksies van daardie biblioteek</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Breekpuntlys</p>
<p><code>br e/dis &lt;num&gt;</code> # Aktiveer/deaktiveer breekpunt</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Kry hulp vir die breekpuntopdrag</p>
<p><code>help memory write</code> # Kry hulp oor skryf na geheue</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Vertoon geheue as ’n nulbeëindigde string.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Vertoon geheue as ’n samestellingsinstruksie.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Vertoon geheue as ’n greep.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Dit druk die objek af waarna die parameter verwys.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Die meeste Apple Objective-C-API’s of -metodes gee objek­te terug en moet dus met die “druk objek” (<code>po</code>) opdrag vertoon word. As <code>po</code> nie sinvolle uitvoer lewer nie, gebruik <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Skryf AAAA by daardie adres<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Skryf AAAA by die adres
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Disassembleer die huidige funksie</p>
<p><code>dis -n &lt;funcname&gt;</code> # Disassembleer ’n funksie</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Disassembleer ’n funksie<br>
<code>dis -c 6</code> # Disassembleer ses reëls<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Disassembleer van een adres na die ander<br>
<code>dis -p -c 4</code> # Begin disassembleer by die huidige adres</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Inspekteer ’n skikking van drie komponente in die <code>x1</code>-register</td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Druk ’n kaart van die huidige prosesgeheue af.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Kry die adres van elke simbool uit CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Wanneer die funksie **`objc_sendMsg`** opgeroep word, bevat die **rsi** -register die **naam van die metode** as ’n nulbeëindigde (“C”-)string. Om die naam met lldb te druk, doen die volgende:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Anti-dinamiese ontleding

#### <span class="translation-source-anchor" id="vm-detection"></span>VM-opsporing

- Die opdrag **`sysctl hw.model`** gee gewoonlik ’n Mac-modelidentifiseerder op fisiese hardeware terug, en kan ’n ander waarde in ’n VM teruggee.<sup>[[3]](#references)</sup>
- Deur met die waardes van **`hw.logicalcpu`** en **`hw.physicalcpu`** te speel, probeer sommige wanware vasstel of dit ’n VM is.<sup>[[4]](#references)</sup>
- Wanneer ’n laaier voor die uitpak van die volgende stadium vir ’n VM toets, kan dit ook `kern.hv_vmm_present` en `machdep.cpu.brand_string` deur middel van `sysctl` navraag doen. Hierdie toetse vul die ontfouter-aanhegtingstoets hieronder aan, eerder as om dit te vervang.<sup>[[20]](#references)</sup>
- Sommige wanware kan ook **opspoor** of die masjien op **VMware** gebaseer is, aan die hand van die MAC-adres (00:50:56).
- Dit is ook moontlik om met eenvoudige kode soos die volgende vas te stel **of ’n proses ontfout word** :
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Dit kan ook die `ptrace`-stelseloproep met die `PT_DENY_ATTACH`-vlag aanroep. Dit keer dat ’n ontfouter aanheg en naspoor. Raadpleeg die [afdeling oor PT_DENY_ATTACH](#page-title) vir die volgorde-afhanklike XNU-gedrag, `debugserver`-aantekening en ARM64-pleisterwerkvloei.<sup>[[7]](#references)[[12]](#references)</sup>
- Dit kan ook die **`ptrace`** -stelseloproep met die **`PT_DENY_ATTACH`** -vlag aanroep. Raadpleeg die [afdeling oor PT_DENY_ATTACH](#page-title) vir die volgorde-afhanklike XNU-gedrag, `debugserver`-aantekening en ARM64-pleisterwerkvloei.<sup>[[7]](#references)[[12]](#references)</sup>
  - Jy kan nagaan of die funksie **`sysctl`** of **`ptrace`** **ingevoer** word (maar die wanware kan dit dinamies invoer).
  - Soos in hierdie skrywe vermeld, “[Anti-ontfoutingstegnieke uitoorlê: macOS ptrace-variante](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_Die boodskap Process # exited with **status = 45 (0x0000002d)** is gewoonlik ’n duidelike teken dat die ontfoutteiken **PT_DENY_ATTACH** gebruik_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>`fork()`-prosesoorhandiging

’n Proses kan ’n ontfouter wat aan die oorspronklike PID geheg bly, ontduik deur kort ná aanvang `fork()` aan te roep, die ouerproses te beëindig (`fork()` gee ’n positiewe kind-PID terug) en die beskermde logika net in die kindproses voort te sit (`fork()` gee `0` terug). Die oplossing van `fork` met `dlsym(RTLD_DEFAULT, "fork")` verwyder ook die direkte `_fork`-oproepadres, maar dit is slegs ’n struikelblok vir anti-ontleding: die simboolnaamstring en die datavloei vir dinamiese oplossing bly sigbaar in die Mach-O-binêre lêer.<sup>[[13]](#references)[[14]](#references)</sup>

Op arm64, bespeur hierdie patroon deur die datavloei te volg eerder as vaste adresse: die eerste twee argumente vir `dlsym` word in `x0` en `x1` deurgegee, `RTLD_DEFAULT` kan as `-2` voorkom (byvoorbeeld `movn x0, #1`), en ’n `adrp`/`add`-paar bou gewoonlik die adres van die `"fork"`-string. Ná die `bl` na die `dlsym`-stompie, volg die teruggekeerde wyser vanaf `x0` deur sy nulkontrole en berging tot by ’n latere indirekte `blr`. Volg dan die `fork()`-resultaat in `w0`: nul kies die kindvoortsetting, terwyl positiewe waardes en `-1` die ouer-/foutpad kies.<sup>[[13]](#references)[[14]](#references)</sup>

’n Statiese omseiling is om die indirekte oproep te onderdruk en die bestaande resultaatkontrole te dwing om die kindpad te kies. As die samesteller byvoorbeeld die onderstaande volgorde gegenereer het, herstel die `blr` en resultaatberging na `nop`, verskaf ’n sintetiese nulresultaat en behou die vergelykings-/vertakkingslogika. Die toepassing gaan dan voort onder die oorspronklike PID sonder om ’n kindproses te skep; instruksieregisters en vertakkingsdoelwitte moet by die geanaliseerde bouweergawe aangepas word.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Kernstortinglêers

Kernstortinglêers word geskep as:

- Die `kern.coredump`-sysctl op 1 gestel is (die verstekwaarde)
- As die proses nie suid/sgid was nie, of as `kern.sugid_coredump` op 1 gestel is (die verstekwaarde is 0)
- Die `AS_CORE`-limiet die bewerking toelaat. Dit is moontlik om die skep van kernstortinglêers te onderdruk deur `ulimit -c 0` uit te voer en dit weer te aktiveer met `ulimit -c unlimited`.

In daardie gevalle word die kernstortinglêers volgens die `kern.corefile`-sysctl gegenereer en gewoonlik in `/cores/core/.%P` gestoor.

## <span class="translation-source-anchor" id="fuzzing"></span>Fouttoetsing

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **ontleed prosesse wat ineenstort en stoor ’n omvalverslag op skyf**. ’n Omvalverslag bevat inligting wat ’n ontwikkelaar kan **help om die oorsaak van ’n omval te diagnoseer** .\
Vir toepassings en ander prosesse wat **in die per-gebruiker launchd-konteks loop**, loop ReportCrash as ’n LaunchAgent en stoor omvalverslae in die gebruiker se `~/Library/Logs/DiagnosticReports/`\
Vir daemone, ander prosesse wat **in die stelsel-launchd-konteks loop** , en ander bevoorregte prosesse, loop ReportCrash as ’n LaunchDaemon en stoor omvalverslae in die stelsel se `/Library/Logs/DiagnosticReports`

As jy bekommerd is dat omvalverslae **aan Apple gestuur word** , kan jy dit deaktiveer. Indien nie, kan omvalverslae nuttig wees om **uit te vind hoe ’n bediener omgeval het**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Slaap

Voorkom dat die Mac slaap terwyl jy op macOS fuzzing uitvoer:

- systemsetup -setsleep Nooit
- pmset, Stelselvoorkeure
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>SSH-verbinding word verbreek

As jy deur ’n SSH-verbinding fuzz, is dit belangrik om seker te maak dat die sessie nie beëindig word nie. Verander dus die sshd_config-lêer soos volg:

- TCPKeepAlive Ja
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Interne hanteerders

**Kyk na die volgende bladsy** om uit te vind hoe jy kan vasstel watter toepassing verantwoordelik is vir **die hantering van die gespesifiseerde skema of protokol:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Inventarisering van netwerkprosesse

Dit is nuttig om prosesse te vind wat netwerkdata bestuur:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Of gebruik `netstat` of `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Toestandvolle Mach-IPC-fuzzing

Mach-dienste wat deur bevoorregte daemone blootgestel word, is nuttige fuzz-teikens wanneer ’n onbevoorregte of sandbox-kliënt ’n stuurreg kan verkry. Begin by die daemon se `MachServices`-launchd-inskrywing en gebruik die [MIG-ontledingswerkvloei](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) om boodskap-ID's aan hanteerders te koppel. Voordat jy grepe verander, stel ’n breekpunt op die MIG-bedienerroetine terwyl ’n normale kliënt die diens gebruik, en stoor geldige versoekboodskappe as saadinskrywings. Behou die vereiste kopervelde, boodskapgroottes en beskryweruitleg sodat veranderings die hanteerder bereik eerder as om onmiddellik tydens versending te misluk.<sup>[[17]](#references)</sup>

Baie hanteerders is afhanklik van voorafgaande oproepe. Laat die harnas die dienstoestand initialiseer en verwerk dan elke fuzz-invoer as ’n reeks **bewerkings plus argumente**: stuur opstellingsversoeke (soos open of create), behou die teruggestuurde identifiseerders en gebruik dit in latere versoeke. So kan terugvoergebaseerde dekking toestandoorgange verken in plaas daarvan om herhaaldelik op ’n kontrole vir ’n ongeïnisialiseerde objek vas te loop.<sup>[[17]](#references)</sup>

Vir ’n geslotebronteiken kan ’n in-proses-harnas wat die MIG-versendingsroetine aanroep, met Jackalope/TinyInst geïnstrumenteer word. Die [CoreAudioFuzz-harnas](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) is ’n konkrete implementering, nie ’n harnas wat direk vir ander dienste gebruik kan word nie.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Valideer elke ineenstorting deur die werklike IPC-pad.** ’n Harnas wat versending direk aanroep, slaan die kern se validering van Mach-boodskappe oor en kan vals positiewe oplewer, veral wanneer dit ongeldige geheue buite die lyn (OOL) of poortbeskrywers verskaf. Ken geldige OOL-steungeheue in die harnas toe, en speel dan die verkleinde toetsgeval weer af deur `mach_msg` vanaf ’n kliënt met die oorspronklike dienstoegang, en bevestig dat die daemon steeds ineenstort.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Fuzstoetsers

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Werk vir CLI-nutsgoed

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

Dit “**werk net**” met baie macOS-GUI-nutsgoed. Sommige toepassings het bykomende vereistes, soos unieke lêername, ’n spesifieke uitbreiding, of dat lêers uit hul sandbox-houer gelees moet word (`~/Library/Containers/com.apple.Safari/Data`).

Enkele voorbeelde:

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

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Meer inligting oor fuzzing op macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [OS X-voorvalreaksie: Skriptering en ontleding](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Somer van Fuzz: MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Die kuns van Mac-wanware, Deel I: Ontleding](https://taomm.org/)
- [4] [No Starch Press - Die kuns van Mac-wanware: Die gids tot die ontleding van kwaadwillige sagteware](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - inligting wat in hierdie afdeling in hierdie blogplasing gestoor is](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Ontfouting van Apple-binêre lêers wat Pt Deny Attach gebruik](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Om anti-ontfoutingstegnieke te verydel: macOS ptrace-variante](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Apple-ontwikkelaarforums - Xcode-gestruktureerde logs en `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Wys private data in die macOS-eenvormige log](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Apple XNU `ptrace.h`-versoekdefinisies](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Apple XNU se `ptrace`-implementering in `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - ptrace-internals: Hoe dit debugger-aanhegting voorkom](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - fork-voorbeelde](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Anti-ontfoutingstegniek met dlsym en fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Regte vir ontfoutingsnutsgoed](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Apple-ontwikkelaarforums - Ontfouting van ’n geharde derdeparty-toepassing](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Deurbreek die klankgrens Deel I: Fuzzing van CoreAudio met Mach-boodskappe](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - CoreAudioFuzz-toetsomgewing](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero – Jackalope-fuzzer](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist – ’n Nuwe weergawe van die MacSync-macOS-dief teiken kripto-entoesiaste en ontwikkelaars](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
