# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Programu za macOS - Kukagua, kutatua hitilafu na kufanya fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Uchanganuzi tuli

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool na objdump na nm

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

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (jtool2 ya zamani)

Unaweza [**kupakua disarm hapa**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Kumbuka kuwa **`disarm`** inaweza pia kufanya kazi na faili za IM4P zilizobanwa (kama `kernelcache`) na kutoa sehemu zinazohitajika pekee, au hata kuchanganua sehemu inayohitajika bila kuitoa.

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


### Codesign / ldid

> [!TIP]
> **`Codesign`** inapatikana kwenye **macOS** , ilhali **`ldid`** inapatikana kwenye **iOS**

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

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) ni zana inayofaa kukagua faili za **.pkg** (visakinishi) na kuona kilichomo kabla ya kuzisakinisha.\
Visakinishi hivi vina hati za bash za `preinstall` na `postinstall` ambazo waandishi wa programu hasidi kwa kawaida huzitumia vibaya ili **kuhakikisha** **programu** **hasidi** zinaendelea kuwepo.

### hdiutil

Zana hii **huweka** faili za picha za diski za Apple (`.dmg`) kwenye mfumo ili ziweze kukaguliwa kabla ya kitu chochote kuendeshwa:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Itawekwa kwenye `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Bainari zilizopakiwa

- Angalia kama entropia ni ya juu
- Kagua mifuatano ya maandishi (ikiwa hakuna takriban mifuatano yoyote inayoeleweka, faili imepakiwa)
- Kifungashaji cha UPX cha macOS hutengeneza sehemu inayoitwa `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Uchanganuzi tuli wa Objective-C

### Metadata

> [!CAUTION]
> Kumbuka kuwa programu zilizoandikwa kwa Objective-C **huhifadhi** matamko ya madarasa yake **zinapo** **kusanywa** kuwa [bainari za Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Matamko hayo ya madarasa **yanajumuisha** jina na aina ya:

- Kiolesura kilichofafanuliwa
- Mbinu za kiolesura
- Vigezo vya mfano wa kiolesura
- Itifaki zilizofafanuliwa

Kumbuka kwamba majina haya yanaweza kufichwa ili kufanya uchanganuzi wa binary kuwa mgumu zaidi.

### <span class="translation-source-anchor" id="function-calling"></span>Kuita vitendaji

Kitendaji kinapoitwa kwenye binary inayotumia Objective-C, badala ya kuita kitendaji hicho, msimbo uliokusanywa huita **`objc_msgSend`**. Kitendaji hiki ndicho kitakachoita kitendaji husika:

![Metadata - Kuita vitendaji: Kitendaji kinapoitwa kwenye binary inayotumia Objective-C, badala ya kuita kitendaji hicho, msimbo uliokusanywa huita objc msgSend . Kitendaji hiki ndicho kitakacho...](<../../../images/image (305).png>)

Vigezo vinavyohitajika na kitendaji hiki ni:

- Kigezo cha kwanza (**self**) ni "kishikizo kinachoelekeza kwenye **mfano wa darasa unaopaswa kupokea ujumbe**". Au kwa ufupi zaidi, ni kifaa ambacho mbinu inaitwa juu yake. Ikiwa mbinu ni mbinu ya darasa, hiki kitakuwa mfano wa kitu cha darasa (kwa ujumla wake), ilhali kwa mbinu ya mfano, self itaelekeza kwenye mfano ulioundwa wa darasa kama kifaa.
- Kigezo cha pili, (**op**), ni "kiteuzi cha mbinu inayoshughulikia ujumbe". Tena, kwa ufupi zaidi, hili ni **jina la mbinu.**
- Vigezo vilivyosalia ni **thamani zozote zinazohitajika na mbinu** (op).

Tazama jinsi ya **kupata maelezo haya kwa urahisi ukitumia `lldb` kwenye ARM64** katika ukurasa huu:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Hoja**      | **Rejista**                                                    | **(kwa) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **Hoja ya 1**  | **rdi**                                                         | **self: kifaa ambacho mbinu inaitwa juu yake** |
| **Hoja ya 2**  | **rsi**                                                         | **op: jina la mbinu**                             |
| **Hoja ya 3**  | **rdx**                                                         | **Hoja ya 1 ya njia**                         |
| **Hoja ya 4**  | **rcx**                                                         | **Hoja ya 2 ya njia**                         |
| **Hoja ya 5**  | **r8**                                                          | **Hoja ya 3 ya njia**                         |
| **Hoja ya 6**  | **r9**                                                          | **Hoja ya 4 ya njia**                         |
| **Hoja ya 7 na kuendelea** | <p><strong>rsp+</strong><br><strong>(kwenye steki)</strong></p> | **Hoja ya 5 na kuendelea ya njia**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Tupa metadata ya Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) ni zana ya kutupa madarasa kutoka kwenye faili za mfumo za Objective-C. Hifadhi ya GitHub inasema ni kwa dylib, lakini inafanya kazi pia na vitekelezaji.

```bash
./dynadump dump /path/to/bin
```

Wakati wa kuandika haya, **hii ndiyo inayofanya kazi vizuri zaidi kwa sasa**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Zana za kawaida

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) ndiyo zana ya awali inayozalisha matamko ya madarasa, kategoria na itifaki katika msimbo ulio katika umbizo la Objective-C.

Ni ya zamani na haifanyiwi matengenezo, kwa hiyo huenda isifanye kazi vizuri.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) ni zana ya kisasa na inayotumika kwenye mifumo mbalimbali ya kutupa madarasa ya Objective-C. Ikilinganishwa na zana zilizopo, iCDump inaweza kufanya kazi bila kutegemea mfumo wa Apple na ina miunganisho ya Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Uchanganuzi tuli wa Swift

Kwa binari za Swift, kwa kuwa kuna uoanifu na Objective-C, wakati mwingine unaweza kutoa matamko kwa kutumia [class-dump](https://github.com/nygard/class-dump/) lakini si mara zote.

Kwa kutumia mistari ya amri ya **`jtool -l`** au **`otool -l`** , inawezekana kupata sehemu kadhaa zinazoanza na kiambishi awali cha **`__swift5`** :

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

Unaweza kupata maelezo zaidi kuhusu [**taarifa zilizohifadhiwa katika sehemu hizi kwenye chapisho hili la blogu**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Zaidi ya hayo, **binari za Swift zinaweza kuwa na alama** (kwa mfano, maktaba zinahitaji kuhifadhi alama ili vitendaji vyake viweze kuitwa). **Alama kwa kawaida huwa na taarifa kuhusu jina la kitendaji** na sifa kwa namna isiyopendeza, kwa hiyo zina manufaa sana; kuna pia “**demangler”** zinazoweza kupata jina la asili:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Uchanganuzi Tuli

> [!WARNING]
> **Usizime SIP kama hatua ya kawaida ya utatuzi wa hitilafu.** Miundo ya uundaji yenye `com.apple.security.get-task-allow` inaweza kutatuliwa hitilafu SIP ikiwa imewashwa. Kagua lengwa kwa kutumia `codesign -d --entitlements :- /path/to/binary` kabla ya kujaribu LLDB. Haki ya kitatuzi pekee haitoi ufikiaji wa malengo yanayolindwa na SIP.<sup>[[15]](#references)</sup>
>
> Programu inayosambazwa yenye mazingira ya utekelezaji yaliyoimarishwa kwa kawaida huacha `get-task-allow` na huzuia kuambatisha kitatuzi. Ikiwezekana, tumia muundo wa utatuzi uliotolewa na msanidi; kutia saini upya nakala ya muda kunaweza kubadilisha tabia inayojaribiwa. Ikiwa lengwa linalolindwa linahitaji SIP izimwe, tumia mashine au VM maalumu ya majaribio badala ya mashine unayoitegemea.<sup>[[16]](#references)</sup>
>
> Mwongozo wa awali kuhusu lengwa linalolindwa katika mazingira ya majaribio yaliyotengwa ulitaja njia hizi mbadala:
>
> Kumbuka kwamba ili kutatua hitilafu za binari, SIP inahitaji kuzimwa (`csrutil disable` au `csrutil enable --without debug`) au kunakili binari kwenye folda ya muda na kuondoa sahihi kwa kutumia `codesign --remove-signature <binary-path>` au kuruhusu utatuzi wa hitilafu wa binari (unaweza kutumia [hati hii](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Hili si sharti la jumla la SIP: pendelea muundo wa utatuzi, na kumbuka kwamba kunakili au kubadilisha sahihi kunaweza kubadilisha tabia inayojaribiwa.

> [!WARNING]
> Kumbuka kwamba ili **kuingiza zana za ufuatiliaji kwenye binari za mfumo** (kama vile `cloudconfigurationd`) kwenye macOS, **SIP lazima izimwe** (kuondoa sahihi pekee hakutafanya kazi).

### <span class="translation-source-anchor" id="apis"></span>API

macOS hutoa baadhi ya API za kuvutia zinazotoa taarifa kuhusu michakato:

- `proc_info`: Hii ndiyo API kuu inayotoa taarifa nyingi kuhusu kila mchakato. Unahitaji kuwa mtumiaji wa mizizi ili kupata taarifa za michakato mingine, lakini huhitaji haki maalumu wala milango ya mach.
- `libsysmon.dylib`: Hutoa taarifa kuhusu michakato kupitia vitendaji vya XPC, lakini wapigaji wake wanahitaji haki ya `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot na microstackshot

**Kupiga stackshot** ni mbinu ya kunasa hali ya michakato, ikijumuisha steki za miito za nyuzi zote zinazoendeshwa. Hii ni muhimu hasa kwa utatuzi wa hitilafu, uchanganuzi wa utendaji, na kuelewa tabia ya mfumo katika wakati maalumu. Kwenye iOS na macOS, stackshot inaweza kupigwa kwa kutumia zana na mbinu kadhaa kama vile zana za **`sample`** na **`spindump`**.

### Sysdiagnose

Zana hii (`/usr/bini/ysdiagnose`) kimsingi hukusanya taarifa nyingi kutoka kwenye kompyuta yako kwa kutekeleza amri nyingi tofauti, kama vile `ps`, `zprint`...

Lazima iendeshwe kama **root** , na daemon `/usr/libexec/sysdiagnosed` ina ruhusa za kuvutia sana, kama vile `com.apple.system-task-ports` na `get-task-allow`.

Faili yake ya plist iko katika `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, ambayo hutangaza MachServices 3:

- `com.apple.sysdiagnose.CacheDelete`: Hufuta kumbukumbu za zamani katika /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Lango maalum la 23 (kernel)
- `com.apple.sysdiagnose.service.xpc`: Kiolesura cha hali ya mtumiaji kupitia darasa la Obj-C la `Libsysdiagnose`. Hoja tatu katika kamusi zinaweza kupitishwa (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Kumbukumbu Zilizounganishwa

macOS hutengeneza kumbukumbu nyingi zinazosaidia kuchanganua tabia ya programu.

Baadhi ya sehemu za kumbukumbu huwa na lebo ya `<private>` ili kuficha taarifa zinazoweza kumtambulisha mtumiaji au kifaa. Maelekezo ya zamani wakati mwingine hueleza jinsi ya kusakinisha cheti ili kufichua sehemu hizi; mwongozo wa sasa wa utatuzi badala yake hutumia wasifu wa usanidi wenye upeo uliobainishwa wazi, wenye `Enable-Private-Data`, au `OSLogPreferences` kwa kila programu, na tabia inaweza kutofautiana kulingana na mfumo mdogo na toleo la macOS. Majadiliano ya zamani kuhusu cheti/wasifu yamehifadhiwa katika marejeo. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Kidirisha cha kushoto

Katika kidirisha cha kushoto cha Hopper, unaweza kuona alama (**Lebo**) za faili jozi, orodha ya taratibu na vitendakazi (**Proc**) pamoja na mifuatano (**Str**). Hiyo si mifuatano yote, bali ni ile iliyofafanuliwa katika sehemu kadhaa za faili ya Mac-O (kama vile _cstring au_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Kidirisha cha katikati

Katika kidirisha cha katikati unaweza kuona **msimbo uliotenganishwa kwa disassembler**. Unaweza kuuona kama disassembly **ghafi** , kama **grafu**, kama **msimbo uliotenguliwa** na kama **msimbo jozi** kwa kubofya ikoni husika:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Ukibofya kulia kwenye kipengee cha msimbo, unaweza kuona **marejeleo yanayoelekea kwenye/kutoka kwenye kipengee hicho** au hata kubadilisha jina lake (hili halifanyi kazi kwenye msimbo bandia uliotenguliwa):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Zaidi ya hayo, **unaweza kuandika amri za Python katika sehemu ya chini ya kidirisha cha katikati**.

#### <span class="translation-source-anchor" id="right-panel"></span>Kidirisha cha kulia

Katika kidirisha cha kulia unaweza kuona taarifa muhimu kama vile **historia ya uelekezaji** (ili ujue ulivyofika kwenye hali ya sasa), **grafu ya miito** ambapo unaweza kuona **vitendakazi vinavyoita kitendakazi hiki** na vitendakazi vyote **vinavyoitwa na kitendakazi hiki**, pamoja na taarifa za **vigeu vya ndani** .

### dtrace

Huwaruhusu watumiaji kufikia programu katika **kiwango cha chini** sana na huwapa watumiaji njia ya **kufuatilia** **programu** na hata kubadilisha mtiririko wake wa utekelezaji. Dtrace hutumia **vichunguzi** ambavyo **huwekwa kote kwenye kernel** katika maeneo kama vile mwanzo na mwisho wa miito ya mfumo.

DTrace hutumia kazi ya **`dtrace_probe_create`** kuunda kichunguzi kwa kila mwito wa mfumo. Vichunguzi hivi vinaweza kuwashwa katika **sehemu ya kuingia na kutoka ya kila mwito wa mfumo**. Mwingiliano na DTrace hufanyika kupitia /dev/dtrace, ambayo inapatikana kwa mtumiaji root pekee.<sup>[[1]](#references)</sup>

> [!TIP]
> Ili kuwezesha Dtrace bila kuzima kabisa ulinzi wa SIP, unaweza kutekeleza katika hali ya urejeshaji: `csrutil enable --without dtrace`
>
> Unaweza pia kutumia **`dtrace`** au **`dtruss`** kwenye jozi za programu **ulizokompili**.

Vichunguzi vinavyopatikana vya dtrace vinaweza kupatikana kwa kutumia:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Jina la kichunguzi lina sehemu nne: mtoa huduma, moduli, kazi na jina (`fbt:mach_kernel:ptrace:entry`). Usipobainisha sehemu fulani ya jina, Dtrace itatumia kadi-mwitu kwa sehemu hiyo.

Ili kusanidi DTrace iwashie vichunguzi na kubainisha hatua za kutekeleza vinapowashwa, tutahitaji kutumia lugha ya D.

Maelezo ya kina zaidi na mifano zaidi yanapatikana katika [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Mifano

Tekeleza `man -k dtrace` ili kuorodhesha **hati za DTrace zinazopatikana**. Mfano: `sudo dtruss -n binary`

- Mstari

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- hati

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

Ni kifaa cha kufuatilia kernel. Misimbo iliyorekodiwa inaweza kupatikana katika **`/usr/share/misc/trace.codes`**.

Zana kama vile `latency`, `sc_usage`, `fs_usage` na `trace` huitumia ndani ya mfumo.

Ili kuwasiliana na `kdebug`, `sysctl` hutumika kupitia nafasi ya majina ya `kern.kdebug`, na MIB za kutumia zinaweza kupatikana katika `sys/sysctl.h`; kazi zake zinatekelezwa katika `bsd/kern/kdebug.c`.

Ili kuingiliana na kdebug kwa kutumia kiteja maalum, kwa kawaida hatua ni hizi:

- Ondoa mipangilio iliyopo kwa kutumia KERN_KDSETREMOVE
- Weka ufuatiliaji kwa kutumia KERN_KDSETBUF na KERN_KDSETUP
- Tumia KERN_KDGETBUF kupata idadi ya maingizo ya bafa
- Ondoa kiteja chako mwenyewe kwenye ufuatiliaji kwa kutumia KERN_KDPINDEX
- Washa ufuatiliaji kwa kutumia KERN_KDENABLE
- Soma bafa kwa kuita KERN_KDREADTR
- Ili kuoanisha kila nyuzi na mchakato wake, ita KERN_KDTHRMAP.

Ili kupata maelezo haya, inawezekana kutumia zana ya Apple **`trace`** au zana maalum [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Kumbuka kuwa Kdebug inapatikana kwa mteja mmoja tu kwa wakati mmoja.** Kwa hiyo, zana moja tu inayotumia k-debug inaweza kuendeshwa kwa wakati mmoja.

### ktrace

API za `ktrace_*` zinatoka kwenye `libktrace.dylib`, ambayo hufunika zile za `Kdebug`. Kisha, mteja anaweza kuita tu `ktrace_session_create` na `ktrace_events_[single/class]` ili kuweka callbacks kwenye misimbo mahususi, kisha kuianzisha kwa `ktrace_start`.

Unaweza kutumia hii hata **SIP ikiwa imewashwa**

Unaweza kutumia huduma ya `ktrace` kama mteja:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Au `tailspin`.

### kperf

Hii hutumika kufanya uwekaji wasifu katika kiwango cha kernel na imejengwa kwa kutumia callouts za `Kdebug`.

Kimsingi, kigezo cha jumla `kernel_debug_active` hukaguliwa na, kikiwa kimewekwa, huita `kperf_kdebug_handler` ikiwa na msimbo wa `Kdebug` na anwani ya fremu ya kernel inayoita. Ikiwa msimbo wa `Kdebug` unalingana na mmoja wa iliyochaguliwa, hupata “vitendo” vilivyosanidiwa kama bitmap (angalia `osfmk/kperf/action.h` kwa chaguo).

Kperf pia ina jedwali la MIB la sysctl: (kama root) `sysctl kperf`. Misimbo hii inapatikana katika `osfmk/kperf/kperfbsd.c`.

Zaidi ya hayo, sehemu ya utendaji wa Kperf imo ndani ya `kpc`, ambayo hutoa maelezo kuhusu vihesabu vya utendaji wa mashine.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) ni zana muhimu sana ya kukagua vitendo vinavyohusiana na mchakato ambavyo mchakato unafanya (kwa mfano, kufuatilia michakato mipya ambayo mchakato unatengeneza).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) ni zana inayochapisha uhusiano kati ya michakato.\
Unahitaji kufuatilia Mac yako kwa amri kama **`sudo eslogger fork exec rename create > cap.json`** (Kituo kinachoizindua kinahitaji FDA). Kisha unaweza kupakia JSON kwenye zana hii ili kuona mahusiano yote:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) hufuatilia matukio ya faili kama vile kuundwa, kurekebishwa na kufutwa.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) ni zana ya GUI yenye mwonekano na hisia ambazo watumiaji wa Windows wanaweza kuufahamu kutoka kwa _Procmon_ ya Microsoft Sysinternals. Zana hii huruhusu kurekodi aina mbalimbali za matukio kuanzishwa na kusimamishwa, kuchuja matukio hayo kulingana na kategoria kama vile faili, mchakato, mtandao n.k., na kuhifadhi matukio yaliyorekodiwa katika umbizo la json.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) ni sehemu ya zana za wasanidi programu za Xcode – zinazotumika kufuatilia utendaji wa programu, kutambua uvujaji wa kumbukumbu na kufuatilia shughuli za mfumo wa faili.

![Crescendo - Apple Instruments: Apple Instruments ni sehemu ya zana za wasanidi programu za Xcode – zinazotumika kufuatilia utendaji wa programu, kutambua uvujaji wa kumbukumbu na kufuatilia shughuli za mfumo wa faili](<../../../images/image (1138).png>)

### fs_usage

Huwezesha kufuatilia vitendo vinavyotekelezwa na michakato:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) ni muhimu kwa kuona **maktaba** zinazotumiwa na faili ya binary, **faili** inazotumia na miunganisho ya **mtandao** .\
Pia hukagua michakato ya faili ya binary dhidi ya **virustotal** na kuonyesha maelezo kuhusu faili hiyo.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

Katika [**chapisho hili la blogu**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) unaweza kupata mfano wa jinsi ya **kutatua hitilafu za daemon inayoendeshwa** iliyotumia **`PT_DENY_ATTACH`** ili kuzuia utatuzi wa hitilafu hata SIP ikiwa imezimwa.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` ni ombi la `ptrace(2)` mahususi kwa Darwin lenye thamani ya **31** (`0x1f`); hoja zingine hazizingatiwi. Mchakato unaweza kuliita moja kwa moja, bila fork, ili kukataa ufuatiliaji wa baadaye kutoka kwa mchakato mzazi.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Hali ya XNU na mpangilio wa miito

Matokeo hutegemea ni ombi gani la `ptrace` linalofika XNU kwanza:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB inaunganisha kwanza:** `debugserver` hutumia `PT_ATTACHEXC`; XNU huibadilisha kuwa `PT_ATTACH`, hufanya uidhinishaji wa `KAUTH_PROCESS_CANTRACE` na kuweka `P_LTRACED` kwenye lengwa. Ombi la baadaye la `PT_DENY_ATTACH` huona alama hiyo na kukatisha lengwa kwa kutumia `W_EXITCODE(ENOTSUP, 0)`, ambayo kwa kawaida huonyeshwa na LLDB kama hali ya **45** (`0x2d`).
- **Lengwa linakataa kwanza:** XNU huweka `P_LNOATTACH`. Jaribio la baadaye la kuunganisha hukataliwa na uidhinishaji wa ufuatiliaji wa mchakato; njia ya hitilafu ya kuunganisha huona `P_LNOATTACH` na kutuma `SIGSEGV` kwa mchakato unaojaribu kuunganisha, jambo linaloweza kuonekana katika LLDB kama muunganisho uliopotea wa `debugserver`.

Ili kutofautisha njia hizi, washa uandishi wa kumbukumbu wa `debugserver` kabla ya kuanzisha au kuunganisha, kisha kagua maombi yake ya `ptrace`:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Utambuzi tuli na njia ya kukwepa kwenye ARM64

Kwa Mach-O ya ARM64 isiyofichwa, tafuta stub iliyoingizwa ya `_ptrace` na ukague sehemu za miito. Hoja ya kwanza ya nambari kamili hupitishwa kwenye `w0`, kwa hiyo mfuatano huu huonyesha ombi la kuzuia utatuzi wa hitilafu moja kwa moja. Kutokuwepo kwa uingizaji huo hakuthibitishi jambo hilo kwa sababu msimbo unaweza kutafuta `ptrace` kwa nguvu wakati wa utekelezaji. Uingizaji wa `_sysctl` pia unaweza kuashiria ukaguzi wa kuzuia utatuzi, ingawa nao unaweza kutatuliwa kwa njia inayobadilika.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Katika sampuli iliyoonyeshwa, kubadilisha thamani ya mara moja kutoka `0x1f` hadi `0x0` hubadilisha ombi kuwa `PT_TRACE_ME` na kuruhusu programu kuendelea chini ya LLDB. Huu ni **upitaji unaohusu sampuli hii pekee**, si no-op ya jumla: kagua ukaguzi wa thamani ya urejeshaji wa mpigaji na mtiririko wa udhibiti kabla ya kuchagua kubadilisha ombi, kuruka mwito, au kulazimisha urejeshaji wenye mafanikio.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** ndiyo **zana inayotumika kwa vitendo** kwa **utatuzi** wa **jozi za macOS**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Unaweza kuweka ladha ya intel unapotumia lldb kwa kuunda faili iitwayo **`.lldbinit`** kwenye folda yako ya nyumbani, ikiwa na mstari ufuatao:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Ndani ya lldb, hifadhi kiini cha mchakato kwa `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Amri</strong> (lldb)</td><td><strong>Maelezo</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Anza utekelezaji, ambao utaendelea hadi kizuizi cha kuvunja kitakapofikiwa au mchakato utakapokoma.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Anza utekelezaji na usimame kwenye sehemu ya kuingilia.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Endelea kutekeleza mchakato unaotatuliwa hitilafu.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Tekeleza agizo linalofuata. Amri hii huruka juu ya miito ya vitendaji.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Tekeleza agizo linalofuata. Tofauti na amri ya <code>nexti</code>, amri hii huingia ndani ya miito ya vitendaji.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Tekeleza maagizo yaliyosalia katika kitendakazi (fremu) cha sasa, rudi, kisha usimame.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Sitisha utekelezaji. Ikiwa mchakato umeendeshwa (<code>r</code>) au kuendelezwa (<code>c</code>), hii husababisha usimame mahali unapotekelezwa kwa sasa.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Kitendakazi chochote kinachoitwa main</p>
<p><code>b &lt;binname&gt;`main</code> # Kitendakazi kikuu cha mfumo wa jozi</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Kitendakazi kikuu cha mfumo wa jozi uliobainishwa mfumo wa jozi</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Mbinu yoyote ya NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Weka kizuizi cha kuvunja katika vitendaji vyote vya maktaba hiyo</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Orodha ya vizuizi vya kuvunja</p>
<p><code>br e/dis &lt;num&gt;</code> # Washa/zima kizuizi cha kuvunja</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Pata usaidizi kuhusu amri ya vizuizi vya kuvunja</p>
<p><code>help memory write</code> # Pata usaidizi wa kuandika kwenye kumbukumbu</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Onyesha kumbukumbu kama mfuatano wa herufi unaoishia na thamani tupu.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Onyesha kumbukumbu kama agizo la lugha ya mkusanyiko.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Onyesha kumbukumbu kama baiti.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Hii huchapisha kitu kinachorejelewa na kigezo.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Nyingi za API au mbinu za Apple Objective-C hurejesha vitu, kwa hivyo zinapaswa kuonyeshwa kwa kutumia amri ya “print object” (<code>po</code>) Ikiwa <code>po</code> haitoi matokeo yenye maana, tumia <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Andika AAAA kwenye anwani hiyo<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Andika AAAA kwenye anwani hiyo
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Ondoa msimbo wa sasa wa kazi</p>
<p><code>dis -n &lt;funcname&gt;</code> # Ondoa msimbo wa kazi</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Ondoa msimbo wa kazi<br>
<code>dis -c 6</code> # Ondoa msimbo wa mistari sita<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Ondoa msimbo kuanzia anwani moja hadi nyingine<br>
<code>dis -p -c 4</code> # Anza kuondoa msimbo kwenye anwani ya sasa</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Kagua safu yenye vipengele vitatu katika rejista ya <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Chapisha ramani ya kumbukumbu ya mchakato wa sasa.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Pata anwani ya kila alama kutoka CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Unapoiita kazi ya **`objc_sendMsg`** , rejista ya **rsi** hushikilia **jina la mbinu** kama mfuatano wa herufi (“C”) unaomalizika kwa null. Ili kuchapisha jina hilo kupitia lldb, fanya hivi:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Uchanganuzi wa Kupinga Uchanganuzi Unaobadilika

#### <span class="translation-source-anchor" id="vm-detection"></span>Ugunduzi wa VM

- Amri ya **`sysctl hw.model`** kwa kawaida hurejesha kitambulisho cha modeli ya Mac kwenye maunzi halisi, na inaweza kurejesha thamani tofauti katika VM.<sup>[[3]](#references)</sup>
- Baadhi ya programu hasidi huchezea thamani za **`hw.logicalcpu`** na **`hw.physicalcpu`** ili kujaribu kutambua kama ni VM.<sup>[[4]](#references)</sup>
- Kabla ya kufungua hatua inayofuata, kipakiaji kinaweza pia kuuliza `kern.hv_vmm_present` na `machdep.cpu.brand_string` kupitia `sysctl` kinapokagua uwepo wa VM. Ukaguzi huu hukamilisha, badala ya kuchukua nafasi ya, ukaguzi wa kuambatishwa kwa kitatuzi ulioelezwa hapa chini.<sup>[[20]](#references)</sup>
- Baadhi ya programu hasidi zinaweza pia **kutambua** kama mashine inategemea **VMware** kwa kutumia anwani ya MAC (00:50:56).
- Pia inawezekana kubaini **kama mchakato unatatuziwa** kwa kutumia msimbo rahisi kama huu:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Pia inaweza kuita mwito wa mfumo wa `ptrace` kwa kutumia alama ya `PT_DENY_ATTACH`. Hili huzuia kitatuzi kuambatishwa na kufuatilia. Angalia [sehemu ya PT_DENY_ATTACH](#page-title) kwa tabia yake ya XNU inayotegemea mpangilio, kumbukumbu za `debugserver` na mtiririko wa kazi wa kuweka viraka vya ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Pia inaweza kuita mwito wa mfumo wa **`ptrace`** kwa kutumia alama ya **`PT_DENY_ATTACH`** . Angalia [sehemu ya PT_DENY_ATTACH](#page-title) kwa tabia yake ya XNU inayotegemea mpangilio, kumbukumbu za `debugserver` na mtiririko wa kazi wa kuweka viraka vya ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Unaweza kuangalia kama kazi ya **`sysctl`** au **`ptrace`** **inaingizwa** (lakini programu hasidi inaweza kuiingiza kwa njia inayobadilika)
  - Kama ilivyobainishwa katika makala hii, “[Kushinda Mbinu za Kupinga Utatuzi: vibadala vya macOS ptrace](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)” :<sup>[[7]](#references)</sup>\
    “_Ujumbe Process # exited with **status = 45 (0x0000002d)** kwa kawaida ni ishara dhahiri kwamba lengo la utatuzi linatumia **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Uhamishaji wa mchakato wa `fork()`

Mchakato unaweza kuukwepa kitatuzi kinachoendelea kuambatishwa kwa PID ya awali kwa kuita `fork()` karibu na mwanzo, kusitisha mzazi (`fork()` hurejesha PID chanya ya mtoto) na kuendelea na mantiki iliyolindwa ndani ya mtoto pekee (`fork()` hurejesha `0`). Kutatua `fork` kwa kutumia `dlsym(RTLD_DEFAULT, "fork")` pia huondoa sehemu ya moja kwa moja ya mwito wa `_fork`, lakini hiki ni kikwazo tu cha kupinga uchanganuzi: mfuatano wa jina la alama na mtiririko wa data wa utatuzi unaobadilika bado vinaonekana kwenye jozi ya Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

Kwenye arm64, tambua muundo huu kwa kufuatilia mtiririko wa data badala ya anwani zisizobadilika: hoja mbili za kwanza za `dlsym` hupitishwa kupitia `x0` na `x1`, `RTLD_DEFAULT` inaweza kuonekana kama `-2` (kwa mfano, `movn x0, #1`), na jozi ya `adrp`/`add` kwa kawaida huunda anwani ya mfuatano wa `"fork"`. Baada ya `bl` kwenda kwenye stub ya `dlsym`, fuatilia kielekezi kilichorejeshwa kutoka `x0` kupitia ukaguzi wake wa null na uhifadhi wake hadi kwenye `blr` isiyo ya moja kwa moja inayofuata. Kisha fuatilia matokeo ya `fork()` katika `w0`: sifuri huchagua mwendelezo wa mchakato mtoto, ilhali thamani chanya na `-1` huchagua njia ya mchakato mzazi/kosa.<sup>[[13]](#references)[[14]](#references)</sup>

Njia ya kuzuia kwa mabadiliko tuli ni kukandamiza mwito usio wa moja kwa moja na kulazimisha ukaguzi uliopo wa matokeo uchague njia ya mchakato mtoto. Kwa mfano, ikiwa mkusanyaji alizalisha mfuatano ulioonyeshwa hapa chini, rekebisha `blr` na uhifadhi wa matokeo ziwe `nop`, toa matokeo sifuri ya kubuni, na uache mantiki ya ulinganishaji/tawi kama ilivyo. Programu huendelea chini ya PID ya awali bila kuunda mchakato mtoto; rejista za maagizo na lengwa za matawi lazima zibadilishwe kulingana na toleo lililochanganuliwa.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Dampo za msingi

Dampo za msingi huundwa ikiwa:

- sysctl ya `kern.coredump` imewekwa kuwa 1 (kwa chaguo-msingi)
- Mchakato haukuwa suid/sgid au `kern.sugid_coredump` ni 1 (kwa chaguo-msingi ni 0)
- Kikomo cha `AS_CORE` kinaruhusu operesheni hiyo. Inawezekana kuzuia uundaji wa dampo za msingi kwa kuita `ulimit -c 0` na kuziwezesha tena kwa `ulimit -c unlimited`.

Katika hali hizo, dampo za msingi huzalishwa kulingana na sysctl ya `kern.corefile` na kwa kawaida huhifadhiwa kwenye `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Ujaribishaji wa hitilafu

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **huchanganua michakato inayoanguka na kuhifadhi ripoti ya kuanguka kwenye diski**. Ripoti ya kuanguka ina maelezo yanayoweza **kumsaidia msanidi kutambua** chanzo cha kuanguka.\
Kwa programu na michakato mingine **inayoendeshwa katika muktadha wa launchd wa kila mtumiaji**, ReportCrash huendeshwa kama LaunchAgent na huhifadhi ripoti za kuanguka katika `~/Library/Logs/DiagnosticReports/` ya mtumiaji.\
Kwa daemoni, michakato mingine **inayoendeshwa katika muktadha wa launchd wa mfumo** na michakato mingine yenye mapendeleo ya juu, ReportCrash huendeshwa kama LaunchDaemon na huhifadhi ripoti za kuanguka katika `/Library/Logs/DiagnosticReports` ya mfumo.

Ikiwa una wasiwasi kuhusu ripoti za kuanguka **kutumwa kwa Apple** , unaweza kuzizima. Ikiwa sivyo, ripoti za kuanguka zinaweza kusaidia **kubaini jinsi seva ilivyoanguka**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Kulala

Unapofanya ujaribishaji wa hitilafu kwenye macOS, zuia Mac isiingie katika hali ya kulala:

- systemsetup -setsleep Kamwe
- pmset, Mapendeleo ya Mfumo
- [Kudumisha Mac ikiwa macho](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Kukatizwa kwa SSH

Ikiwa unafanya fuzzing kupitia muunganisho wa SSH, ni muhimu kuhakikisha kuwa kipindi hakitaisha. Kwa hiyo, badilisha faili la sshd_config kwa kutumia:

- TCPKeepAlive Ndiyo
- Muda wa ClientAliveInterval 0
- Idadi ya juu zaidi ya ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Vidhibiti vya Ndani

**Tembelea ukurasa ufuatao** ili kujua jinsi ya kupata programu inayohusika na **kushughulikia mpango au itifaki iliyobainishwa:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Kuhesabu Michakato ya Mtandao

Hii ni muhimu kwa kutafuta michakato inayodhibiti data ya mtandao:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Au tumia `netstat` au `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzzing ya Mach IPC yenye hali

Huduma za Mach zinazofichuliwa na daemon zenye mapendeleo ni malengo muhimu ya fuzzing pale mteja asiye na mapendeleo au aliyewekewa sandbox anapoweza kupata haki ya kutuma. Anza na ingizo la `MachServices` la daemon katika launchd, kisha tumia [mchakato wa uchanganuzi wa MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) kuhusisha vitambulisho vya ujumbe na vidhibiti. Kabla ya kubadilisha baiti, weka break kwenye utaratibu wa seva ya MIG huku mteja wa kawaida akitumia huduma, na uhifadhi ujumbe halali wa maombi kama ingizo za mwanzo. Hifadhi sehemu zinazohitajika za kichwa, ukubwa wa ujumbe na mpangilio wa maelezo ili mabadiliko yafike kwa kidhibiti badala ya kushindwa mara moja wakati wa utumaji.<sup>[[17]](#references)</sup>

Vidhibiti vingi hutegemea miito iliyotangulia. Hakikisha harness inaanzisha hali ya huduma, kisha ichakate kila ingizo la fuzz kama mfuatano wa **operesheni pamoja na hoja zake**: tuma maombi ya usanidi (kama vile kufungua au kuunda), hifadhi vitambulishi vinavyorejeshwa, na vitumie katika maombi ya baadaye. Hii huwezesha mrejesho wa coverage kuchunguza mabadiliko ya hali badala ya kukumbana tena na ukaguzi wa kitu ambacho hakijaanzishwa.<sup>[[17]](#references)</sup>

Kwa lengo ambalo msimbo wake wa chanzo umefungwa, harness ya ndani ya mchakato inayotumia utaratibu wa utumaji wa MIG inaweza kuwekewa instrumentation kwa Jackalope/TinyInst. [Harness ya CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) ni utekelezaji halisi, si harness inayoweza kutumika moja kwa moja kwa huduma nyingine.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Thibitisha kila hitilafu kupitia njia halisi ya IPC.** Harness inayotuma moja kwa moja huruka uthibitishaji wa ujumbe wa Mach unaofanywa na kernel na inaweza kutoa matokeo chanya ya uongo, hasa inapotoa kumbukumbu au maelezo ya port ya nje ya mstari (OOL) yasiyo halali. Tenga kumbukumbu halali ya OOL kwenye harness, kisha rudia testcase iliyopunguzwa kupitia `mach_msg` kutoka kwa mteja aliye na ufikiaji uleule wa huduma na uthibitishe kuwa daemon bado inaanguka.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Vifuzzer

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Hufanya kazi kwa zana za CLI

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

"**Hufanya kazi tu**" na zana nyingi za GUI za macOS. Baadhi ya programu zina mahitaji ya ziada, kama vile majina ya kipekee ya faili, kiendelezi maalum, au kusoma faili kutoka kwenye kontena lao la sandbox (`~/Library/Containers/com.apple.Safari/Data`).

Baadhi ya mifano:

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

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Maelezo zaidi kuhusu fuzzing ya macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Majibu ya Tukio la OS X: Uandishi wa Hati na Uchambuzi](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Majira ya Fuzz: MacOS - Kijiji cha AppSec cha DEF CON 29](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Sanaa ya Programu Hasidi za Mac, Juzuu ya I: Uchambuzi](https://taomm.org/)
- [4] [No Starch Press - Sanaa ya Programu Hasidi za Mac: Mwongozo wa Kuchanganua Programu Hasidi](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - taarifa zilizohifadhiwa katika sehemu hizi kwenye chapisho hili la blogu](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Kutatua Hitilafu katika Binaries za Apple Zinazotumia Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Kukwepa Mbinu za Kuzuia Utatuzi wa Hitilafu: vibadala vya ptrace vya macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Majukwaa ya Wasanidi Programu wa Apple - Kumbukumbu zilizopangwa za Xcode na `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Kuonyesha data ya faragha katika kumbukumbu iliyounganishwa ya macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Ufafanuzi wa maombi ya Apple XNU `ptrace.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Utekelezaji wa Apple XNU wa `ptrace` katika `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - Mambo ya ndani ya ptrace: Jinsi inavyozuia kuunganishwa kwa kitatuzi cha hitilafu](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - mifano ya fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Mbinu ya kuzuia utatuzi wa hitilafu kwa kutumia dlsym na fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Haki ya kutumia zana ya utatuzi wa hitilafu](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Majukwaa ya Wasanidi Programu wa Apple - Kutatua hitilafu katika programu ya mtu mwingine iliyoimarishwa kiusalama](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Kuvunja Kizuizi cha Sauti Sehemu ya I: Kufanya fuzzing ya CoreAudio kwa kutumia Ujumbe wa Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - Mfumo wa majaribio wa CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - kifuzaji cha Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Toleo jipya la mwizi wa taarifa wa macOS, MacSync, linalenga wapenda sarafu za siri na wasanidi programu](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
