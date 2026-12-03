# <span class="translation-source-anchor" id="macos-dyld-process"></span>macOS Dyld-proses

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

Die werklike **ingangspunt** van ’n Mach-o-binêre lêer is die dinamiese skakelprogram wat in `LC_LOAD_DYLINKER` gedefinieer word, gewoonlik `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Hierdie skakelprogram moet al die uitvoerbare biblioteke opspoor, hulle in die geheue karteer en al die nie-lui biblioteke skakel. Eers ná hierdie proses word die binêre lêer se ingangspunt uitgevoer.

Natuurlik het **`dyld`** geen afhanklikhede nie (dit gebruik stelseloproepe en uittreksels uit libSystem).

> [!CAUTION]
> As hierdie skakelprogram enige kwesbaarheid bevat, sou dit moontlik wees om **voorregte te eskaleer**, aangesien dit uitgevoer word voordat enige binêre lêer uitgevoer word (selfs dié met hoë voorregte).

### <span class="translation-source-anchor" id="flow"></span>Vloeiverloop

Dyld word deur **`dyldboostrap::start`** gelaai, wat ook dinge soos die **stapelkanaar** laai. Dit is omdat hierdie funksie dit en ander **sensitiewe** **waardes** in sy **`apple`** -argumentvektor ontvang.<sup>[[1]](#references)</sup>

**`dyls::_main()`** is die toegangspunt van dyld, en sy eerste taak is om `configureProcessRestrictions()` uit te voer, wat gewoonlik **`DYLD_*`** -omgewingsveranderlikes beperk, soos verduidelik in:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Vervolgens karteer dit die gedeelde dyld-kas, wat al die belangrike stelselbiblioteke vooraf skakel. Daarna karteer dit die biblioteke waarvan die binêre lêer afhanklik is, en gaan rekursief voort totdat al die nodige biblioteke gelaai is. Daarom:

1. begin dit met die laai van ingevoegde biblioteke met `DYLD_INSERT_LIBRARIES` (indien toegelaat)
2. Dan die biblioteke in die gedeelde kas
3. Dan die ingevoerde biblioteke
   1. Dan gaan dit voort om biblioteke rekursief in te voer

Sodra almal gelaai is, word die **inisialiseerders** van hierdie biblioteke uitgevoer. Dit word gekodeer met **`__attribute__((constructor))`** , gedefinieer in `LC_ROUTINES[_64]` (nou verouderd), of deur ’n wyser in ’n afdeling met die vlag `S_MOD_INIT_FUNC_POINTERS` (gewoonlik: **`__DATA.__MOD_INIT_FUNC`**).

Termineerders word met **`__attribute__((destructor))`** gekodeer en is in ’n afdeling met die vlag `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**) geleë.

Sien ook: [Reflektiewe Mach-O-laaiing](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Stompe

Alle binêre lêers in macOS word dinamies gekoppel. Daarom bevat hulle sommige stub-afdelings wat die binêre lêer help om na die korrekte kode op verskillende masjiene en in verskillende kontekste te spring. Wanneer die binêre lêer uitgevoer word, is dit dyld wat hierdie adresse moet oplos (ten minste dié wat nie lui is nie).

Sommige stub-afdelings in die binêre lêer:

- **`__TEXT.__[auth_]stubs`**: Aanwysers vanaf `__DATA`-afdelings
- **`__TEXT.__stub_helper`**: Klein kode wat dinamiese skakeling uitvoer met inligting oor die funksie wat aangeroep moet word
- **`__DATA.__[auth_]got`**: Globale Offset-tabel (adresse na ingevoerde funksies, wanneer dit opgelos is, (gebind tydens laaityd omdat dit met die vlag `S_NON_LAZY_SYMBOL_POINTERS` gemerk is))
- **`__DATA.__nl_symbol_ptr`**: Nie-lui simboolwysers (gebind tydens laaityd omdat dit met die vlag `S_NON_LAZY_SYMBOL_POINTERS` gemerk is)
- **`__DATA.__la_symbol_ptr`**: Lui simboolwysers (gebind met die eerste toegang)

> [!WARNING]
> Let daarop dat die wysers met die voorvoegsel "auth\_" een enkripsiesleutel binne die proses gebruik om dit te beskerm (PAC). Verder is dit moontlik om die arm64-instruksie `BLRA[A/B]` te gebruik om die wyser te verifieer voordat dit gevolg word. En RETA\[A/B] kan in plaas van ’n RET-adres gebruik word.\
> Eintlik, die kode in **`__TEXT.__auth_stubs`** sal **`braa`** in plaas van **`bl`** gebruik om die aangevraagde funksie aan te roep en die wyser te staaf.
>
> Let ook daarop dat huidige dyld-weergawes **alles as nie-lui laai**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Lui simbole vind

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Interessante deel van die disassemblage:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

Dit is moontlik om te sien dat die sprong om printf aan te roep na **`__TEXT.__stubs`** gaan:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

In die disassemblage van die **`__stubs`** -afdeling:

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

jy kan sien dat ons **na die adres van die GOT spring**, wat in hierdie geval nie-lui opgelos is en die adres van die printf-funksie sal bevat.

In ander situasies kan dit, in plaas daarvan om direk na die GOT te spring, na **`__DATA.__la_symbol_ptr`** spring, wat ’n waarde sal laai wat die funksie verteenwoordig wat dit probeer laai, dan na **`__TEXT.__stub_helper`** spring, wat na **`__DATA.__nl_symbol_ptr`** spring, wat die adres van **`dyld_stub_binder`** bevat, wat die funksienommer en ’n adres as parameters ontvang.\
Die binder los die simbool op en werk sy **`__DATA.__la_symbol_ptr`** -gleuf by. Die stub gebruik dan daardie opgeloste wyser tydens latere aanroepe; dit word nie in `__TEXT.__stub_helper` herskryf nie.<sup>[[5]](#references)</sup>

> [!TIP]
> Let egter daarop dat huidige dyld-weergawes alles as nie-lui laai.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Dyld-opkodes

Laastens moet **`dyld_stub_binder`** die aangeduide funksie vind en dit by die korrekte adres skryf sodat dit nie weer daarna hoef te soek nie. Hiervoor gebruik dit opkodes (’n eindige toestandsmasjien) binne dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[] argumentvektor

In macOS ontvang die hooffunksie eintlik 4 argumente in plaas van 3. Die vierde word apple genoem, en elke inskrywing het die vorm `key=value`. Byvoorbeeld:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> Teen die tyd dat hierdie waardes die hooffunksie bereik, is sensitiewe inligting reeds daaruit verwyder; anders sou dit ’n datalek gewees het.

dit is moontlik om al hierdie interessante waardes tydens ontfouting te sien voordat main binnegegaan word, met:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

Dit is ’n struktuur wat deur dyld uitgevoer word met inligting oor die dyld-toestand, wat in die [**bronkode**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h) gevind kan word, met inligting soos die weergawe, ’n wyser na die dyld_image_info-skikking, na dyld_image_notifier, of proc van die gedeelde kas ontkoppel is, of die libSystem-inisialiseerder geroep is, ’n wyser na dyld se eie Mach-opskrif, ’n wyser na die dyld-weergawestring...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>dyld-omgewingsveranderlikes

### <span class="translation-source-anchor" id="debug-dyld"></span>foutopsporing van dyld

Interessante omgewingsveranderlikes wat help om te verstaan wat dyld doen:

- **DYLD_PRINT_LIBRARIES**

Kontroleer elke biblioteek wat gelaai word:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

Kontroleer hoe elke biblioteek gelaai word:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

Druk ’n boodskap wanneer elke biblioteek se inisialiseerder loop:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Spoor die resolusie van looptydbiblioteke na

Vir ’n lansering waaroor jy beheer het, spoor ’n `@rpath`- of swakbiblioteekkandidaat na voordat jy ’n vervangende dylib plaas. `DYLD_PRINT_SEARCHING` rapporteer die paaie wat dyld oorweeg, terwyl `DYLD_PRINT_LIBRARIES` die beelde wys wat werklik gelaai is. `DYLD_PRINT_LOADERS` onderskei ’n `JustInTimeLoader` van ’n `PrebuiltLoader` en rapporteer die gebruik van ’n voorafgeboude laaierstel.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Soek die `LC_RPATH`-reël wat die beeld identifiseer wat ’n looptydpad verskaf het, en vergelyk dan die `possible path(...)`-kandidate met `found: dylib-from-disk`, `found: dylib-from-cache` of ’n verwerping. ’n Kandidaatpad is **nie** bewys dat die dylib gelaai is nie. Die eerste bruikbare skyfpad vóór die verwagte biblioteek is die een waarop jy skryftoegang en [beperkings op biblioteekvalidering](./#library-validation) moet toets.<sup>[[7]](#references)</sup>

’n Voorafgeboude laaier kan die aangetekende afhanklikheidsinligting hergebruik eerder as om ’n volledige padsoektog te herhaal. Skaars soekuitvoer is dus nie bewys dat ’n beeld geen afhanklikhede het nie; ondersoek sy laaikommando’s met `otool -l` en vergelyk die biblioteeklys.<sup>[[8]](#references)</sup> Hierdie diagnostiek vereis ook dyld se toestemming vir drukveranderlikes, en ’n beskermde teiken kan dit dus heeltemal ignoreer.<sup>[[2]](#references)</sup> Sien [Dylib-kaping](./#dylib-hijacking) vir die werklike voorvereistes vir ’n vervangingsbiblioteek.

### <span class="translation-source-anchor" id="others"></span>Ander

Sommige van die skakelaars hieronder is eie aan ouer dyld-weergawes. Kontroleer ondersteuning in die teikenweergawe eerder as om te aanvaar dat elke veranderlike steeds werk.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: Lui bindings word saam met nie-lui bindings opgelos
- `DYLD_DISABLE_PREFETCH`: Deaktiveer voorafhaal van \_\_DATA- en \_\_LINKEDIT-inhoud
- `DYLD_FORCE_FLAT_NAMESPACE`: Bindinge met ’n enkele vlak
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Resolusiepaaie
- `DYLD_INSERT_LIBRARIES`: Laai ’n spesifieke biblioteek
- `DYLD_PRINT_TO_FILE`: Skryf dyld-ontfouting na ’n lêer
- `DYLD_PRINT_APIS`: Druk libdyld-API-oproepe af
- `DYLD_PRINT_APIS_APP`: Druk libdyld-API-oproepe af wat deur die hoofprogram gemaak word
- `DYLD_PRINT_BINDINGS`: Druk simbole af wanneer hulle gebind word
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Druk swak simboolbindings af
- `DYLD_PRINT_CODE_SIGNATURES`: Druk bewerkings vir die registrasie van kodehandtekeninge af
- `DYLD_PRINT_DOFS`: Druk D-Trace-objekformaat-afdelings af wanneer dit gelaai word
- `DYLD_PRINT_ENV`: Druk die omgewing af wat dyld sien
- `DYLD_PRINT_INTERPOSING`: Druk interposisie-bewerkings af
- `DYLD_PRINT_LIBRARIES`: Druk gelaaide biblioteke af
- `DYLD_PRINT_OPTS`: Druk laaiopsies af
- `DYLD_PRINT_REBASINGS` (dyld2): Druk simbool-herbasisbewerkings af
- `DYLD_PRINT_RPATHS` (dyld2): Druk uitbreidings van `@rpath` af
- `DYLD_PRINT_SEGMENTS`: Druk karterings van Mach-O-segmente af
- `DYLD_PRINT_STATISTICS`: Druk tydsberekeningstatistieke af
- `DYLD_PRINT_STATISTICS_DETAILS`: Druk gedetailleerde tydsberekeningstatistieke af
- `DYLD_PRINT_WARNINGS`: Druk waarskuwingsboodskappe af
- `DYLD_SHARED_CACHE_DIR`: Pad om vir die gedeelde biblioteekkas te gebruik
- `DYLD_SHARED_REGION`: "gebruik", "privaat", "vermy"
- `DYLD_USE_CLOSURES`: Aktiveer sluitings

Dit is moontlik om meer te vind met iets soos:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Of laai die dyld-projek af vanaf [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) en voer dit binne die vouer uit:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [dyld — `dyld/dyldMain.cpp` (prosesbeginroete)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (proses-/sekuriteitsopstelling)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (kernelkant van `execve`, laai dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (`dyld_all_image_infos`-struktuur)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — binding van lui en nie-lui simboolwysers](https://github.com/meta/fishhook)
- [6] [dyld(1) — dinamiese skakelaar-diagnostiek](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — soektog na looptyd-biblioteekpaaie](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — voorafgeboude en net-betydse laaiers](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — verouderde diagnostiese veranderlikename](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
