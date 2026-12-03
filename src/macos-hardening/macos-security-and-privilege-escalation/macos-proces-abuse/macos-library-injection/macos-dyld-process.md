# <span class="translation-source-anchor" id="macos-dyld-process"></span>Dyld proces u macOS-u

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

Prava **ulazna tačka** Mach-o binarne datoteke je dinamički povezivač, definisan u `LC_LOAD_DYLINKER`, obično `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Ovaj povezivač mora da pronađe sve izvršne biblioteke, mapira ih u memoriju i poveže sve biblioteke koje nisu lenjo učitane. Tek nakon ovog procesa izvršava se ulazna tačka binarne datoteke.

Naravno, **`dyld`** nema nikakve zavisnosti (koristi sistemske pozive i delove biblioteke libSystem).

> [!CAUTION]
> Ako ovaj povezivač sadrži neku ranjivost, pošto se izvršava pre pokretanja bilo koje binarne datoteke (čak i onih sa visokim privilegijama), bilo bi moguće **eskalirati privilegije**.

### <span class="translation-source-anchor" id="flow"></span>Tok

Dyld učitava **`dyldboostrap::start`**, koji takođe učitava stvari poput **kanarinca steka**. To je zato što ova funkcija u svom vektoru argumenata **`apple`** prima ovu i druge **osetljive** **vrednosti**.<sup>[[1]](#references)</sup>

**`dyls::_main()`** je ulazna tačka dyld-a, a njegov prvi zadatak je da pokrene `configureProcessRestrictions()`, koja obično ograničava promenljive okruženja **`DYLD_*`** , objašnjene u:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Zatim mapira deljenu keš-memoriju dyld-a, koja unapred povezuje sve važne sistemske biblioteke, a potom mapira biblioteke od kojih binarna datoteka zavisi i rekurzivno nastavlja sve dok se ne učitaju sve potrebne biblioteke. Dakle:

1. počinje da učitava umetnute biblioteke pomoću `DYLD_INSERT_LIBRARIES` (ako je dozvoljeno)
2. Zatim one iz deljene keš-memorije
3. Zatim uvezene biblioteke
   1. Zatim nastavlja da rekurzivno uvozi biblioteke

Kada se sve učitaju, pokreću se **inicijalizatori** ovih biblioteka. Oni se definišu pomoću **`__attribute__((constructor))`** , navedenog u `LC_ROUTINES[_64]` (sada zastarelom), ili pomoću pokazivača u odeljku označenom sa `S_MOD_INIT_FUNC_POINTERS` (obično: **`__DATA.__MOD_INIT_FUNC`**).

Terminatori se definišu pomoću **`__attribute__((destructor))`** i nalaze se u odeljku označenom sa `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Pogledajte i: [Reflektivno učitavanje Mach-O-a](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Stubovi

Sve binarne datoteke u macOS-u dinamički su povezane. Zato sadrže neke odeljke stubova koji pomažu binarnoj datoteci da skoči na odgovarajući kod na različitim mašinama i u različitim kontekstima. Kada se binarna datoteka pokrene, dyld je taj koji treba da razreši ove adrese (barem one koje nisu lenjo učitane).

Neki odeljci stubova u binarnoj datoteci:

- **`__TEXT.__[auth_]stubs`**: Pokazivači iz odeljaka `__DATA`
- **`__TEXT.__stub_helper`**: Mali kod koji poziva dinamičko povezivanje i sadrži informacije o funkciji koju treba pozvati
- **`__DATA.__[auth_]got`**: Табела глобалних помераја (адресе увезених функција, када се разреши, (повезују се при учитавању јер су означене заставицом `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`**: Показивачи на нележерне симболе (повезују се при учитавању јер су означени заставицом `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`**: Показивачи на лење симболе (повезују се при првом приступу)

> [!WARNING]
> Имајте у виду да показивачи са префиксом „auth\_“ користе један кључ за шифровање унутар процеса да би се заштитили (PAC). Штавише, могуће је користити arm64 инструкцију `BLRA[A/B]` за проверу показивача пре његовог праћења. А RETA\[A/B] се може користити уместо RET адресе.\
> Заправо, код у **`__TEXT.__auth_stubs`** користиће **`braa`** уместо **`bl`** да би позвао тражену функцију и аутентификовао показивач.
>
> Такође имајте у виду да тренутне верзије dyld учитавају **све као нележерно**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Проналажење лењих симбола

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Занимљив део асемблерског кода:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

Може се видети да се скок за позивање printf-а упућује на **`__TEXT.__stubs`**:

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

У дисасемблираном одељку **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

можете видети да **скачемо на адресу GOT-а**, која је у овом случају разрешена као нележерна и садржаће адресу функције printf.

У другим случајевима, уместо директног скока на GOT, могло би се скочити на **`__DATA.__la_symbol_ptr`** , који ће учитати вредност која представља функцију коју покушава да учита, затим скочити на **`__TEXT.__stub_helper`** , који скаче на **`__DATA.__nl_symbol_ptr`** , који садржи адресу **`dyld_stub_binder`** , која као параметре узима број функције и адресу.\
Повезивач разрешава симбол и ажурира његов слот у **`__DATA.__la_symbol_ptr`** . Затим стуб користи тај разрешени показивач у наредним позивима; он се не преписује у `__TEXT.__stub_helper`.<sup>[[5]](#references)</sup>

> [!TIP]
> Међутим, имајте у виду да тренутне верзије dyld учитавају све као нележерно.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>dyld опкодови

На крају, **`dyld_stub_binder`** мора да пронађе наведену функцију и упише је на одговарајућу адресу, како је не би поново тражио. У ту сврху користи опкодове (коначни аутомат стања) у оквиру dyld-а.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[]вектор аргумената

У macOS-у главна функција заправо прима 4 аргумента уместо 3. Четврти се зове apple, а сваки унос је у облику `key=value`. На пример:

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
> Док ове вредности стигну до главне функције, осетљиви подаци су већ уклоњени из њих; у супротном би дошло до цурења података.

могуће је видети све ове занимљиве вредности током отклањања грешака, пре уласка у main:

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

Ово је структура коју извози dyld и која садржи информације о стању dyld-а; оне се могу пронаћи у [**изворном коду**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h), а обухватају верзију, показивач на низ dyld_image_info, на dyld_image_notifier, информацију о томе да ли је процес одвојен од дељеног кеша, да ли је покренут иницијализатор libSystem-а, показивач на сопствено Mach zaglavlje dyld-а, показивач на ниску верзије dyld-а...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>променљиве окружења dyld-а

### <span class="translation-source-anchor" id="debug-dyld"></span>отклањање грешака у dyld-у

Занимљиве променљиве окружења које помажу да се разуме шта dyld ради:

- **DYLD_PRINT_LIBRARIES**

Проверите сваку учитану библиотеку:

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

Проверите како се учитава свака библиотека:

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

Прикажите када се покреће иницијализатор сваке библиотеке:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Праћење разрешавања библиотека током извршавања

Приликом покретања које можете да контролишете, пратите кандидата за `@rpath` или слабу библиотеку пре него што поставите заменску dylib библиотеку. `DYLD_PRINT_SEARCHING` приказује путање које dyld разматра, док `DYLD_PRINT_LIBRARIES` приказује стварно учитане слике. `DYLD_PRINT_LOADERS` разликује `JustInTimeLoader` од `PrebuiltLoader` и приказује да ли се користи унапред изграђен скуп учитавача.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Потражите ред `LC_RPATH` који означава слику из које потиче путања за претрагу, а затим упоредите кандидате `possible path(...)` са резултатима `found: dylib-from-disk`, `found: dylib-from-cache` или одбијањем. Путања кандидата **није** доказ да је dylib библиотека учитана. Прву употребљиву путању на диску пре очекиване библиотеке треба проверити у погледу дозволе за писање и [ограничења провере библиотека](./#library-validation).<sup>[[7]](#references)</sup>

Унапред изграђен учитавач може поново да користи забележене информације о зависностима, уместо да поново претражује све путање. Зато оскудан излаз претраге не доказује да слика нема зависности; прегледајте њене команде за учитавање помоћу `otool -l` и упоредите списак библиотека.<sup>[[8]](#references)</sup> Ова дијагностика такође захтева дозволу dyld-а за променљиве за испис, тако да их заштићени циљ може у потпуности игнорисати.<sup>[[2]](#references)</sup> Погледајте [отимање dylib библиотека](./#dylib-hijacking) за стварне предуслове за заменску библиотеку.

### <span class="translation-source-anchor" id="others"></span>Остало

Неки од доленаведених прекидача доступни су само у старијим издањима dyld-а. Проверите да ли су подржани у циљној верзији, уместо да претпоставите да свака променљива и даље ради.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: Лења повезивања се разрешавају заједно са не-лењим повезивањима
- `DYLD_DISABLE_PREFETCH`: Онемогућава унапред учитавање садржаја \_\_DATA и \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE`: Повезивања у једнонивоском простору имена
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Putanje razrešavanja
- `DYLD_INSERT_LIBRARIES`: Učitaj određenu biblioteku
- `DYLD_PRINT_TO_FILE`: Upisuj informacije za otklanjanje grešaka u dyld-u u datoteku
- `DYLD_PRINT_APIS`: Ispisuj pozive API-ja libdyld-a
- `DYLD_PRINT_APIS_APP`: Ispisuj pozive API-ja libdyld-a koje obavlja glavni program
- `DYLD_PRINT_BINDINGS`: Ispisuj simbole prilikom povezivanja
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Ispisuj povezivanja slabih simbola
- `DYLD_PRINT_CODE_SIGNATURES`: Ispisuj operacije registracije potpisa koda
- `DYLD_PRINT_DOFS`: Ispisuj odeljke objektnog formata D-Trace-a prilikom učitavanja
- `DYLD_PRINT_ENV`: Ispisuj okruženje koje dyld vidi
- `DYLD_PRINT_INTERPOSING`: Ispisuj operacije presretanja
- `DYLD_PRINT_LIBRARIES`: Ispisuj učitane biblioteke
- `DYLD_PRINT_OPTS`: Ispisuj opcije učitavanja
- `DYLD_PRINT_REBASINGS` (dyld2): Ispisuj operacije promene bazne adrese simbola
- `DYLD_PRINT_RPATHS` (dyld2): Ispisuj proširenja putanje `@rpath`
- `DYLD_PRINT_SEGMENTS`: Ispisuj mapiranja Mach-O segmenata
- `DYLD_PRINT_STATISTICS`: Ispisuj statistiku vremena izvršavanja
- `DYLD_PRINT_STATISTICS_DETAILS`: Ispisuj detaljnu statistiku vremena izvršavanja
- `DYLD_PRINT_WARNINGS`: Ispisuj poruke upozorenja
- `DYLD_SHARED_CACHE_DIR`: Putanja do keša deljenih biblioteka
- `DYLD_SHARED_REGION`: „use“, „private“, „avoid“
- `DYLD_USE_CLOSURES`: Omogući zatvaranja

Više informacija možete pronaći, na primer, ovako:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Ili preuzimanjem projekta dyld sa adrese [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) i pokretanjem komande unutar fascikle:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [dyld — `dyld/dyldMain.cpp` (putanja pokretanja procesa)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (konfiguracija procesa i bezbednosti)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (strana jezgra za `execve`, učitavanje dyld-a)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (struktura `dyld_all_image_infos`)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — povezivanje lenjih i nelenjih pokazivača simbola](https://github.com/meta/fishhook)
- [6] [dyld(1) — dijagnostika dinamičkog povezivača](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — pretraga putanja biblioteka tokom izvršavanja](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — unapred izgrađeni i učitavači u trenutku izvršavanja](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — nazivi zastarelih dijagnostičkih promenljivih](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
