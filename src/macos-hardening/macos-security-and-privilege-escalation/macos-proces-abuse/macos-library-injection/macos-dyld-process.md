# <span class="translation-source-anchor" id="macos-dyld-process"></span>Mchakato wa Dyld katika macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

**Sehemu halisi ya kuanzia** ya binary ya Mach-O ni kiunganishi kinachobadilika, kilichofafanuliwa katika `LC_LOAD_DYLINKER`, na kwa kawaida ni `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Kiunganishi hiki kinahitaji kupata maktaba zote zinazoweza kutekelezwa, kuziweka kwenye kumbukumbu na kuunganisha maktaba zote zisizo za uvivu. Ni baada tu ya mchakato huu ndipo sehemu ya kuanzia ya binary itatekelezwa.

Bila shaka, **`dyld`** haina vitegemezi vyovyote (hutumia syscalls na vipande vya libSystem).

> [!CAUTION]
> Ikiwa kiunganishi hiki kina athari ya kiusalama, kwa kuwa hutekelezwa kabla ya binary yoyote (hata zilizo na ruhusa za juu sana), ingewezekana **kupandisha viwango vya ruhusa**.

### <span class="translation-source-anchor" id="flow"></span>Mtiririko

Dyld itapakiwa na **`dyldboostrap::start`**, ambayo pia itapakia vitu kama vile **kinga ya stack canary**. Hii ni kwa sababu chaguo hili la kukokotoa litapokea katika vekta yake ya hoja ya **`apple`** hili na **thamani** nyingine **nyeti**.<sup>[[1]](#references)</sup>

**`dyls::_main()`** ndiyo sehemu ya kuanzia ya dyld, na kazi yake ya kwanza ni kuendesha `configureProcessRestrictions()`, ambayo kwa kawaida huzuia vigeu vya mazingira vya **`DYLD_*`** vilivyoelezwa katika:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Kisha hupanga akiba iliyoshirikiwa ya dyld, ambayo huunganisha mapema maktaba zote muhimu za mfumo, halafu hupanga maktaba ambazo binary hutegemea na kuendelea kwa kurudia hadi maktaba zote zinazohitajika zipakiwe. Kwa hiyo:

1. huanza kupakia maktaba zilizowekwa kwa kutumia `DYLD_INSERT_LIBRARIES` (ikiwa inaruhusiwa)
2. Kisha zile zilizohifadhiwa kwenye akiba iliyoshirikiwa
3. Kisha zile zilizoletwa
   1. Kisha huendelea kuleta maktaba kwa kurudia

Mara zote zinapopakiwa, **vianzilishi** vya maktaba hizi huendeshwa. Hivi huandikwa kwa kutumia **`__attribute__((constructor))`** , inayofafanuliwa katika `LC_ROUTINES[_64]` (sasa imeacha kutumika), au kwa kutumia kielekezi katika sehemu iliyowekewa alama ya `S_MOD_INIT_FUNC_POINTERS` (kwa kawaida: **`__DATA.__MOD_INIT_FUNC`**).

Vikamilishaji huandikwa kwa kutumia **`__attribute__((destructor))`** na hupatikana katika sehemu iliyowekewa alama ya `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Tazama pia: [Upakiaji wa Mach-O wa Kutafakari](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Vishina

Binary zote katika macOS zimeunganishwa kwa njia inayobadilika. Kwa hiyo, zina sehemu za vishina zinazosaidia binary kurukia msimbo sahihi kwenye mashine na mazingira tofauti. Dyld ndiyo ubongo unaohitaji kutatua anwani hizi binary inapotekelezwa (angalau zile zisizo za uvivu).

Baadhi ya sehemu za vishina katika binary:

- **`__TEXT.__[auth_]stubs`**: Vielekezi kutoka sehemu za `__DATA`
- **`__TEXT.__stub_helper`**: Msimbo mfupi unaoanzisha uunganishaji unaobadilika ukiwa na maelezo kuhusu chaguo la kukokotoa la kuita
- **`__DATA.__[auth_]got`**: Jedwali la Global Offset (anwani za functions zilizoagizwa, zinapotatuliwa, (hufungwa wakati wa kupakia kwa kuwa limewekewa alama ya flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`**: Viashiria vya alama visivyo vya uvivu (hufungwa wakati wa kupakia kwa kuwa vimewekewa alama ya flag `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`**: Viashiria vya alama vya uvivu (hufungwa wakati wa kufikiwa kwa mara ya kwanza)

> [!WARNING]
> Kumbuka kwamba viashiria vyenye kiambishi awali cha "auth\_" hutumia ufunguo mmoja wa usimbaji fiche ndani ya mchakato ili kuvilinda (PAC). Zaidi ya hayo, inawezekana kutumia agizo la arm64 `BLRA[A/B]` kuthibitisha kiashiria kabla ya kukifuata. Na RETA\[A/B] inaweza kutumika badala ya anwani ya RET.\
> Kwa kweli, msimbo katika **`__TEXT.__auth_stubs`** utatumia **`braa`** badala ya **`bl`** kuita function iliyoombwa ili kuthibitisha kiashiria.
>
> Pia kumbuka kwamba matoleo ya sasa ya dyld hupakia **kila kitu kama kisicho cha uvivu**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Kutafuta alama za uvivu

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Sehemu ya disassembly ya kuvutia:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

Inawezekana kuona kwamba kuruka ili kuita printf kunaelekea kwenye **`__TEXT.__stubs`**:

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

Katika disassembly ya sehemu ya **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

unaweza kuona kwamba **tunaruka hadi anwani ya GOT**, ambayo katika hali hii imetatuliwa bila uvivu na itakuwa na anwani ya function ya printf.

Katika hali nyingine, badala ya kuruka moja kwa moja hadi GOT, inaweza kuruka hadi **`__DATA.__la_symbol_ptr`** , ambayo itapakia thamani inayowakilisha function inayojaribu kupakia, kisha kuruka hadi **`__TEXT.__stub_helper`** , ambayo huruka hadi **`__DATA.__nl_symbol_ptr`** , ambayo ina anwani ya **`dyld_stub_binder`** , inayopokea kama vigezo nambari ya function na anwani.\
Binder hutatua alama na kusasisha nafasi yake ya **`__DATA.__la_symbol_ptr`** . Kisha stub hutumia kiashiria hicho kilichotatuliwa kwenye miito inayofuata; hakiandikwi upya katika `__TEXT.__stub_helper`.<sup>[[5]](#references)</sup>

> [!TIP]
> Hata hivyo, kumbuka kwamba matoleo ya sasa ya dyld hupakia kila kitu bila uvivu.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Opkodi za Dyld

Hatimaye, **`dyld_stub_binder`** inahitaji kutafuta function iliyoonyeshwa na kuiandika kwenye anwani inayofaa ili isihitaji kuitafuta tena. Ili kufanya hivyo hutumia opkodi (mashine ya hali zenye idadi finiti) ndani ya dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[] vekta ya hoja

Katika macOS, function kuu hupokea hoja 4 badala ya 3. Ya nne huitwa apple, na kila ingizo huwa katika umbo la `key=value`. Kwa mfano:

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
> Kufikia wakati thamani hizi zinafika kwenye function kuu, taarifa nyeti huwa tayari zimeondolewa, la sivyo kungekuwa na uvujaji wa data.

inawezekana kuona thamani hizi zote za kuvutia kwa kutatua hitilafu kabla ya kuingia kwenye main kwa kutumia:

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

Hii ni muundo unaotolewa na dyld wenye taarifa kuhusu hali ya dyld, unaoweza kupatikana katika [**msimbo wa chanzo**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h), ukiwa na taarifa kama vile toleo, kiashiria cha safu ya dyld_image_info, cha dyld_image_notifier, ikiwa proc imetenganishwa na akiba ya pamoja, ikiwa kianzishaji cha libSystem kimeitwa, kiashiria cha kichwa chake cha Mach cha dyls, kiashiria cha mfuatano wa toleo la dyld...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>Vigezo vya mazingira vya dyld

### <span class="translation-source-anchor" id="debug-dyld"></span>utatuzi wa hitilafu wa dyld

Vigezo vya mazingira vya kuvutia vinavyosaidia kuelewa dyld inafanya nini:

- **DYLD_PRINT_LIBRARIES**

Angalia kila maktaba inayopakiwa:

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

Angalia jinsi kila maktaba inavyopakiwa:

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

Chapisha taarifa kila kianzishaji cha maktaba kinapoanza kufanya kazi:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Fuatilia utatuzi wa maktaba wakati wa utekelezaji

Kwa uzinduzi unaoweza kuudhibiti, fuatilia mgombea wa `@rpath` au maktaba dhaifu kabla ya kuweka dylib mbadala. `DYLD_PRINT_SEARCHING` huripoti njia ambazo dyld huzingatia, ilhali `DYLD_PRINT_LIBRARIES` huonyesha picha zilizopakiwa kwa kweli. `DYLD_PRINT_LOADERS` hutofautisha `JustInTimeLoader` na `PrebuiltLoader`, na huripoti matumizi ya seti ya vipakiaji iliyojengwa awali.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Tafuta mstari wa `LC_RPATH` unaotambua picha iliyotoa njia ya uendeshaji, kisha linganisha wagombea wa `possible path(...)` na `found: dylib-from-disk`, `found: dylib-from-cache`, au kukataliwa. Njia inayowezekana **sio** uthibitisho kwamba dylib ilipakiwa. Njia ya kwanza ya diski inayoweza kutumika kabla ya maktaba iliyotarajiwa ndiyo ya kujaribu kama inaweza kuandikiwa na kama inakabiliwa na [vizuizi vya uthibitishaji wa maktaba](./#library-validation).<sup>[[7]](#references)</sup>

Kipakiaji kilichojengwa awali kinaweza kutumia tena taarifa zilizorekodiwa za utegemezi badala ya kurudia utafutaji kamili wa njia. Kwa hiyo, matokeo machache ya utafutaji si ushahidi kwamba picha haina vitegemezi; kagua amri zake za upakiaji kwa kutumia `otool -l` na ulinganishe orodha ya maktaba.<sup>[[8]](#references)</sup> Uchunguzi huu pia unahitaji ruhusa ya dyld ya vigezo vya uchapishaji, kwa hiyo lengwa lililolindwa linaweza kuzipuuza kabisa.<sup>[[2]](#references)</sup> Tazama [Utekaji wa Dylib](./#dylib-hijacking) kwa masharti halisi ya maktaba mbadala.

### <span class="translation-source-anchor" id="others"></span>Nyinginezo

Baadhi ya swichi zilizo hapa chini ni mahususi kwa matoleo ya zamani ya dyld. Hakikisha zinatumika kwenye toleo lengwa badala ya kudhani kwamba kila kigezo bado kinafanya kazi.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: Ufungamanisho wa uvivu hutatuliwa pamoja na ule usio wa uvivu
- `DYLD_DISABLE_PREFETCH`: Zima uchukuaji wa awali wa maudhui ya \_\_DATA na \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE`: Ufungamanisho wa ngazi moja
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Njia za utatuzi
- `DYLD_INSERT_LIBRARIES`: Pakia maktaba mahususi
- `DYLD_PRINT_TO_FILE`: Andika taarifa za utatuzi za dyld kwenye faili
- `DYLD_PRINT_APIS`: Chapisha miito ya API ya libdyld
- `DYLD_PRINT_APIS_APP`: Chapisha miito ya API ya libdyld iliyofanywa na programu kuu
- `DYLD_PRINT_BINDINGS`: Chapisha alama zinapounganishwa
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Chapisha miunganisho ya alama dhaifu
- `DYLD_PRINT_CODE_SIGNATURES`: Chapisha shughuli za usajili wa saini za msimbo
- `DYLD_PRINT_DOFS`: Chapisha sehemu za umbizo la vitu vya D-Trace zinapopakiwa
- `DYLD_PRINT_ENV`: Chapisha mazingira yanayoonekana kwa dyld
- `DYLD_PRINT_INTERPOSING`: Chapisha shughuli za uingiliaji
- `DYLD_PRINT_LIBRARIES`: Chapisha maktaba zilizopakiwa
- `DYLD_PRINT_OPTS`: Chapisha chaguo za upakiaji
- `DYLD_PRINT_REBASINGS` (dyld2): Chapisha shughuli za kuweka upya anwani za alama
- `DYLD_PRINT_RPATHS` (dyld2): Chapisha upanuzi wa `@rpath`
- `DYLD_PRINT_SEGMENTS`: Chapisha upangaji wa sehemu za Mach-O kwenye kumbukumbu
- `DYLD_PRINT_STATISTICS`: Chapisha takwimu za muda
- `DYLD_PRINT_STATISTICS_DETAILS`: Chapisha takwimu za kina za muda
- `DYLD_PRINT_WARNINGS`: Chapisha ujumbe wa maonyo
- `DYLD_SHARED_CACHE_DIR`: Njia ya kutumia kwa akiba ya maktaba zinazoshirikiwa
- `DYLD_SHARED_REGION`: "tumia", "faragha", "epuka"
- `DYLD_USE_CLOSURES`: Washa closures

Inawezekana kupata zaidi kwa kutumia kitu kama:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Au kupakua mradi wa dyld kutoka [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) na kutekeleza ndani ya folda:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [dyld — `dyld/dyldMain.cpp` (mchakato wa kuanzisha mchakato)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (usanidi wa mchakato/usalama)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (upande wa kernel wa `execve`, kupakia dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (muundo wa `dyld_all_image_infos`)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — uunganishaji wa vielekezi vya alama za lazy na non-lazy](https://github.com/meta/fishhook)
- [6] [dyld(1) — uchunguzi wa kiunganishi kinachobadilika](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — utafutaji wa njia za maktaba wakati wa utekelezaji](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — vipakiaji vilivyojengwa mapema na vya wakati halisi](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — majina ya vigezo vya uchunguzi vya urithi](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
