# <span class="translation-source-anchor" id="macos-library-injection"></span>Kuingiza Maktaba kwenye macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Msimbo wa **dyld ni chanzo huria** na unaweza kupatikana katika [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), na unaweza kupakuliwa kama faili la tar kwa kutumia **URL kama** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Mchakato wa Dyld**

Angalia jinsi Dyld inavyopakia maktaba ndani ya faili za binary katika:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Tazama pia: [Upakiaji wa Mach-O kwa Njia ya Reflective](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Hii ni kama [**LD_PRELOAD kwenye Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Inaruhusu kubainisha maktaba iliyo kwenye njia fulani ambayo mchakato utakaotekelezwa utaipakia (ikiwa env var imewezeshwa)<sup>[[4]](#references)</sup>

Mbinu hii pia inaweza **kutumika kama mbinu ya ASEP** kwa kuwa kila programu iliyosakinishwa ina plist inayoitwa "Info.plist" inayoruhusu **kuweka vigeu vya mazingira** kwa kutumia ufunguo unaoitwa `LSEnvironmental`.

> [!TIP]
> Tangu 2012 **Apple imepunguza kwa kiasi kikubwa uwezo** wa **`DYLD_INSERT_LIBRARIES`**. Mchakato huchukuliwa kuwa **umewekewa vizuizi** — na kisha `dyld` huondoa kila kigeu cha `DYLD_*` kwenye mazingira yake — ikiwa mojawapo ya masharti haya yanatimia:
>
> - Faili ya binary ni `setuid/setgid`
> - Mach-O ina sehemu ya **`__RESTRICT/__restrict`**
> - Faili ya binary imesainiwa kwa hardened runtime na AMFI haiipi ruhusa za "path/print variables", yaani, haina [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Kagua **entitlements** za faili ya binary kwa kutumia: `codesign -dv --entitlements :- </path/to/bin>`
>
> Katika `dyld` ya sasa, uamuzi huu haufanywi tena na `dyld` pekee: `ProcessConfig::Security::Security()` huiuliza **AMFI** kupitia `amfi_check_dyld_policy_self()` na kisha huita `pruneEnvVars()`. Msimbo husika umeelezwa hatua kwa hatua katika [Kuondoa vigeu vya mazingira vya `DYLD_*`](#prune-dyld_-env-variables) hapa chini.

### <span class="translation-source-anchor" id="library-validation"></span>Uthibitishaji wa Maktaba

Hata kama faili ya binary inaruhusu kigeu cha mazingira cha **`DYLD_INSERT_LIBRARIES`**, haitapakia maktaba maalum ikiwa inathibitisha saini ya maktaba hiyo.

Ili kupakia maktaba maalum, faili ya binary inahitaji kuwa na **mojawapo ya entitlements zifuatazo**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

au faili ya binary **haipaswi** kuwa na **alama ya hardened runtime** au **alama ya library validation**.

Unaweza kuangalia kama faili ya binary ina **hardened runtime** kwa kutumia `codesign --display --verbose <bin>` na kukagua alama ya runtime katika **`CodeDirectory`**, kama hivi: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Unaweza pia kupakia maktaba ikiwa **imesainiwa kwa cheti kilekile kilichotumika kusaini faili ya binary**.

Pata mfano wa jinsi ya kutumia vibaya mbinu hii na uangalie vizuizi katika:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Utekaji wa Dylib

> [!CAUTION]
> Kumbuka kwamba **vizuizi vya Library Validation vilivyotajwa awali vinatumika pia** wakati wa kufanya mashambulizi ya utekaji wa Dylib.

Kama ilivyo kwenye Windows, kwenye macOS unaweza **kuteka dylib** ili kufanya **programu zitekeleze msimbo wowote**. Ukiwa na akaunti ya mtumiaji wa kawaida, huenda hili lisiwezekane, kwa sababu kuandika ndani ya kifurushi cha `.app` ili kuteka maktaba kunaweza kuhitaji ruhusa ya TCC.\
Hata hivyo, namna programu za **macOS** **zinavyopakia** maktaba ina **vizuizi vingi zaidi** kuliko ilivyo kwenye Windows. Watengenezaji wa programu hasidi bado wanaweza kutumia mbinu hii kwa **kujificha**, lakini uwezekano wa kuitumia vibaya kuongeza haki za ufikiaji ni mdogo zaidi.

Kwanza, ni **jambo la kawaida zaidi** kukuta kwamba **faili za binary za MacOS zinaonyesha njia kamili** za maktaba za kupakiwa. Pili, **MacOS haitafuti kamwe** maktaba katika folda zilizo kwenye **$PATH**.

Sehemu **kuu** ya **msimbo** inayohusiana na utendaji huu iko katika **`ImageLoader::recursiveLoadLibraries`** ndani ya `ImageLoader.cpp`.

Kuna **aina 4 tofauti za amri za header** ambazo faili ya binary ya macho inaweza kutumia kupakia maktaba:

- Amri ya **`LC_LOAD_DYLIB`** ndiyo amri ya kawaida ya kupakia dylib.
- Amri ya **`LC_LOAD_WEAK_DYLIB`** hufanya kazi kama ile iliyotangulia, lakini ikiwa dylib haipatikani, utekelezaji huendelea bila hitilafu yoyote.
- Amri ya **`LC_REEXPORT_DYLIB`** hupitisha (au kusafirisha tena) alama kutoka maktaba nyingine.
- Amri ya **`LC_LOAD_UPWARD_DYLIB`** hutumika wakati maktaba mbili zinategemeana (hii huitwa _upward dependency_).

Hata hivyo, kuna **aina 2 za utekaji wa dylib**:

- **Maktaba zilizounganishwa kwa udhaifu ambazo hazipo**: Hii inamaanisha kuwa programu itajaribu kupakia maktaba ambayo haipo, iliyosanidiwa kwa **LC_LOAD_WEAK_DYLIB**. Kisha, **mshambuliaji akiweka dylib mahali inapotarajiwa kuwa, itapakiwa**.
  - Ukweli kwamba kiungo ni cha “udhaifu” unamaanisha kuwa programu itaendelea kufanya kazi hata kama maktaba haipatikani.
  - **Msimbo unaohusiana** na hili upo katika fungsi ya `ImageLoaderMachO::doGetDependentLibraries` ndani ya `ImageLoaderMachO.cpp`, ambapo `lib->required` huwa `false` tu wakati `LC_LOAD_WEAK_DYLIB` ni true.
  - **Tafuta maktaba zilizounganishwa kwa udhaifu** katika faili za binary kwa kutumia (baadaye kuna mfano wa jinsi ya kuunda maktaba za hijacking):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Imesanidiwa kwa @rpath**: Faili za binary za Mach-O zinaweza kuwa na amri **`LC_RPATH`** na **`LC_LOAD_DYLIB`**. Kulingana na **thamani** za amri hizo, **maktaba** **zitapakiwa** kutoka **saraka tofauti**.
  - **`LC_RPATH`** ina njia za baadhi ya folda zinazotumiwa na faili ya binary kupakia maktaba.
  - **`LC_LOAD_DYLIB`** ina njia za maktaba maalumu za kupakia. Njia hizi zinaweza kuwa na **`@rpath`**, ambayo **itabadilishwa** na thamani zilizo katika **`LC_RPATH`**. Ikiwa kuna njia kadhaa katika **`LC_RPATH`**, kila moja itatumika kutafuta maktaba ya kupakia. Mfano:
    - Ikiwa **`LC_LOAD_DYLIB`** ina `@rpath/library.dylib` na **`LC_RPATH`** ina `/application/app.app/Contents/Framework/v1/` na `/application/app.app/Contents/Framework/v2/`, folda zote mbili zitatumika kupakia `library.dylib`**.** Ikiwa maktaba haipo katika `[...]/v1/`, mshambuliaji anaweza kuiweka hapo ili kuteka nyara upakiaji wa maktaba iliyo katika `[...]/v2/`, kwa kuwa mpangilio wa njia katika **`LC_LOAD_DYLIB`** unafuatwa.
  - **Tafuta njia za rpath na maktaba** katika faili za binary kwa kutumia: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Ni **njia** ya saraka iliyo na **faili kuu inayotekelezeka**.
>
> **`@loader_path`**: Ni **njia** ya **saraka** iliyo na **faili ya binary ya Mach-O** yenye amri ya kupakia.
>
> - Inapotumiwa katika faili inayotekelezeka, **`@loader_path`** kwa vitendo ni **sawa** na **`@executable_path`**.
> - Inapotumiwa katika **dylib**, **`@loader_path`** hutoa **njia** ya **dylib** hiyo.

Njia ya **kupandisha marupurupu** kwa kutumia vibaya utendaji huu ingekuwa katika hali adimu ambapo **programu** inayotekelezwa **na** **root** **inatafuta** **maktaba fulani katika folda ambayo mshambuliaji ana ruhusa ya kuandika.**

> [!TIP]
> **Kichanganuzi** kizuri cha kutafuta **maktaba zinazokosekana** katika programu ni [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) au [**toleo la CLI**](https://github.com/pandazheng/DylibHijack).\
> **Ripoti yenye maelezo ya kiufundi** nzuri kuhusu mbinu hii inaweza kupatikana [**hapa**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Mfano**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Kuteka Nyara Dlopen

> [!CAUTION]
> Kumbuka kwamba **vizuizi vya awali vya Library Validation vinatumika pia** katika kutekeleza mashambulizi ya kuteka nyara Dlopen.

Kutoka **`man dlopen`**:

- Wakati njia **haina herufi ya mkato** (yaani, ni jina la mwisho la faili pekee), **dlopen() itafanya utafutaji**. Ikiwa **`$DYLD_LIBRARY_PATH`** iliwekwa wakati wa kuanzisha programu, dyld kwanza **itatafuta katika saraka hiyo**. Kisha, ikiwa faili ya mach-o inayofanya mwito au faili kuu inayotekelezeka imebainisha **`LC_RPATH`**, dyld **itatafuta katika** saraka hizo. Baadaye, ikiwa mchakato **haujawekewa vizuizi**, dyld itatafuta katika **saraka ya sasa ya kazi**. Mwishowe, kwa faili za zamani zinazotekelezeka, dyld itajaribu njia mbadala. Ikiwa **`$DYLD_FALLBACK_LIBRARY_PATH`** iliwekwa wakati wa kuanzisha programu, dyld itatafuta katika **saraka hizo**; vinginevyo, dyld itatafuta katika **`/usr/local/lib/`** (ikiwa mchakato haujawekewa vizuizi), kisha katika **`/usr/lib/`** (taarifa hii ilichukuliwa kutoka **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(ikiwa haijawekewa vizuizi)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (ikiwa haijawekewa vizuizi)
  6. `/usr/lib/`

> [!CAUTION]
> Ikiwa jina halina mikato, kungekuwa na njia 2 za kufanya hijacking:
>
> - Ikiwa **`LC_RPATH`** yoyote **inaruhusu kuandikwa** (lakini sahihi hukaguliwa, kwa hiyo ili hili lifanikiwe, faili inayotekelezeka pia lazima isiwe imewekewa vizuizi)
> - Ikiwa faili inayotekelezeka **haijawekewa vizuizi**, basi inawezekana kupakia kitu kutoka CWD (au kutumia vibaya mojawapo ya env variables zilizotajwa)

- Wakati njia **inaonekana kama njia ya framework** (k.m. `/stuff/foo.framework/foo`), ikiwa **`$DYLD_FRAMEWORK_PATH`** iliwekwa wakati wa kuanzisha programu, dyld kwanza itatafuta katika saraka hiyo **sehemu ya njia ya framework** (k.m. `foo.framework/foo`). Kisha, dyld itajaribu **njia iliyotolewa kama ilivyo** (ikitumia saraka ya sasa ya kazi kwa njia za relative). Mwishowe, kwa faili za zamani zinazotekelezeka, dyld itajaribu njia mbadala. Ikiwa **`$DYLD_FALLBACK_FRAMEWORK_PATH`** iliwekwa wakati wa kuanzisha programu, dyld itatafuta katika saraka hizo. Vinginevyo, itatafuta katika **`/Library/Frameworks`** (kwenye macOS ikiwa mchakato haujawekewa vizuizi), kisha **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. njia iliyotolewa (ikitumia saraka ya sasa ya kazi kwa njia za relative ikiwa haijawekewa vizuizi)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (ikiwa haijawekewa vizuizi)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Ikiwa ni njia ya framework, njia ya kufanya hijacking ingekuwa:
>
> - Ikiwa mchakato **haujawekewa vizuizi**, kutumia vibaya **njia ya relative kutoka CWD** au env variables zilizotajwa (ingawa haijasemwa kwenye nyaraka, ikiwa mchakato umewekewa vizuizi, env vars za DYLD\_\* huondolewa)

- Wakati njia **ina alama ya mkato lakini si njia ya framework** (yaani, njia kamili au njia isiyokamilika kuelekea dylib), dlopen() kwanza hutafuta katika **`$DYLD_LIBRARY_PATH`** (ikiwa imewekwa), kwa kutumia sehemu ya mwisho ya njia. Kisha, dyld **hujaribu njia iliyotolewa** (ikitumia saraka ya sasa ya kazi kwa njia za jamaa, lakini kwa michakato isiyo na vizuizi pekee). Mwishowe, kwa faili za utekelezaji za zamani, dyld hujaribu maeneo mbadala. Ikiwa **`$DYLD_FALLBACK_LIBRARY_PATH`** iliwekwa wakati wa kuanzisha, dyld hutafuta katika saraka hizo; vinginevyo, dyld hutafuta katika **`/usr/local/lib/`** (ikiwa mchakato hauna vizuizi), kisha katika **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. njia iliyotolewa (ikitumia saraka ya sasa ya kazi kwa njia za jamaa ikiwa hakuna vizuizi)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (ikiwa hakuna vizuizi)
  5. `/usr/lib/`

> [!CAUTION]
> Ikiwa jina lina alama za mkato na si framework, njia ya kuliteka ingekuwa:
>
> - Ikiwa faili ya utekelezaji **haina vizuizi**, inawezekana kupakia kitu kutoka CWD au `/usr/local/lib` (au kwa kutumia vibaya mojawapo ya environment variables zilizotajwa)

> [!TIP]
> Kumbuka: Hakuna faili **zozote** za usanidi za **kudhibiti utafutaji wa dlopen**.
>
> Kumbuka: Ikiwa faili kuu ya utekelezaji ni **faili ya utekelezaji ya set\[ug]id au imesainiwa kwa codesign ikiwa na entitlements**, basi **environment variables zote hupuuzwa**, na ni njia kamili pekee inayoweza kutumika ([angalia vizuizi vya DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) kwa maelezo zaidi)
>
> Kumbuka: Apple platforms hutumia faili za "universal" kuunganisha maktaba za 32-bit na 64-bit. Hii inamaanisha kuwa **hakuna njia tofauti za utafutaji za 32-bit na 64-bit**.
>
> Kumbuka: Kwenye Apple platforms, dylib nyingi za OS **zimeunganishwa kwenye dyld cache** na hazipo kwenye diski. Kwa hiyo, kuita **`stat()`** ili kuangalia mapema kama dylib ya OS ipo **hakutafanya kazi**. Hata hivyo, **`dlopen_preflight()`** hutumia hatua zilezile zinazotumiwa na **`dlopen()`** kupata faili ya mach-o inayoendana.

**Kagua njia**

Hebu tukague chaguo zote kwa kutumia code ifuatayo:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

Ukiikusanya na kuiendesha, unaweza kuona **mahali ambapo kila maktaba ilitafutwa bila mafanikio**. Pia, unaweza **kuchuja kumbukumbu za FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Utekaji wa Njia Linganishi

Ikiwa **programu inayotekelezeka yenye haki za juu** (kama programu ya SUID au programu inayotekelezeka yenye entitlements zenye nguvu) **inapakia maktaba kwa kutumia njia linganishi** (kwa mfano, kwa kutumia `@executable_path` au `@loader_path`) na **Library Validation imezimwa**, huenda ikawezekana kuhamisha programu hiyo inayotekelezeka hadi mahali ambapo mshambuliaji anaweza **kurekebisha maktaba inayopakiwa kupitia njia linganishi**, na kutumia hali hiyo kuingiza msimbo kwenye mchakato.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Ondoa vigeu vya mazingira vya `DYLD_*`

Matoleo ya zamani ya `dyld` (`dyld2.cpp`) yalifanya uamuzi huu ndani ya mchakato kwa kutumia `issetugid()`, `hasRestrictedSegment()` na `csops(CS_OPS_STATUS)`. Katika **`dyld` ya sasa, uamuzi huo umekabidhiwa kwa AMFI**, na msimbo wake uko katika `ProcessConfig::Security::Security()` ndani ya `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

Mambo mawili yanayofaa kubainishwa kutokana na hili:

- Uondoaji hutokea tu kwenye **macOS / Mac Catalyst / DriverKit** — na tu ikiwa AMFI haikuidhinisha **hata moja** kati ya `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Swali kwa AMFI hupewa sifa za faili tekelezi yenyewe:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

ambapo `isRestricted()` ni ukaguzi wa segment ya `__RESTRICT` kihalisi (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Kisha `pruneEnvVars()` huondoa **kila** kigeu ambacho jina lake huanza na `DYLD_` na kusogeza chini vigezo vya `apple[]`, ili michakato inayozalishwa na mchakato wenye vizuizi isiweze kuvirithi pia:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> Matokeo ya kiutendaji: **`DYLD_*` huondolewa mchakato unapokuwa umewekewa vizuizi** — kwa sababu ya setuid/setgid, sehemu ya `__RESTRICT/__restrict`, au binaries zenye hardened runtime au entitlements ambazo AMFI inakataa kuzipa alama za path/print. Ikiwa badala yake mchakato una **library validation** (`CS_REQUIRE_LV`) pekee, vigeu hivyo hubaki, lakini dylib iliyoingizwa lazima iwe imesainiwa kwa **Team ID ileile** (au na Apple), kwa hivyo unahitaji mojawapo ya entitlements zinazozima library validation ili uweze kuingiza msimbo.

Kwa kuwa uamuzi sasa unafanywa na AMFI, njia ya haraka zaidi ya kujua binary fulani itaruhusiwa kufanya nini ni kuangalia mambo ambayo AMFI hutegemea — entitlements na alama za usaini — badala ya kuangalia `dyld` yenyewe:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Angalia Vizuizi

### SUID & SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Sehemu ya `__RESTRICT` yenye segment `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Mazingira ya utekelezaji yaliyoimarishwa

Unda cheti kipya katika Keychain na ukitumie kusaini faili la binary:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> Kumbuka kwamba hata kama kuna binaries zilizosainiwa zenye flags **`0x0(none)`**, zinaweza kupata flag ya **`CS_RESTRICT`** wakati wa utekelezaji, na kwa hiyo mbinu hii haitafanya kazi kwa binaries hizo.
>
> Unaweza kuangalia kama proc ina flag hii kwa kutumia (pata [**csops hapa**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> na kisha angalia ikiwa flag ya 0x800 imewashwa.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (ukaguzi wa `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (uanzishaji wa mchakato na uingizaji wa maktaba)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
