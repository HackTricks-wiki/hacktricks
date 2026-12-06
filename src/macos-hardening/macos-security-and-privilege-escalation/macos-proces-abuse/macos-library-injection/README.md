# <span class="translation-source-anchor" id="macos-library-injection"></span>Uingizaji wa Maktaba kwenye macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Msimbo wa **dyld ni chanzo huria** na unapatikana katika [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), na unaweza kupakua tarball kwa kutumia **URL kama** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Mchakato wa Dyld**

Angalia jinsi Dyld inavyopakia maktaba ndani ya faili za binary katika:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Tazama pia: [Upakiaji wa Mach-O wa Kutafakari](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Hii ni kama [**LD_PRELOAD kwenye Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Inakuruhusu kubainisha kuwa mchakato utakapotekelezwa upakie maktaba mahususi kutoka kwenye njia fulani (ikiwa kigezo cha mazingira kimewashwa)<sup>[[4]](#references)</sup>

Mbinu hii pia inaweza **kutumika kama mbinu ya ASEP** , kwa kuwa kila programu iliyosakinishwa ina plist inayoitwa "Info.plist" inayowezesha **kuweka vigezo vya mazingira** kwa kutumia ufunguo unaoitwa `LSEnvironmental`.

> [!TIP]
> Tangu 2012 **Apple imepunguza kwa kiasi kikubwa uwezo** wa **`DYLD_INSERT_LIBRARIES`**. Mchakato huhesabiwa kuwa **umewekewa vikwazo** — kisha `dyld` hufuta kila kigezo cha `DYLD_*` kutoka kwenye mazingira yake — iwapo mojawapo ya yafuatayo yatatimia:
>
> - Faili ya binary ni `setuid/setgid`
> - Mach-O ina sehemu ya **`__RESTRICT/__restrict`**
> - Faili ya binary imetiwa saini kwa runtime iliyoimarishwa na AMFI haijaipa ruhusa za "path/print variables", yaani haina [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Kagua **entitlements** za faili ya binary kwa kutumia: `codesign -dv --entitlements :- </path/to/bin>`
>
> Katika `dyld` ya sasa, hili haliamuliwi tena na `dyld` pekee: `ProcessConfig::Security::Security()` huuliza **AMFI** kupitia `amfi_check_dyld_policy_self()` kisha huita `pruneEnvVars()`. Msimbo halisi unaelezewa hatua kwa hatua hapa chini katika [Ondoa vigezo vya mazingira vya `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Uthibitishaji wa Maktaba

Hata kama faili ya binary inaruhusu kigezo cha mazingira cha **`DYLD_INSERT_LIBRARIES`** , haitapakia maktaba maalum ikiwa inathibitisha sahihi ya maktaba hiyo.

Ili kupakia maktaba maalum, faili ya binary inahitaji kuwa na **mojawapo ya entitlements zifuatazo**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

au faili ya binary **haipaswi** kuwa na **bendera ya runtime iliyoimarishwa** au **bendera ya uthibitishaji wa maktaba**.

Unaweza kuangalia ikiwa faili ya binary ina **runtime iliyoimarishwa** kwa kutumia `codesign --display --verbose <bin>` kukagua bendera ya runtime katika **`CodeDirectory`** kama hivi: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Unaweza pia kupakia maktaba ikiwa **imetiwa saini kwa cheti sawa na faili ya binary**.

Pata mfano wa jinsi ya kutumia (vibaya) hili na uangalie vikwazo katika:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Utekaji wa Dylib

> [!CAUTION]
> Kumbuka kwamba **vizuizi vya awali vya Uthibitishaji wa Maktaba pia vinatumika** kutekeleza mashambulizi ya utekaji wa Dylib.

Kama ilivyo kwenye Windows, kwenye macOS unaweza **kuteka dylib** ili **programu zitekeleze msimbo wowote**. Ukiwa na akaunti ya mtumiaji wa kawaida, huenda hili lisiwezekane, kwa sababu kuandika ndani ya kifurushi cha `.app` ili kuteka maktaba kunaweza kuhitaji ruhusa ya TCC.\
Hata hivyo, jinsi programu za **macOS** zinavyo**pakia** maktaba kuna **vikwazo zaidi** kuliko kwenye Windows. Wasanidi programu hasidi bado wanaweza kutumia mbinu hii kwa ajili ya **kujificha**, lakini kuitumia vibaya ili kuongeza mapendeleo kuna uwezekano mdogo zaidi.

Kwanza kabisa, ni **jambo la kawaida zaidi** kuona kwamba **jozi za programu za MacOS zinabainisha njia kamili** za maktaba zitakazopakiwa. Pili, **MacOS haitafuti kamwe** maktaba katika folda za **$PATH** .

Sehemu **kuu** ya **msimbo** unaohusiana na utendakazi huu iko katika **`ImageLoader::recursiveLoadLibraries`** ndani ya `ImageLoader.cpp`.

Kuna **amri 4 tofauti za kichwa** ambazo jozi ya macho inaweza kutumia kupakia maktaba:

- Amri ya **`LC_LOAD_DYLIB`** ndiyo amri ya kawaida ya kupakia dylib.
- Amri ya **`LC_LOAD_WEAK_DYLIB`** hufanya kazi kama iliyotangulia, lakini dylib isipopatikana, utekelezaji huendelea bila hitilafu yoyote.
- Amri ya **`LC_REEXPORT_DYLIB`** hukadiria (au kusafirisha upya) alama kutoka maktaba nyingine.
- Amri ya **`LC_LOAD_UPWARD_DYLIB`** hutumika wakati maktaba mbili zinategemeana (hali hii huitwa _utegemezi wa juu_).

Hata hivyo, kuna **aina 2 za utekaji wa dylib**:

- **Maktaba zilizounganishwa kwa udhaifu ambazo hazipo**: Hii inamaanisha kwamba programu itajaribu kupakia maktaba ambayo haipo, ikiwa imesanidiwa kwa kutumia **LC_LOAD_WEAK_DYLIB**. Kisha, **mshambulizi akiweka dylib mahali panapotarajiwa, itapakiwa**.
  - Ukweli kwamba kiungo ni "dhaifu" unamaanisha kuwa programu itaendelea kufanya kazi hata kama maktaba haipatikani.
  - **Msimbo unaohusiana** na hili uko katika chaguo la kukokotoa `ImageLoaderMachO::doGetDependentLibraries` la `ImageLoaderMachO.cpp`, ambapo `lib->required` huwa `false` tu pale `LC_LOAD_WEAK_DYLIB` inapokuwa kweli.
  - **Tafuta maktaba zilizounganishwa kwa udhaifu** katika jozi kwa kutumia (baadaye kuna mfano wa jinsi ya kuunda maktaba za utekaji):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Imesanidiwa kwa kutumia @rpath**: Jozi za Mach-O zinaweza kuwa na amri za **`LC_RPATH`** na **`LC_LOAD_DYLIB`**. Kulingana na **thamani** za amri hizo, **maktaba** **zitapakiwa** kutoka **majukwaa tofauti**.
  - **`LC_RPATH`** ina njia za baadhi ya folda zinazotumiwa na jozi kupakia maktaba.
  - **`LC_LOAD_DYLIB`** ina njia ya maktaba mahususi za kupakia. Njia hizi zinaweza kuwa na **`@rpath`**, ambayo **itabadilishwa** na thamani zilizo katika **`LC_RPATH`**. Ikiwa kuna njia kadhaa katika **`LC_RPATH`** , zote zitatumika kutafuta maktaba ya kupakia. Mfano:
    - Ikiwa **`LC_LOAD_DYLIB`** ina `@rpath/library.dylib` na **`LC_RPATH`** ina `/application/app.app/Contents/Framework/v1/` na `/application/app.app/Contents/Framework/v2/`. Folda zote mbili zitatumika kupakia `library.dylib`. Ikiwa maktaba haipo kwenye `[...]/v1/` na mshambuliaji anaweza kuiweka hapo ili kuteka nyara upakiaji wa maktaba iliyo kwenye `[...]/v2/`, kwa kuwa mpangilio wa njia katika **`LC_LOAD_DYLIB`** hufuatwa.
  - **Tafuta njia za rpath na maktaba** katika faili za binary kwa kutumia: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Ni **njia** ya kuelekea kwenye saraka iliyo na **faili kuu inayotekelezeka**.
>
> **`@loader_path`**: Ni **njia** ya kuelekea kwenye **saraka** iliyo na **binary ya Mach-O** iliyo na amri ya upakiaji.
>
> - Inapotumika katika faili inayotekelezeka, **`@loader_path`** kwa hakika ni **sawa** na **`@executable_path`**.
> - Inapotumika katika **dylib**, **`@loader_path`** hutoa **njia** ya kuelekea kwenye **dylib**.

Njia ya **kuongeza mamlaka** kwa kutumia vibaya utendakazi huu ingetokea katika hali nadra ambapo **programu** inayoendeshwa **na** **root** **inatafuta** **maktaba katika folda fulani ambayo mshambuliaji ana ruhusa ya kuandika humo.**

> [!TIP]
> Kuna **kichanganuzi** kizuri cha kutafuta **maktaba zinazokosekana** katika programu, kinachoitwa [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html), au [**toleo la CLI**](https://github.com/pandazheng/DylibHijack).\
> **Ripoti nzuri yenye maelezo ya kiufundi** kuhusu mbinu hii inapatikana [**hapa**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Mfano**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Faili inayotekelezeka yenye kiungo cha ishara na Uhamishaji wa Programu

Inapozinduliwa kwa mara ya kwanza kutoka kwenye picha ya diski au ZIP iliyopakuliwa, [Uhamishaji wa Programu](../../macos-security-protections/macos-gatekeeper.md) kwa kawaida huendesha programu kutoka kwenye eneo la kusoma pekee lililochaguliwa kwa nasibu. Faili za nje zilizorejelewa kwa kutumia njia zinazohusiana na kifurushi asili hazipatikani tena.<sup>[[6]](#references)</sup> Katika onyesho la macOS 26, kufungua **kiungo cha ishara kinachoelekeza kwenye faili inayotekelezeka ya programu** badala ya faili ya `.app` kulizindua kutoka kwenye njia ya awali ya picha ya diski. Hii huifanya njia ya nje ya dylib inayohusiana ibaki kufikika, na hivyo kuwezesha utekaji nyara ambao vinginevyo ungekuwa halali.<sup>[[5]](#references)</sup>

Ili kujaribu lahaja hii, kwanza tambua programu inayoaminika inayotafuta dylib ya nje kwa kutumia njia inayohusiana, kisha kagua masharti ya [uthibitishaji wa maktaba](#library-validation). Usibadilishe programu iliyotiwa sahihi. Weka dylib ya majaribio kwenye njia ya awali ambayo kipakiaji kitatumia kuitafuta, kisha unda kiungo cha ishara kinachohusiana na kuelekeza kwenye faili inayotekelezeka ya programu katika `Contents/MacOS` kabla ya kufungasha kontena la jaribio. Baada ya kupakua na kupachika kontena, fungua kiungo hicho cha ishara katika Finder na ukague njia ya mchakato na picha zilizopakiwa; njia iliyo chini ya `AppTranslocation` inamaanisha kuwa mbinu ya kukwepa haikufaulu. Tumia [mfano wa uundaji wa mtekaji nyara](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) ili kupata matoleo ya maktaba na alama za nje zinazolingana.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

Hili linashughulikia uhamishaji pekee. Ukaguzi wa Gatekeeper, uthibitishaji wa notarization na uthibitishaji wa maktaba bado vinaweza kukataa programu au dylib; kutokuwepo kwa `AppTranslocation` katika `ps` si uthibitisho kwamba mtekaji nyara alipakiwa.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Utekaji Nyara wa Dlopen

> [!CAUTION]
> Kumbuka kwamba **vizuizi vya awali vya Uthibitishaji wa Maktaba pia hutumika** unapotekeleza mashambulizi ya utekaji nyara wa Dlopen.

Kutoka **`man dlopen`**:

- Wakati njia **haina herufi ya kufyeka** (yaani ni jina la mwisho tu), **dlopen() itatafuta**. Ikiwa **`$DYLD_LIBRARY_PATH`** iliwekwa wakati wa kuzindua, dyld kwanza **itaangalia katika saraka hiyo**. Kisha, ikiwa faili ya mach-o inayoita au kitekelezaji kikuu kinabainisha **`LC_RPATH`**, dyld **itaangalia katika** saraka hizo. Kisha, ikiwa mchakato **hauna vizuizi**, dyld itatafuta katika **saraka ya sasa ya kufanya kazi**. Mwishowe, kwa programu-tumizi za zamani, dyld itajaribu njia mbadala. Ikiwa **`$DYLD_FALLBACK_LIBRARY_PATH`** iliwekwa wakati wa kuzindua, dyld itatafuta katika **saraka hizo**, la sivyo, dyld itaangalia katika **`/usr/local/lib/`** (ikiwa mchakato hauna vizuizi), kisha katika **`/usr/lib/`** (maelezo haya yametolewa kutoka **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(ikiwa hauna vizuizi)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (ikiwa hauna vizuizi)
  6. `/usr/lib/`

> [!CAUTION]
> Ikiwa jina halina alama za kufyeka, kuna njia 2 za kufanya utekaji:
>
> - Ikiwa **`LC_RPATH`** yoyote inaweza **kuandikika** (lakini sahihi hukaguliwa, kwa hivyo kwa hili pia unahitaji programu-tumizi isiwe na vizuizi)
> - Ikiwa programu-tumizi **haina vizuizi** , basi inawezekana kupakia kitu kutoka CWD (au kutumia vibaya mojawapo ya vigezo vya mazingira vilivyotajwa)

- Wakati njia **inafanana na njia ya framework** (kwa mfano `/stuff/foo.framework/foo`), ikiwa **`$DYLD_FRAMEWORK_PATH`** iliwekwa wakati wa kuzindua, dyld kwanza itaangalia katika saraka hiyo **sehemu ya njia ya framework** (kwa mfano `foo.framework/foo`). Kisha, dyld itajaribu **njia iliyotolewa kama ilivyo** (ikitumia saraka ya sasa ya kufanya kazi kwa njia linganishi). Mwishowe, kwa programu-tumizi za zamani, dyld itajaribu njia mbadala. Ikiwa **`$DYLD_FALLBACK_FRAMEWORK_PATH`** iliwekwa wakati wa kuzindua, dyld itatafuta katika saraka hizo. La sivyo, itatafuta katika **`/Library/Frameworks`** (kwenye macOS ikiwa mchakato hauna vizuizi), kisha katika **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. njia iliyotolewa (ikitumia saraka ya sasa ya kufanya kazi kwa njia linganishi ikiwa haina vizuizi)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (ikiwa hauna vizuizi)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Ikiwa ni njia ya framework, njia ya kuiteka ingekuwa:
>
> - Ikiwa mchakato **hauna vizuizi**, kutumia vibaya **njia linganishi kutoka CWD** na vigezo vya mazingira vilivyotajwa (ingawa nyaraka hazisemi ikiwa mchakato una vizuizi, vigezo vya mazingira DYLD\_\* huondolewa)

- Wakati njia **ina alama ya kufyeka lakini si njia ya framework** (yaani njia kamili au njia ya sehemu ya dylib), dlopen() kwanza huangalia (ikiwa imewekwa) katika **`$DYLD_LIBRARY_PATH`** (ikitumia sehemu ya mwisho ya njia). Kisha, dyld **hujaribu njia iliyotolewa** (ikitumia saraka ya sasa ya kufanya kazi kwa njia linganishi (lakini kwa michakato isiyo na vizuizi pekee)). Mwishowe, kwa programu-tumizi za zamani, dyld itajaribu njia mbadala. Ikiwa **`$DYLD_FALLBACK_LIBRARY_PATH`** iliwekwa wakati wa kuzindua, dyld itatafuta katika saraka hizo, la sivyo, dyld itaangalia katika **`/usr/local/lib/`** (ikiwa mchakato hauna vizuizi), kisha katika **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. njia iliyotolewa (ikitumia saraka ya sasa ya kufanya kazi kwa njia linganishi ikiwa hauna vizuizi)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (ikiwa haijazuiwa)
  5. `/usr/lib/`

> [!CAUTION]
> Ikiwa jina lina vistari vya kufyeka na si mfumo wa usanifu, njia ya kuiteka nyara itakuwa:
>
> - Ikiwa mfumo wa jozi **haujazuiwa** , basi inawezekana kupakia kitu kutoka CWD au `/usr/local/lib` (au kutumia vibaya mojawapo ya vigeu vya mazingira vilivyotajwa)

> [!TIP]
> Kumbuka: **Hakuna** faili za usanidi za **kudhibiti utafutaji wa dlopen**.
>
> Kumbuka: Programu inayotekelezeka ya setuid/setgid au mchakato mwingine ambao AMFI huuchukulia kuwa umezuiwa hufutiwa vigeu vya **`DYLD_*`**, si vigeu vyote vya mazingira. Entitlements pekee hazimaanishi kuwa kuna kizuizi hiki; angalia [ufutaji wa AMFI](#prune-dyld_-env-variables) na [uthibitishaji wa maktaba](#library-validation) kando.<sup>[[1]](#references)</sup>
>
> Kumbuka: Mifumo ya Apple hutumia faili za "universal" kuunganisha maktaba za biti 32 na biti 64. Hii inamaanisha kuwa **hakuna njia tofauti za utafutaji za biti 32 na biti 64**.
>
> Kumbuka: Kwenye mifumo ya Apple, dylib nyingi za OS **huunganishwa kwenye akiba ya dyld** na hazipo kwenye diski. Kwa hivyo, kuita **`stat()`** ili kukagua mapema kama dylib ya OS ipo **hakutafanya kazi**. Hata hivyo, **`dlopen_preflight()`** hutumia hatua zilezile za **`dlopen()`** kutafuta faili ya mach-o inayooana.

**Angalia njia**

Hebu tuangalie chaguo zote kwa kutumia msimbo ufuatao:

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

Ukiukusanya na kuutekeleza, unaweza kuona **mahali ambapo utafutaji wa kila maktaba haukufanikiwa**. Pia, unaweza **kuchuja kumbukumbu za FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Utekaji Nyara wa Njia Husiani

Ikiwa **programu ya jozi/programu yenye mapendeleo** (kama SUID au programu ya jozi yenye entitlement zenye nguvu) **inapakia maktaba kwa njia husiani** (kwa mfano, kwa kutumia `@executable_path` au `@loader_path`) na **Uthibitishaji wa Maktaba umezimwa**, huenda ikawezekana kuhamisha programu ya jozi hadi mahali ambapo mshambulizi anaweza **kurekebisha maktaba iliyopakiwa kupitia njia husiani**, na kuitumia vibaya kuingiza msimbo kwenye mchakato.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Ondoa vigeu vya mazingira vya `DYLD_*`

Matoleo ya zamani ya `dyld` (`dyld2.cpp`) yaliamua hili ndani ya mchakato kwa kutumia `issetugid()`, `hasRestrictedSegment()` na `csops(CS_OPS_STATUS)`. Katika **`dyld` ya sasa, uamuzi hukabidhiwa kwa AMFI**, na msimbo wake uko kwenye `ProcessConfig::Security::Security()` katika `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Mambo mawili yanafaa kuangaziwa hapa:

- Ufutaji hufanyika tu kwenye **macOS / Mac Catalyst / DriverKit** — na tu wakati AMFI haijatoa **ruhusa yoyote** kati ya `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Hoja ya AMFI hupokea sifa za programu inayotekelezeka yenyewe:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

ambapo `isRestricted()` ni ukaguzi wa sehemu ya `__RESTRICT` moja kwa moja (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Kisha `pruneEnvVars()` huondoa **kila** kigeu ambacho jina lake huanza na `DYLD_` na kusogeza chini vigezo vya `apple[]`, ili michakato tanzu ya mchakato uliozuiwa nayo isivirithi:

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
> Athari ya kiutendaji: **`DYLD_*` huondolewa mchakato unapowekewa vizuizi** — setuid/setgid, sehemu ya `__RESTRICT/__restrict`, au programu za hardened runtime/zilizo na entitlement ambazo AMFI hukataa kuzipa bendera za path/print. Ikiwa badala yake mchakato una **uthibitishaji wa maktaba** pekee (`CS_REQUIRE_LV`), vigezo hivyo hubaki lakini dylib iliyoingizwa lazima iwe imetiwa saini na **Team ID ileile** (au na Apple), kwa hiyo unahitaji mojawapo ya entitlement zinazozima uthibitishaji wa maktaba ili msimbo uweze kupakiwa.

Kwa kuwa uamuzi sasa unafanywa na AMFI, njia ya haraka zaidi ya kujua binary fulani itapata nini ni kuangalia AMFI hutegemea nini — entitlement na bendera za kusaini — badala ya `dyld` yenyewe:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Kagua Vizuizi

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID na SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Sehemu ya `__RESTRICT` yenye segmenti `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Mazingira ya utekelezaji yaliyoimarishwa

Unda cheti kipya kwenye Keychain na ukitumie kusaini binary:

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
> Kumbuka kwamba hata kama kuna binary zilizotiwa saini kwa bendera **`0x0(none)`**, zinaweza kupewa bendera ya **`CS_RESTRICT`** wakati wa utekelezaji, kwa hiyo mbinu hii haitafanya kazi kwao.
>
> Unaweza kuangalia kama proc ina bendera hii kwa kutumia (pata [**csops hapa**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> kisha uangalie kama bendera ya 0x800 imewezeshwa.

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (ukaguzi wa `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (uanzishaji wa mchakato na uingizaji wa maktaba)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Utekaji wa Dylib kwenye macOS: Umekufa au Bado Hai?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Kupakia programu za Mac kwa usambazaji](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
