# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS-biblioteekinspuiting

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Die kode van **dyld is oopbron** en kan gevind word by [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/). Dit kan as ’n tar-lêer afgelaai word met ’n **URL soos** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld-proses**

Kyk hoe Dyld biblioteke binne binaries laai in:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Sien ook: [Reflektiewe Mach-O-laai](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Dit is soos [**LD_PRELOAD op Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Dit maak dit moontlik om aan ’n proses wat uitgevoer gaan word, op te gee dat dit ’n spesifieke biblioteek vanaf ’n pad moet laai (as die omgewingsveranderlike geaktiveer is)<sup>[[4]](#references)</sup>

Hierdie tegniek kan ook **as ’n ASEP-tegniek gebruik word**, aangesien elke geïnstalleerde toepassing ’n plist genaamd "Info.plist" het wat die **toewysing van omgewingsveranderlikes** met ’n sleutel genaamd `LSEnvironmental` moontlik maak.

> [!TIP]
> Sedert 2012 **het Apple die krag drasties verminder** van **`DYLD_INSERT_LIBRARIES`**. ’n Proses word as **beperk** beskou — en dan verwyder `dyld` elke `DYLD_*`-veranderlike uit sy omgewing — wanneer enige van die volgende geld:
>
> - Die binary is `setuid/setgid`
> - Die Mach-O het ’n **`__RESTRICT/__restrict`**-seksie
> - Die binary is met die hardened runtime onderteken en AMFI verleen nie die "path/print variables"-toestemmings daaraan nie; dit het met ander woorde nie [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables) nie<sup>[[3]](#references)</sup>
>   - Gaan die **entitlements** van ’n binary na met: `codesign -dv --entitlements :- </path/to/bin>`
>
> In die huidige `dyld` word dit nie meer deur `dyld` alleen bepaal nie: `ProcessConfig::Security::Security()` raadpleeg **AMFI** via `amfi_check_dyld_policy_self()` en roep dan `pruneEnvVars()` aan. Die presiese kode word hieronder in [Verwyder `DYLD_*`-omgewingsveranderlikes](#prune-dyld_-env-variables) stap vir stap bespreek.

### <span class="translation-source-anchor" id="library-validation"></span>Biblioteekvalidering

Selfs al laat die binary die **`DYLD_INSERT_LIBRARIES`**-omgewingsveranderlike toe, sal dit nie ’n pasgemaakte biblioteek laai as dit die biblioteek se handtekening valideer nie.

Om ’n pasgemaakte biblioteek te laai, moet die binary **een van die volgende entitlements** hê:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

of die binêre lêer **moenie** die **hardened runtime-vlag** of die **library validation-vlag** hê nie.

Jy kan met `codesign --display --verbose <bin>` nagaan of ’n binêre lêer **hardened runtime** het deur te kyk vir die runtime-vlag in **`CodeDirectory`**, soos: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Jy kan ook ’n biblioteek laai as dit **met dieselfde sertifikaat as die binêre lêer onderteken is**.

Kry ’n voorbeeld van hoe om dit te (mis)bruik en kyk na die beperkings in:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Dylib-kaping

> [!CAUTION]
> Onthou dat **die vorige Library Validation-beperkings ook van toepassing is** wanneer Dylib-kapingsaanvalle uitgevoer word.

Soos op Windows kan jy op macOS **dylibs kaap** om **toepassings arbitrêre kode te laat uitvoer**. Vanuit ’n gewone gebruikersrekening is dit dalk nie moontlik nie, omdat die skryf van data binne ’n `.app`-bundel om ’n biblioteek te kaap ’n TCC-toestemming kan vereis.\
Die manier waarop **macOS**-toepassings biblioteke **laai**, is egter **meer beperk** as op Windows. Wanware-ontwikkelaars kan hierdie tegniek steeds vir **onopvallendheid** gebruik, maar dit is baie minder waarskynlik dat hulle dit kan misbruik om voorregte te verhoog.

Eerstens is dit **meer algemeen** dat **MacOS-binêre lêers die volledige pad aandui** na die biblioteke wat gelaai moet word. Tweedens **soek MacOS nooit** in die vouers van die **$PATH** na biblioteke nie.

Die **hoofdeel** van die **kode** wat met hierdie funksionaliteit verband hou, is in **`ImageLoader::recursiveLoadLibraries`** in `ImageLoader.cpp`.

Daar is **4 verskillende header-opdragte** wat ’n macho-binêre lêer kan gebruik om biblioteke te laai:

- Die **`LC_LOAD_DYLIB`**-opdrag is die gewone opdrag om ’n dylib te laai.
- Die **`LC_LOAD_WEAK_DYLIB`**-opdrag werk soos die vorige een, maar as die dylib nie gevind word nie, gaan uitvoering sonder enige fout voort.
- Die **`LC_REEXPORT_DYLIB`**-opdrag dien as tussenganger vir die simbole uit ’n ander biblioteek (of heruitvoer dit).
- Die **`LC_LOAD_UPWARD_DYLIB`**-opdrag word gebruik wanneer twee biblioteke van mekaar afhanklik is (dit word ’n _opwaartse afhanklikheid_ genoem).

Daar is egter **2 tipes dylib-kaping**:

- **Ontbrekende swak gekoppelde biblioteke**: Dit beteken dat die toepassing sal probeer om ’n biblioteek te laai wat nie bestaan nie en met **LC_LOAD_WEAK_DYLIB** gekonfigureer is. Dan sal dit gelaai word **as ’n aanvaller ’n dylib plaas waar dit verwag word**.
  - Die feit dat die koppeling “swak” is, beteken dat die toepassing sal aanhou loop selfs al word die biblioteek nie gevind nie.
  - Die **verwante kode** hiervoor is in die funksie `ImageLoaderMachO::doGetDependentLibraries` van `ImageLoaderMachO.cpp`, waar `lib->required` slegs `false` is wanneer `LC_LOAD_WEAK_DYLIB` waar is.
  - **Vind swak gekoppelde biblioteke** in binaries met (later is daar ’n voorbeeld van hoe om biblioteke vir hijacking te skep):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Gekonfigureer met @rpath**: Mach-O-binaries kan die opdragte **`LC_RPATH`** en **`LC_LOAD_DYLIB`** bevat. Op grond van die **waardes** van daardie opdragte sal **biblioteke** uit **verskillende gidse** **gelaai** word.
  - **`LC_RPATH`** bevat die paaie van sommige vouers wat die binary gebruik om biblioteke te laai.
  - **`LC_LOAD_DYLIB`** bevat die pad na spesifieke biblioteke wat gelaai moet word. Hierdie paaie kan **`@rpath`** bevat, wat deur die waardes in **`LC_RPATH`** **vervang** sal word. As daar verskeie paaie in **`LC_RPATH`** is, sal elkeen gebruik word om na die biblioteek te soek wat gelaai moet word. Voorbeeld:
    - As **`LC_LOAD_DYLIB`** `@rpath/library.dylib` bevat en **`LC_RPATH`** `/application/app.app/Contents/Framework/v1/` en `/application/app.app/Contents/Framework/v2/` bevat, sal albei vouers gebruik word om `library.dylib` te laai. As die biblioteek nie in `[...]/v1/` bestaan nie, kan ’n aanvaller dit daar plaas om die laai van die biblioteek in `[...]/v2/` te kaap, aangesien die volgorde van paaie in **`LC_LOAD_DYLIB`** gevolg word.
  - **Vind rpath-paaie en biblioteke** in binaries met: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Is die **pad** na die gids wat die **hoofuitvoerbare lêer** bevat.
>
> **`@loader_path`**: Is die **pad** na die **gids** wat die **Mach-O-binary** bevat waarin die laaiopdrag voorkom.
>
> - Wanneer dit in ’n uitvoerbare lêer gebruik word, is **`@loader_path`** in werklikheid **dieselfde** as **`@executable_path`**.
> - Wanneer dit in ’n **dylib** gebruik word, gee **`@loader_path`** die **pad** na die **dylib**.

Die manier om hierdie funksionaliteit te misbruik om **voorregte te verhoog**, sou die seldsame geval wees waar ’n **toepassing** wat **deur** **root** uitgevoer word, **soek** na ’n **biblioteek in ’n vouer waarin die aanvaller skryftoestemmings het.**

> [!TIP]
> ’n Goeie **skandeerder** om **ontbrekende biblioteke** in toepassings te vind, is [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) of ’n [**CLI-weergawe**](https://github.com/pandazheng/DylibHijack).\
> ’n Goeie **verslag met tegniese besonderhede** oor hierdie tegniek kan [**hier**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) gevind word.

**Voorbeeld**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen-kaping

> [!CAUTION]
> Onthou dat die **vorige Library Validation-beperkings ook van toepassing is** wanneer Dlopen-kapingsaanvalle uitgevoer word.

Uit **`man dlopen`**:

- Wanneer die pad **nie ’n skuinsstreep bevat nie** (d.w.s. dit is net ’n lêernaam), sal **dlopen() ’n soektog uitvoer**. As **`$DYLD_LIBRARY_PATH`** tydens die begin gestel is, sal dyld eers **in daardie gids soek**. Daarna, as die aanroepende mach-o-lêer of die hoofuitvoerbare lêer ’n **`LC_RPATH`** spesifiseer, sal dyld **in daardie gidse soek**. Vervolgens, as die proses **onbeperk** is, sal dyld in die **huidige werkgids** soek. Laastens sal dyld vir ou uitvoerbare lêers ’n paar terugvalopsies probeer. As **`$DYLD_FALLBACK_LIBRARY_PATH`** tydens die begin gestel is, sal dyld in **daardie gidse** soek; andersins sal dyld in **`/usr/local/lib/`** soek (as die proses onbeperk is), en daarna in **`/usr/lib/`** (hierdie inligting kom uit **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(as dit onbeperk is)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (as dit onbeperk is)
  6. `/usr/lib/`

> [!CAUTION]
> As daar geen skuinsstrepe in die naam is nie, is daar 2 maniere om dit te kaap:
>
> - As enige **`LC_RPATH`** **skryfbaar** is (maar die handtekening word nagegaan, dus moet die uitvoerbare lêer hiervoor ook onbeperk wees)
> - As die uitvoerbare lêer **onbeperk** is en dit dus moontlik is om iets uit die CWD te laai (of om een van die genoemde omgewingsveranderlikes te misbruik)

- Wanneer die pad **soos ’n framework-pad lyk** (bv. `/stuff/foo.framework/foo`), sal dyld, as **`$DYLD_FRAMEWORK_PATH`** tydens die begin gestel is, eers in daardie gids na die **gedeeltelike framework-pad** soek (bv. `foo.framework/foo`). Daarna sal dyld die **verskafde pad net soos dit is** probeer (met die huidige werkgids vir relatiewe paaie). Laastens sal dyld vir ou uitvoerbare lêers ’n paar terugvalopsies probeer. As **`$DYLD_FALLBACK_FRAMEWORK_PATH`** tydens die begin gestel is, sal dyld in daardie gidse soek. Andersins sal dit in **`/Library/Frameworks`** soek (op macOS as die proses onbeperk is), en daarna in **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. verskafde pad (met die huidige werkgids vir relatiewe paaie as die proses onbeperk is)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (as die proses onbeperk is)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> As dit ’n framework-pad is, kan dit só gekaap word:
>
> - As die proses **onbeperk** is, deur die **relatiewe pad vanaf CWD** of die genoemde omgewingsveranderlikes te misbruik (selfs al sê die dokumentasie dit nie, word DYLD\_\*-omgewingsveranderlikes verwyder as die proses beperk is)

- Wanneer ’n pad **’n skuinsstreep bevat maar nie ’n framework-pad is nie** (d.w.s. ’n volledige pad of ’n gedeeltelike pad na ’n dylib), soek dlopen() eers in **`$DYLD_LIBRARY_PATH`** (indien dit gestel is, met die laaste komponent van die pad). Daarna **probeer dyld die verskafde pad** (en gebruik die huidige werkgids vir relatiewe paaie, maar slegs vir onbeperkte prosesse). Laastens sal dyld vir ouer binaries terugvalpaaie probeer. As **`$DYLD_FALLBACK_LIBRARY_PATH`** by die aanvang gestel is, sal dyld in daardie gidse soek; anders sal dyld in **`/usr/local/lib/`** soek (as die proses onbeperk is), en daarna in **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. verskafde pad (met die huidige werkgids vir relatiewe paaie as die proses onbeperk is)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (as die proses onbeperk is)
  5. `/usr/lib/`

> [!CAUTION]
> As die naam skuinsstrepe bevat en dit nie ’n framework is nie, kan dit só gekaap word:
>
> - As die binary **onbeperk** is, is dit moontlik om iets uit die CWD of `/usr/local/lib` te laai (of om een van die genoemde omgewingsveranderlikes te misbruik)

> [!TIP]
> Let wel: Daar is **geen** konfigurasielêers om **dlopen se soekproses te beheer** nie.
>
> Let wel: As die hoof-uitvoerbare lêer ’n **set\[ug]id-binary is of met entitlements gekodeonderteken is**, word **alle omgewingsveranderlikes geïgnoreer**, en kan slegs ’n volledige pad gebruik word ([kyk na DYLD_INSERT_LIBRARIES-beperkings](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) vir meer besonderhede)
>
> Let wel: Apple-platforms gebruik “universal”-lêers om 32-bis- en 64-bis-biblioteke te kombineer. Dit beteken daar is **geen afsonderlike 32-bis- en 64-bis-soekpaaie** nie.
>
> Let wel: Op Apple-platforms word die meeste OS-dylibs **in die dyld-kas saamgevoeg** en bestaan hulle nie op skyf nie. Daarom **sal dit nie werk** om **`stat()`** aan te roep om vooraf te toets of ’n OS-dylib bestaan nie. **`dlopen_preflight()`** gebruik egter dieselfde stappe as **`dlopen()`** om ’n versoenbare mach-o-lêer te vind.

**Kontroleer paaie**

Kom ons toets al die opsies met die volgende kode:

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

As jy dit kompileer en uitvoer, kan jy sien **waar daar onsuksesvol na elke biblioteek gesoek is**. Jy kan ook **die FS-logboeke filter**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Kaping van relatiewe paaie

As ’n **bevoorregte binêre lêer/toepassing** (soos ’n SUID-lêer of ’n binêre lêer met kragtige entitlements) ’n biblioteek **vanaf ’n relatiewe pad laai** (byvoorbeeld deur `@executable_path` of `@loader_path` te gebruik) en **Biblioteekvalidering gedeaktiveer is**, kan dit moontlik wees om die binêre lêer na ’n plek te skuif waar die aanvaller die **biblioteek wat vanaf die relatiewe pad gelaai word, kan wysig**, en dit te misbruik om kode in die proses in te spuit.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Verwyder `DYLD_*`-omgewingsveranderlikes

Ouer `dyld`-weergawes (`dyld2.cpp`) het dit binne die proses bepaal met `issetugid()`, `hasRestrictedSegment()` en `csops(CS_OPS_STATUS)`. In **die huidige `dyld` word die besluit aan AMFI gedelegeer**, en die kode is in `ProcessConfig::Security::Security()` in `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Twee dinge is die moeite werd om hieruit af te lei:

- Snoeiing vind slegs op **macOS / Mac Catalyst / DriverKit** plaas — en slegs wanneer AMFI **nie een** van `allowEnvVarsPrint`, `allowEnvVarsPath` of `allowEnvVarsSharedCache` toegestaan het nie.
- Die AMFI-navraag word van die uitvoerbare lêer se eie eienskappe voorsien:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

waar `isRestricted()` letterlik die kontrole vir die `__RESTRICT`-segment is (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` verwyder dan **elke** veranderlike waarvan die naam met `DYLD_` begin en skuif die `apple[]`-parameters af, sodat die kinderprosesse van ’n beperkte proses dit ook nie erf nie:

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
> Praktiese gevolg: **`DYLD_*` word verwyder wanneer die proses beperk is** — deur setuid/setgid, ’n `__RESTRICT/__restrict`-afdeling, of binaries met ’n verharde looptyd of entitlements waarvoor AMFI weier om die path/print-vlae toe te ken. As die proses daarenteen slegs **biblioteekvalidering** (`CS_REQUIRE_LV`) het, bly die veranderlikes behoue, maar die ingevoegde dylib moet deur dieselfde **Team ID** (of deur Apple) onderteken wees. Jy het dus een van die entitlements nodig wat biblioteekvalidering deaktiveer om werklik kode in te spuit.

Omdat die besluit nou by AMFI berus, is die vinnigste manier om vas te stel wat ’n gegewe binary sal kry, om te kyk waarop AMFI sy besluit grond — entitlements en ondertekeningsvlae — eerder as na `dyld` self:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Kontroleer beperkings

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

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Afdeling `__RESTRICT` met segment `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Versterkte looptydomgewing

Skep ’n nuwe sertifikaat in Keychain en gebruik dit om die binêre lêer te onderteken:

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
> Let daarop dat selfs as daar binaries is wat met die vlae **`0x0(none)`** onderteken is, hulle die **`CS_RESTRICT`**-vlag dinamies kan kry wanneer hulle uitgevoer word, en hierdie tegniek dus nie op hulle sal werk nie.
>
> Jy kan met die volgende nagaan of ’n proses hierdie vlag het (kry [**csops hier**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> en kontroleer dan of die vlag 0x800 geaktiveer is.

## <span class="translation-source-anchor" id="verwysings"></span>References

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT`-kontrole)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (prosesaanvang en biblioteekinvoeging)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
