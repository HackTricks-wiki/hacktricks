# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS-biblioteekinvoeging

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Die kode van **dyld is oopbron** en kan gevind word in [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) en kan as ’n tar-lêer afgelaai word met ’n **URL soos** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld-proses**

Kyk hoe Dyld biblioteke binne binaries laai by:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Sien ook: [Reflektiewe Mach-O-laaiing](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Dit is soos [**LD_PRELOAD op Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Dit laat jou toe om aan te dui dat ’n proses ’n spesifieke biblioteek vanaf ’n pad moet laai wanneer dit uitgevoer word (as die omgewingsveranderlike geaktiveer is)<sup>[[4]](#references)</sup>

Hierdie tegniek kan ook **as ’n ASEP-tegniek gebruik word** , aangesien elke geïnstalleerde toepassing ’n plist met die naam "Info.plist" het wat die **toewysing van omgewingsveranderlikes** moontlik maak met behulp van ’n sleutel genaamd `LSEnvironmental`.

> [!TIP]
> Sedert 2012 het **Apple die krag van** **`DYLD_INSERT_LIBRARIES`** drasties verminder. ’n Proses word as **beperk** beskou — waarna `dyld` elke `DYLD_*`-veranderlike uit sy omgewing verwyder — wanneer enige van die volgende geld:
>
> - Die binêre lêer is `setuid/setgid`
> - Die Mach-O het ’n **`__RESTRICT/__restrict`** -afdeling
> - Die binêre lêer is met die hardened runtime onderteken, en AMFI verleen nie die toestemmings vir "path/print variables" nie, d.w.s. dit het nie [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup> nie
>   - Gaan die **entitlements** van ’n binêre lêer na met: `codesign -dv --entitlements :- </path/to/bin>`
>
> In die huidige `dyld` word dit nie meer deur `dyld` alleen bepaal nie: `ProcessConfig::Security::Security()` raadpleeg **AMFI** via `amfi_check_dyld_policy_self()` en roep dan `pruneEnvVars()` aan. Die presiese kode word hieronder uiteengesit in [Prune `DYLD_*`-omgewingsveranderlikes](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Biblioteekvalidering

Selfs al laat die binêre lêer die omgewingsveranderlike **`DYLD_INSERT_LIBRARIES`** toe, sal dit nie ’n pasgemaakte biblioteek laai as dit die biblioteek se handtekening valideer nie.

Om ’n pasgemaakte biblioteek te laai, moet die binêre lêer **een van die volgende entitlements** hê:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

of die binêre lêer **moet nie** die **hardened runtime-vlag** of die **biblioteekvalideringsvlag** hê nie.

Jy kan met `codesign --display --verbose <bin>` nagaan of ’n binêre lêer **hardened runtime** het deur die runtime-vlag in **`CodeDirectory`** te kontroleer, soos volg: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Jy kan ook ’n biblioteek laai as dit **met dieselfde sertifikaat as die binêre lêer onderteken is**.

Vind ’n voorbeeld van hoe om dit te misbruik en gaan die beperkings na by:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Dylib-kaping

> [!CAUTION]
> Onthou dat **die vorige beperkings op biblioteekvalidering ook geld** wanneer Dylib-kapingsaanvalle uitgevoer word.

Soos op Windows, kan jy op macOS **dylibs kaap** om **toepassings arbitrêre kode te laat uitvoer**. Vanuit ’n gewone gebruikersrekening is dit dalk nie moontlik nie, omdat die skryf van data binne ’n `.app`-bundel om ’n biblioteek te kaap ’n TCC-toestemming kan vereis.\
Die manier waarop **macOS** -toepassings biblioteke **laai** , is egter **meer beperk** as op Windows. Wanware-ontwikkelaars kan steeds hierdie tegniek vir **stealth** gebruik, maar dit is veel minder waarskynlik dat hulle dit misbruik om voorregte te eskaleer.

Eerstens is dit **meer algemeen** dat **MacOS-binêre lêers die volledige pad** na die biblioteke wat gelaai moet word, aandui. Tweedens **soek MacOS nooit** in die vouers van **$PATH** na biblioteke nie.

Die **hoofdeel** van die **kode** wat met hierdie funksionaliteit verband hou, is in **`ImageLoader::recursiveLoadLibraries`** in `ImageLoader.cpp`.

Daar is **4 verskillende kopopdragte** wat ’n macho-binêre lêer kan gebruik om biblioteke te laai:

- Die opdrag **`LC_LOAD_DYLIB`** is die gewone opdrag om ’n dylib te laai.
- Die opdrag **`LC_LOAD_WEAK_DYLIB`** werk soos die vorige een, maar as die dylib nie gevind word nie, gaan uitvoering voort sonder enige fout.
- Die opdrag **`LC_REEXPORT_DYLIB`** tree as ’n instaanbediener op vir (of heruitvoer) die simbole van ’n ander biblioteek.
- Die opdrag **`LC_LOAD_UPWARD_DYLIB`** word gebruik wanneer twee biblioteke van mekaar afhanklik is (dit word ’n _opwaartse afhanklikheid_ genoem).

Daar is egter **2 tipes dylib-kaping**:

- **Ontbrekende swakgekoppelde biblioteke**: Dit beteken dat die toepassing sal probeer om ’n biblioteek te laai wat nie bestaan nie en met **LC_LOAD_WEAK_DYLIB** opgestel is. Dan sal **dit gelaai word as ’n aanvaller ’n dylib plaas waar dit verwag word**.
  - Die feit dat die skakel “swak” is, beteken dat die toepassing sal aanhou loop selfs as die biblioteek nie gevind word nie.
  - Die **verwante kode** is in die funksie `ImageLoaderMachO::doGetDependentLibraries` van `ImageLoaderMachO.cpp`, waar `lib->required` slegs `false` is wanneer `LC_LOAD_WEAK_DYLIB` waar is.
  - **Vind swakgekoppelde biblioteke** in binêre lêers met (’n voorbeeld van hoe om kapingsbiblioteke te skep, volg later):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Opgestel met @rpath**: Mach-O-binêre lêers kan die opdragte **`LC_RPATH`** en **`LC_LOAD_DYLIB`** bevat. Op grond van die **waardes** van hierdie opdragte, sal **biblioteke** uit **verskillende gidse** **gelaai** word.
  - **`LC_RPATH`** bevat die paaie na sekere vouers wat die binêre lêer gebruik om biblioteke te laai.
  - **`LC_LOAD_DYLIB`** bevat die pad na spesifieke biblioteke wat gelaai moet word. Hierdie paaie kan **`@rpath`** bevat, wat deur die waardes in **`LC_RPATH`** **vervang** sal word. As daar verskeie paaie in **`LC_RPATH`** is, sal elkeen gebruik word om na die biblioteek te soek wat gelaai moet word. Voorbeeld:
    - As **`LC_LOAD_DYLIB`** `@rpath/library.dylib` bevat en **`LC_RPATH`** `/application/app.app/Contents/Framework/v1/` en `/application/app.app/Contents/Framework/v2/` bevat. Albei vouers sal gebruik word om `library.dylib` te laai. As die biblioteek nie in `[...]/v1/` bestaan nie en ’n aanvaller dit daar kan plaas om die laai van die biblioteek in `[...]/v2/` te kaap, omdat die volgorde van paaie in **`LC_LOAD_DYLIB`** gevolg word.
  - **Vind rpath-paaie en biblioteke** in binaries met: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Is die **pad** na die gids wat die **hoofuitvoerbare lêer** bevat.
>
> **`@loader_path`**: Is die **pad** na die **gids** wat die **Mach-O-binêre lêer** bevat wat die laa opdrag bevat.
>
> - Wanneer dit in ’n uitvoerbare lêer gebruik word, is **`@loader_path`** in wese dieselfde as **dieselfde** as **`@executable_path`**.
> - Wanneer dit in ’n **dylib** gebruik word, gee **`@loader_path`** die **pad** na die **dylib**.

Die manier om **voorregte te verhoog** deur hierdie funksionaliteit te misbruik, sou in die seldsame geval wees dat ’n **toepassing** wat **deur** **root** uitgevoer word, na **soek** na een of ander **biblioteek soek in ’n vouer waar die aanvaller skryftoestemmings het.**

> [!TIP]
> ’n Goeie **skandeerder** om **ontbrekende biblioteke** in toepassings te vind, is [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) of ’n [**CLI-weergawe**](https://github.com/pandazheng/DylibHijack).\
> ’n Goeie **verslag met tegniese besonderhede** oor hierdie tegniek kan [**hier**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) gevind word.

**Voorbeeld**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Geskakelde uitvoerbare lêer en App Translocation

Wanneer dit die eerste keer vanaf ’n afgelaaide skyfbeeld of ZIP-lêer begin word, laat [App Translocation](../../macos-security-protections/macos-gatekeeper.md) die toepassing gewoonlik vanaf ’n ewekansige, leesalleen-ligging loop. Eksterne lêers waarna relatief tot die oorspronklike bundel verwys word, is dan nie beskikbaar nie.<sup>[[6]](#references)</sup> In ’n macOS 26-demonstrasie het die opening van ’n **simboll skakel na die toepassing se uitvoerbare lêer** in plaas van die `.app` dit vanaf die oorspronklike skyfbeeldpad laat loop. Dit hou ’n eksterne relatiewe dylib-ligging bereikbaar vir ’n andersins geldige kaping.<sup>[[5]](#references)</sup>

Om hierdie variant te toets, identifiseer eers ’n vertroude toepassing met ’n relatiewe eksterne dylib-opsoek en kontroleer die [library-validation](#library-validation)-voorwaardes. Laat die ondertekende toepassing onveranderd. Plaas die kandidaat-dylib by die vroeëre pad waarna die laaier sal soek, en skep dan ’n relatiewe simboliese skakel na die toepassing se `Contents/MacOS`-uitvoerbare lêer voordat jy die toetshouer verpak. Nadat jy die houer afgelaai en gemonteer het, open daardie simboliese skakel in Finder en inspekteer die prosespad en gelaaide beelde; ’n pad onder `AppTranslocation` beteken dat die omseiling nie plaasgevind het nie. Gebruik die [voorbeeld van die konstruksie van ’n kapingsbiblioteek](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) vir ooreenstemmende biblioteekweergawes en uitvoere.<sup>[[5]](#references)</sup>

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

Dit spreek slegs translocation aan. Gatekeeper-assessering, notarizering en biblioteekvalidering kan steeds die toepassing of dylib verwerp; die afwesigheid van `AppTranslocation` in `ps` is nie ’n bewys dat die kapingsbiblioteek gelaai is nie.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen-kaping

> [!CAUTION]
> Onthou dat **vorige beperkings van Biblioteekvalidering ook geld** vir die uitvoer van Dlopen-kapingsaanvalle.

Uit **`man dlopen`**:

- Wanneer die pad **nie ’n skuinsstreepkarakter bevat nie** (d.w.s. dit is net ’n blaarnaam), sal **dlopen() soek**. As **`$DYLD_LIBRARY_PATH`** tydens bekendstelling ingestel is, sal dyld eers **in daardie gids** soek. As die aanroepende mach-o-lêer of die hoofuitvoerbare lêer vervolgens ’n **`LC_RPATH`** spesifiseer, sal dyld **in daardie** gidse soek. As die proses vervolgens **onbeperk** is, sal dyld in die **huidige werkgids** soek. Laastens sal dyld vir ou binaries ’n paar terugvalopsies probeer. As **`$DYLD_FALLBACK_LIBRARY_PATH`** tydens bekendstelling ingestel is, sal dyld in **daardie gidse** soek; anders sal dyld in **`/usr/local/lib/`** soek (as die proses onbeperk is), en daarna in **`/usr/lib/`** (hierdie inligting kom uit **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(as onbeperk)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (as onbeperk)
  6. `/usr/lib/`

> [!CAUTION]
> As die naam geen skuinsstrepe bevat nie, is daar 2 maniere om dit te kaap:
>
> - As enige **`LC_RPATH`** **skryfbaar** is (maar die handtekening word nagegaan, dus moet die binary hiervoor ook onbeperk wees)
> - As die binary **onbeperk** is, is dit moontlik om iets vanaf die CWD te laai (of een van die genoemde omgewingsveranderlikes te misbruik)

- Wanneer die pad soos ’n **raamwerkpad lyk** (bv. `/stuff/foo.framework/foo`), sal dyld eers in daardie gids soek vir die **gedeeltelike raamwerkpad** (bv. `foo.framework/foo`) as **`$DYLD_FRAMEWORK_PATH`** tydens bekendstelling ingestel is. Daarna sal dyld die **verskafte pad net so** probeer (met die huidige werkgids vir relatiewe paaie). Laastens sal dyld vir ou binaries ’n paar terugvalopsies probeer. As **`$DYLD_FALLBACK_FRAMEWORK_PATH`** tydens bekendstelling ingestel is, sal dyld in daardie gidse soek. Anders sal dit in **`/Library/Frameworks`** soek (op macOS as die proses onbeperk is), en daarna in **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. verskafte pad (met die huidige werkgids vir relatiewe paaie as dit onbeperk is)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (as onbeperk)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> As dit ’n raamwerkpad is, kan dit só gekaap word:
>
> - As die proses **onbeperk** is, deur die **relatiewe pad vanaf CWD** en die genoemde omgewingsveranderlikes te misbruik (al sê die dokumentasie nie dat omgewingsveranderlikes verwyder word as die proses beperk is nie DYLD\_\*)

- Wanneer die pad **’n skuinsstreep bevat maar nie ’n raamwerkpad is nie** (d.w.s. ’n volledige pad of ’n gedeeltelike pad na ’n dylib), soek dlopen() eers in (indien ingestel) **`$DYLD_LIBRARY_PATH`** (met die blaardeel van die pad). Daarna probeer dyld **die verskafte pad** (met die huidige werkgids vir relatiewe paaie (maar slegs vir onbeperkte prosesse)). Laastens sal dyld vir ouer binaries terugvalopsies probeer. As **`$DYLD_FALLBACK_LIBRARY_PATH`** tydens bekendstelling ingestel is, sal dyld in daardie gidse soek; anders sal dyld in **`/usr/local/lib/`** soek (as die proses onbeperk is), en daarna in **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. verskafte pad (met die huidige werkgids vir relatiewe paaie as dit onbeperk is)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (indien onbeperk)
  5. `/usr/lib/`

> [!CAUTION]
> As daar skuinsstrepe in die naam is en dit nie ’n raamwerk is nie, is die manier om dit te kaap:
>
> - As die binêre lêer **onbeperk** is, is dit dan moontlik om iets vanaf die CWD of `/usr/local/lib` te laai (of een van die genoemde omgewingsveranderlikes te misbruik)

> [!TIP]
> Let wel: Daar is **geen** konfigurasielêers om **dlopen-soektogte te beheer** nie.
>
> Let wel: ’n setuid/setgid-uitvoerbare lêer of ’n ander proses wat AMFI as beperk beskou, se **`DYLD_*`-veranderlikes word verwyder**, nie al die omgewingsveranderlikes nie. Entitlements alleen impliseer nie hierdie beperking nie; kontroleer [AMFI-verwydering](#prune-dyld_-env-variables) en [biblioteekvalidering](#library-validation) afsonderlik.<sup>[[1]](#references)</sup>
>
> Let wel: Apple-platforms gebruik “universele” lêers om 32-bis- en 64-bis-biblioteke te kombineer. Dit beteken daar is **geen afsonderlike 32-bis- en 64-bis-soekpaaie nie**.
>
> Let wel: Op Apple-platforms word die meeste OS-dylibs **in die dyld-kas saamgevoeg** en bestaan hulle nie op die skyf nie. Om vooraf **`stat()`** te roep om te toets of ’n OS-dylib bestaan, **sal nie werk nie**. **`dlopen_preflight()`** gebruik egter dieselfde stappe as **`dlopen()`** om ’n versoenbare mach-o-lêer te vind.

**Kontroleer paaie**

Kom ons kontroleer al die opsies met die volgende kode:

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

As jy dit saamstel en uitvoer, kan jy sien **waar elke biblioteek onsuksesvol gesoek is**. Jy kan ook **die lêerstelsellogboeke filtreer**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Relatiewe-padkaping

As ’n **bevoorregte binêre lêer/toepassing** (soos ’n SUID of een of ander binêre lêer met kragtige entitlements) ’n biblioteek vanaf ’n **relatiewe pad laai** (byvoorbeeld met `@executable_path` of `@loader_path`) en **Biblioteekvalidering gedeaktiveer** het, is dit moontlik om die binêre lêer na ’n ligging te skuif waar die aanvaller die **gelaaide biblioteek by die relatiewe pad kan wysig**, en dit kan misbruik om kode in die proses in te spuit.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Verwyder `DYLD_*`-omgewingsveranderlikes

Ouer `dyld`-weergawes (`dyld2.cpp`) het dit binne die proses bepaal met `issetugid()`, `hasRestrictedSegment()` en `csops(CS_OPS_STATUS)`. In **huidige `dyld` word die besluit aan AMFI gedelegeer**, en die kode is in `ProcessConfig::Security::Security()` in `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Twee dinge verdien vermelding:

- Verwydering vind slegs plaas op **macOS / Mac Catalyst / DriverKit** — en slegs wanneer AMFI **geen** van `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` toegestaan het nie.
- Die AMFI-navraag kry die uitvoerbare lêer se eie eienskappe as invoer:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

waar `isRestricted()` letterlik die `__RESTRICT`-segmentkontrole is (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` verwyder dan **elke** veranderlike waarvan die naam met `DYLD_` begin, en skuif die `apple[]`-parameters af, sodat die kinders van ’n beperkte proses dit ook nie erf nie:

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
> Praktiese gevolg: **`DYLD_*` word verwyder wanneer die proses beperk is** — setuid/setgid, ’n `__RESTRICT/__restrict`-afdeling, of binaries met hardened runtime/entitlements waaraan AMFI weier om die path/print-vlae toe te ken. As die proses eerder net **biblioteekvalidering** (`CS_REQUIRE_LV`) het, bly die veranderlikes behoue, maar die ingevoegde dylib moet deur dieselfde **Team ID** (of deur Apple) onderteken wees; jy het dus een van die entitlements nodig wat biblioteekvalidering deaktiveer om kode werklik in te voeg.

Omdat die besluit nou deur AMFI geneem word, is die vinnigste manier om te weet wat ’n bepaalde binêre lêer sal kry om te kyk waarna AMFI kyk — entitlements en ondertekeningsvlae — eerder as na `dyld` self:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Gaan beperkings na

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID en SGID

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

### <span class="translation-source-anchor" id="hardened-runtime"></span>Versterkte looptyd

Skep ’n nuwe sertifikaat in die Sleutelhanger en gebruik dit om die binêre lêer te onderteken:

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
> Let daarop dat selfs al is daar binaries wat met die vlae **`0x0(none)`** onderteken is, hulle die **`CS_RESTRICT`** -vlag dinamies kan kry wanneer hulle uitgevoer word; daarom sal hierdie tegniek nie daarmee werk nie.
>
> Jy kan met [**csops hier**](https://github.com/axelexic/CSOps) nagaan of ’n proses hierdie vlag het:
>
> ```bash
> csops -status <pid>
> ```
>
> en kyk dan of die vlag 0x800 geaktiveer is.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT`-kontrole)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (prosesbegin en biblioteekinvoeging)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Dylib-kaping op macOS: dood of lewendig?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Mac-sagteware vir verspreiding verpak](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
