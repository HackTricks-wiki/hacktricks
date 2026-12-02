# <span class="translation-source-anchor" id="macos-library-injection"></span>Umetanje biblioteka u macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Izvorni kod za **dyld je otvorenog koda** i može se pronaći na [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), a tar arhiva može se preuzeti pomoću **URL adrese kao što je** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Proces Dyld-a**

Pogledajte kako Dyld učitava biblioteke unutar binarnih datoteka:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Pogledajte i: [Reflektivno učitavanje Mach-O datoteka](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Ovo je slično mehanizmu [**LD_PRELOAD na Linuxu**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Omogućava da se procesu koji će biti pokrenut zada učitavanje određene biblioteke sa navedene putanje (ako je promenljiva okruženja omogućena)<sup>[[4]](#references)</sup>

Ova tehnika se može **koristiti i kao ASEP tehnika**, jer svaka instalirana aplikacija ima plist datoteku pod nazivom „Info.plist“, koja omogućava **dodeljivanje promenljivih okruženja** pomoću ključa `LSEnvironmental`.

> [!TIP]
> Od 2012. godine **Apple je drastično ograničio mogućnosti** promenljive **`DYLD_INSERT_LIBRARIES`**. Proces se smatra **ograničenim** — i tada `dyld` uklanja svaku promenljivu `DYLD_*` iz njegovog okruženja — ako važi bilo šta od sledećeg:
>
> - Binarna datoteka je `setuid/setgid`
> - Mach-O ima sekciju **`__RESTRICT/__restrict`**
> - Binarna datoteka je potpisana uz hardened runtime, a AMFI joj ne dodeljuje dozvole za „path/print variables“, odnosno nema pravo [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Proverite **prava** binarne datoteke pomoću: `codesign -dv --entitlements :- </path/to/bin>`
>
> U aktuelnom `dyld`-u o tome više ne odlučuje samo `dyld`: `ProcessConfig::Security::Security()` šalje upit **AMFI**-ju preko `amfi_check_dyld_policy_self()`, a zatim poziva `pruneEnvVars()`. Tačan tok koda objašnjen je niže, u odeljku [Uklanjanje promenljivih okruženja `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Provera biblioteka

Čak i ako binarna datoteka dozvoljava promenljivu okruženja **`DYLD_INSERT_LIBRARIES`**, neće učitati prilagođenu biblioteku ako proverava potpis biblioteke.

Da bi učitala prilagođenu biblioteku, binarna datoteka mora imati **jedno od sledećih prava**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ili binarna datoteka **ne sme** imati **hardened runtime oznaku** niti **oznaku za proveru biblioteka**.

Možete proveriti da li binarna datoteka ima **hardened runtime** pomoću `codesign --display --verbose <bin>`, tako što ćete potražiti oznaku runtime u polju **`CodeDirectory`**, na primer: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Biblioteku možete učitati i ako je **potpisana istim sertifikatom kao binarna datoteka**.

Primer kako se ovo može (zlo)upotrebiti i kako se mogu proveriti ograničenja pronađite u:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Preuzimanje učitavanja dylib biblioteka

> [!CAUTION]
> Imajte na umu da **prethodno navedena ograničenja provere biblioteka važe i** za napade preuzimanjem učitavanja dylib biblioteka.

Kao i na Windowsu, na macOS-u možete **preuzeti učitavanje dylib biblioteka** kako biste naveli **aplikacije da izvrše proizvoljan kod**. Sa običnog korisničkog naloga to možda nije moguće, jer upisivanje unutar `.app` paketa radi preuzimanja učitavanja biblioteke može zahtevati TCC dozvolu.\
Međutim, način na koji **macOS** aplikacije **učitavaju** biblioteke **strože je ograničen** nego na Windowsu. Autori malvera i dalje mogu koristiti ovu tehniku za **prikrivenost**, ali je mnogo manje verovatno da će njenom zloupotrebom uspeti da podignu privilegije.

Pre svega, **češće se** dešava da **macOS binarne datoteke navode punu putanju** do biblioteka koje učitavaju. Drugo, **macOS nikada ne pretražuje** direktorijume iz promenljive **$PATH** kada traži biblioteke.

**Glavni** deo **koda** povezan sa ovom funkcionalnošću nalazi se u **`ImageLoader::recursiveLoadLibraries`** u datoteci `ImageLoader.cpp`.

Mach-O binarna datoteka može koristiti **4 različite komande u zaglavlju** za učitavanje biblioteka:

- Komanda **`LC_LOAD_DYLIB`** je uobičajena komanda za učitavanje dylib biblioteke.
- Komanda **`LC_LOAD_WEAK_DYLIB`** radi kao prethodna, ali se izvršavanje nastavlja bez greške ako dylib biblioteka nije pronađena.
- Komanda **`LC_REEXPORT_DYLIB`** prosleđuje (ili ponovo izvozi) simbole iz druge biblioteke.
- Komanda **`LC_LOAD_UPWARD_DYLIB`** koristi se kada dve biblioteke zavise jedna od druge (to se naziva _uzlazna zavisnost_).

Međutim, postoje **2 vrste preuzimanja učitavanja dylib biblioteka**:

- **Nedostajuće slabo povezane biblioteke**: To znači da će aplikacija pokušati da učita nepostojeću biblioteku navedenu pomoću **LC_LOAD_WEAK_DYLIB**. Tada, **ako napadač postavi dylib biblioteku na mesto na kojem se očekuje, ona će biti učitana**.
  - To što je veza „slaba“ znači da će aplikacija nastaviti da radi čak i ako biblioteka nije pronađena.
  - **Kod povezan** s tim nalazi se u funkciji `ImageLoaderMachO::doGetDependentLibraries` u datoteci `ImageLoaderMachO.cpp`, gde je `lib->required` postavljeno na `false` samo kada je u pitanju `LC_LOAD_WEAK_DYLIB`.
  - **Pronađite slabo povezane biblioteke** u binarnim datotekama pomoću sledećeg (kasnije je dat primer kako se prave biblioteke za preuzimanje učitavanja):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Konfigurisano pomoću @rpath**: Mach-O binarne datoteke mogu da sadrže komande **`LC_RPATH`** i **`LC_LOAD_DYLIB`**. Na osnovu **vrednosti** tih komandi, **biblioteke** će biti **učitavane** iz **različitih direktorijuma**.
  - **`LC_RPATH`** sadrži putanje do direktorijuma koje binarna datoteka koristi za učitavanje biblioteka.
  - **`LC_LOAD_DYLIB`** sadrži putanje do konkretnih biblioteka koje treba učitati. Te putanje mogu da sadrže **`@rpath`**, koji će biti **zamenjen** vrednostima iz **`LC_RPATH`**. Ako u **`LC_RPATH`** postoji više putanja, svaka će se koristiti za traženje biblioteke koju treba učitati. Primer:
    - Ako **`LC_LOAD_DYLIB`** sadrži `@rpath/library.dylib`, a **`LC_RPATH`** sadrži `/application/app.app/Contents/Framework/v1/` i `/application/app.app/Contents/Framework/v2/`, oba direktorijuma će se koristiti za učitavanje `library.dylib`. Ako biblioteka ne postoji u `[...]/v1/`, napadač bi mogao da je postavi tamo i preuzme učitavanje biblioteke iz `[...]/v2/`, jer se prati redosled putanja u **`LC_LOAD_DYLIB`**.
  - **Pronađite rpath putanje i biblioteke** u binarnim datotekama pomoću: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Predstavlja **putanju** do direktorijuma koji sadrži **glavnu izvršnu datoteku**.
>
> **`@loader_path`**: Predstavlja **putanju** do **direktorijuma** koji sadrži **Mach-O binarnu datoteku** u kojoj se nalazi komanda za učitavanje.
>
> - Kada se koristi u izvršnoj datoteci, **`@loader_path`** je praktično **isti** kao **`@executable_path`**.
> - Kada se koristi u **dylib biblioteci**, **`@loader_path`** daje **putanju** do te **dylib biblioteke**.

Način da se **eskaliraju privilegije** zloupotrebom ove funkcionalnosti postojao bi u retkom slučaju kada **aplikacija** koju pokreće **korisnik** **root** **traži** neku **biblioteku u nekoj fascikli u kojoj napadač ima dozvolu za pisanje.**

> [!TIP]
> Koristan **skener** za pronalaženje **biblioteka koje nedostaju** u aplikacijama je [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ili njegova [**CLI verzija**](https://github.com/pandazheng/DylibHijack).\
> Detaljan **izveštaj s tehničkim pojedinostima** o ovoj tehnici možete pronaći [**ovde**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Primer**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Preuzimanje učitavanja preko dlopen

> [!CAUTION]
> Imajte na umu da se **prethodno navedena ograničenja provere valjanosti biblioteka takođe primenjuju** na napade preuzimanjem učitavanja preko dlopen.

Prema **`man dlopen`**:

- Kada putanja **ne sadrži znak kose crte** (tj. sastoji se samo od imena datoteke), **dlopen() će pretraživati**. Ako je **`$DYLD_LIBRARY_PATH`** bio postavljen pri pokretanju, dyld će prvo **tražiti u tom direktorijumu**. Zatim, ako pozivajuća mach-o datoteka ili glavna izvršna datoteka navodi **`LC_RPATH`**, dyld će **tražiti u tim** direktorijumima. Potom, ako je proces **bez ograničenja**, dyld će pretražiti **trenutni radni direktorijum**. Na kraju će dyld, za stare binarne datoteke, pokušati sa rezervnim lokacijama. Ako je **`$DYLD_FALLBACK_LIBRARY_PATH`** bio postavljen pri pokretanju, dyld će pretražiti **te direktorijume**; u suprotnom, dyld će tražiti u **`/usr/local/lib/`** (ako je proces bez ograničenja), a zatim u **`/usr/lib/`** (ove informacije su preuzete iz **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(ako je proces bez ograničenja)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (ako je proces bez ograničenja)
  6. `/usr/lib/`

> [!CAUTION]
> Ako u imenu nema kosih crta, postoje 2 načina za preuzimanje učitavanja:
>
> - Ako je bilo koji **`LC_RPATH`** **upisiv** (ali potpis se proverava, pa je za ovo potrebno i da binarna datoteka bude bez ograničenja)
> - Ako je binarna datoteka **bez ograničenja**, moguće je učitati nešto iz CWD-a (ili zloupotrebiti neku od pomenutih promenljivih okruženja)

- Kada putanja **izgleda kao putanja do frameworka** (npr. `/stuff/foo.framework/foo`), ako je **`$DYLD_FRAMEWORK_PATH`** bio postavljen pri pokretanju, dyld će prvo u tom direktorijumu tražiti **relativni deo putanje do frameworka** (npr. `foo.framework/foo`). Zatim će dyld pokušati sa **navedenom putanjom bez izmena** (koristeći trenutni radni direktorijum za relativne putanje). Na kraju će dyld, za stare binarne datoteke, pokušati sa rezervnim lokacijama. Ako je **`$DYLD_FALLBACK_FRAMEWORK_PATH`** bio postavljen pri pokretanju, dyld će pretražiti te direktorijume. U suprotnom će pretražiti **`/Library/Frameworks`** (na macOS-u, ako je proces bez ograničenja), a zatim **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. navedena putanja (uz korišćenje trenutnog radnog direktorijuma za relativne putanje ako je proces bez ograničenja)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (ako je proces bez ograničenja)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Ako je u pitanju putanja do frameworka, učitavanje bi moglo da se preuzme ovako:
>
> - Ako je proces **bez ograničenja**, zloupotrebom **relativne putanje iz CWD-a** ili pomenutih promenljivih okruženja (iako se to ne navodi u dokumentaciji, ako je proces ograničen, promenljive okruženja DYLD\_\* se uklanjaju)

- Kada putanja **sadrži kosu crtu, ali nije putanja do frameworka** (tj. kada je u pitanju potpuna ili delimična putanja do dylib biblioteke), dlopen() prvo traži u **`$DYLD_LIBRARY_PATH`** (ako je postavljen, koristeći završni deo putanje). Zatim dyld **pokušava sa navedenom putanjom** (koristeći trenutni radni direktorijum za relativne putanje, ali samo za procese bez ograničenja). Na kraju će dyld, za starije binarne datoteke, pokušati sa rezervnim lokacijama. Ako je **`$DYLD_FALLBACK_LIBRARY_PATH`** bio postavljen pri pokretanju, dyld će pretražiti te direktorijume; u suprotnom će tražiti u **`/usr/local/lib/`** (ako je proces bez ograničenja), a zatim u **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. navedena putanja (uz korišćenje trenutnog radnog direktorijuma za relativne putanje ako je proces bez ograničenja)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (ako je proces bez ograničenja)
  5. `/usr/lib/`

> [!CAUTION]
> Ako ime sadrži kose crte, ali nije u pitanju framework, učitavanje bi moglo da se preuzme ovako:
>
> - Ako je binarna datoteka **bez ograničenja**, moguće je učitati nešto iz CWD-a ili iz `/usr/local/lib` (ili zloupotrebiti neku od pomenutih promenljivih okruženja)

> [!TIP]
> Napomena: **Ne postoje** konfiguracione datoteke kojima se **kontroliše pretraživanje funkcije dlopen**.
>
> Napomena: Ako je glavna izvršna datoteka **set\[ug]id binarna datoteka ili je potpisana kodnim potpisom koji sadrži ovlašćenja**, onda se **sve promenljive okruženja ignorišu** i može se koristiti samo potpuna putanja (za više detalja [pogledajte ograničenja za DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions))
>
> Napomena: Apple platforme koriste „univerzalne” datoteke za objedinjavanje 32-bitnih i 64-bitnih biblioteka. To znači da **ne postoje zasebne putanje za pretraživanje 32-bitnih i 64-bitnih biblioteka**.
>
> Napomena: Na Apple platformama većina dylib biblioteka operativnog sistema **objedinjena je u dyld kešu** i ne postoji na disku. Zato pozivanje funkcije **`stat()`** radi prethodne provere da li dylib biblioteka operativnog sistema postoji **neće raditi**. Međutim, **`dlopen_preflight()`** koristi iste korake kao **`dlopen()`** da pronađe kompatibilnu mach-o datoteku.

**Provera putanja**

Proverimo sve mogućnosti pomoću sledećeg koda:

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

Ako ga kompajlirate i pokrenete, možete videti **gde je svaka biblioteka neuspešno tražena**. Takođe možete **filtrirati FS logove**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Preotimanje relativne putanje

Ako **privilegovana binarna datoteka/aplikacija** (poput SUID binarne datoteke ili binarne datoteke sa širokim ovlašćenjima) **učitava biblioteku preko relativne putanje** (na primer, pomoću `@executable_path` ili `@loader_path`) i ima **isključenu proveru valjanosti biblioteka**, moguće je premestiti binarnu datoteku na lokaciju na kojoj napadač može da **izmeni biblioteku koja se učitava preko relativne putanje** i iskoristi to za ubacivanje koda u proces.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Uklanjanje `DYLD_*` promenljivih okruženja

Starija izdanja `dyld`-a (`dyld2.cpp`) donosila su ovu odluku unutar procesa, pomoću `issetugid()`, `hasRestrictedSegment()` i `csops(CS_OPS_STATUS)`. U **aktuelnom `dyld`-u odluka je poverena AMFI-ju**, a kod se nalazi u `ProcessConfig::Security::Security()` u datoteci `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Iz ovoga vredi izdvojiti dve stvari:

- Uklanjanje se dešava samo na **macOS / Mac Catalyst / DriverKit** — i to samo kada AMFI nije odobrio **nijedno** od sledećih prava: `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- AMFI upitu se prosleđuju svojstva same izvršne datoteke:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

gde je `isRestricted()` doslovno provera segmenta `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` zatim uklanja **svaku** promenljivu čije ime počinje sa `DYLD_` i pomera parametre `apple[]` naniže, tako da ih ne nasleđuju ni procesi potomci ograničenog procesa:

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
> Praktična posledica: **`DYLD_*` se uklanja kada je proces ograničen** — ako je u pitanju setuid/setgid, sekcija `__RESTRICT/__restrict` ili binarni fajl sa hardened runtime zaštitom ili pravima pristupa kojem AMFI odbija da odobri zastavice za putanju/ispis. Ako proces, umesto toga, ima samo **proveru biblioteka** (`CS_REQUIRE_LV`), promenljive ostaju, ali ubačeni dylib mora biti potpisan **istim Team ID-jem** (ili od strane Apple-a), pa vam je potrebno neko od prava pristupa koja isključuju proveru biblioteka da biste zaista ubacili kôd.

Pošto odluku sada donosi AMFI, najbrži način da saznate šta će biti dozvoljeno određenom binarnom fajlu jeste da pogledate na osnovu čega AMFI odlučuje — prava pristupa i zastavice potpisa — umesto da gledate sam `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Provera ograničenja

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID i SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Odeljak `__RESTRICT` sa segmentom `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Ojačano izvršno okruženje

Napravite novi sertifikat u Keychain-u i upotrebite ga za potpisivanje binarne datoteke:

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
> Imajte na umu da, čak i ako postoje binarne datoteke potpisane sa zastavicama **`0x0(none)`**, one mogu dinamički dobiti zastavicu **`CS_RESTRICT`** prilikom izvršavanja, pa ova tehnika kod njih neće funkcionisati.
>
> Možete proveriti da li proces ima ovu zastavicu pomoću alata [**csops ovde**](https://github.com/axelexic/CSOps):
>
> ```bash
> csops -status <pid>
> ```
>
> a zatim proverite da li je zastavica 0x800 omogućena.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (provera `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (pokretanje procesa i umetanje biblioteke)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
