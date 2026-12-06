# <span class="translation-source-anchor" id="macos-library-injection"></span>Убацивање библиотека у macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Код **dyld-а је отвореног кода** и може се пронаћи на [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), а може се преузети и као tar архивa са **URL адресе попут** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld процес**

Погледајте како Dyld учитава библиотеке унутар бинарних датотека:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Pogledajte i: [Reflektivno učitavanje Mach-O-a](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Ово је слично [**LD_PRELOAD-у на Linux-у**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Омогућава да се процесу који ће бити покренут наведе да учита одређену библиотеку са одређене путање (ако је променљива окружења омогућена)<sup>[[4]](#references)</sup>

Ова техника се може **користити и као ASEP техника** , јер свака инсталирана апликација има plist датотеку под називом „Info.plist“ која омогућава **додељивање променљивих окружења** помоћу кључа под називом `LSEnvironmental`.

> [!TIP]
> Од 2012. године **Apple је драстично ограничио могућности** променљиве **`DYLD_INSERT_LIBRARIES`**. Процес се сматра **ограниченим** — након чега `dyld` уклања сваку променљиву `DYLD_*` из окружења — ако важи било шта од следећег:
>
> - Бинарна датотека је `setuid/setgid`
> - Mach-O има одељак **`__RESTRICT/__restrict`**
> - Бинарна датотека је потписана са hardened runtime-ом, а AMFI јој не додељује дозволе „path/print variables“, односно нема [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Проверите **entitlements** бинарне датотеке помоћу: `codesign -dv --entitlements :- </path/to/bin>`
>
> У актуелној верзији `dyld` о овоме више не одлучује само `dyld`: `ProcessConfig::Security::Security()` се обраћа **AMFI-ју** преко `amfi_check_dyld_policy_self()`, а затим позива `pruneEnvVars()`. Тачан код је детаљно објашњен у одељку [Уклањање променљивих окружења `DYLD_*`](#prune-dyld_-env-variables) испод.

### <span class="translation-source-anchor" id="library-validation"></span>Валидација библиотека

Чак и ако бинарна датотека дозвољава променљиву окружења **`DYLD_INSERT_LIBRARIES`** , неће учитати прилагођену библиотеку ако проверава њен потпис.

Да би учитала прилагођену библиотеку, бинарна датотека мора да има **једно од следећих овлашћења**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

или бинарна датотека **не сме** да има **заставицу hardened runtime** или **заставицу за валидацију библиотека**.

Можете проверити да ли бинарна датотека има **hardened runtime** помоћу `codesign --display --verbose <bin>` провере runtime заставице у **`CodeDirectory`** , на пример: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Библиотеку можете учитати и ако је **потписана истим сертификатом као и бинарна датотека**.

Пример злоупотребе овога и провере ограничења потражите у:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Otimač dylib biblioteka

> [!CAUTION]
> Imajte na umu da se **prethodna ograničenja Library Validation takođe primenjuju** pri izvođenju napada otimanjem dylib biblioteka.

Kao i na Windowsu, na macOS-u možete **oteti dylib biblioteke** kako bi **aplikacije izvršavale proizvoljan kôd**. Iz običnog korisničkog naloga to možda neće biti moguće, jer je za pisanje unutar `.app` paketa radi otmice biblioteke možda potrebna TCC dozvola.\
Međutim, način na koji **macOS** aplikacije **učitavaju** biblioteke **više je ograničen** nego na Windowsu. Programeri malvera i dalje mogu da koriste ovu tehniku radi **prikrivanja**, ali je mnogo manje verovatno da će je zloupotrebiti za eskalaciju privilegija.

Pre svega, **češće** se može videti da **MacOS binarne datoteke navode punu putanju** do biblioteka koje treba učitati. Drugo, **MacOS nikada ne pretražuje** fascikle navedene u **$PATH** za bibliotekama.

**Glavni** deo **koda** koji se odnosi na ovu funkcionalnost nalazi se u **`ImageLoader::recursiveLoadLibraries`** u `ImageLoader.cpp`.

Postoje **4 različite naredbe zaglavlja** koje macho binarna datoteka može da koristi za učitavanje biblioteka:

- Naredba **`LC_LOAD_DYLIB`** je uobičajena naredba za učitavanje dylib biblioteke.
- Naredba **`LC_LOAD_WEAK_DYLIB`** funkcioniše kao prethodna, ali ako dylib biblioteka nije pronađena, izvršavanje se nastavlja bez greške.
- Naredba **`LC_REEXPORT_DYLIB`** posreduje (ili ponovo izvozi) simbole iz druge biblioteke.
- Naredba **`LC_LOAD_UPWARD_DYLIB`** koristi se kada dve biblioteke zavise jedna od druge (to se naziva _uzlazna zavisnost_).

Međutim, postoje **2 vrste otmice dylib biblioteka**:

- **Nedostajuće slabo povezane biblioteke**: To znači da će aplikacija pokušati da učita biblioteku koja ne postoji, a koja je konfigurisana pomoću **LC_LOAD_WEAK_DYLIB**. Zatim će **biti učitana ako napadač postavi dylib biblioteku na očekivano mesto**.
  - Činjenica da je veza „slaba“ znači da će aplikacija nastaviti da radi čak i ako biblioteka nije pronađena.
  - **Kôd koji se odnosi** na ovo nalazi se u funkciji `ImageLoaderMachO::doGetDependentLibraries` u datoteci `ImageLoaderMachO.cpp`, gde je `lib->required` vrednost `false` samo kada je `LC_LOAD_WEAK_DYLIB` tačno.
  - **Pronađite slabo povezane biblioteke** u binarnim datotekama pomoću (kasnije je dat primer pravljenja biblioteka za otmicu):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Konfigurisano pomoću @rpath**: Mach-O binarne datoteke mogu da sadrže naredbe **`LC_RPATH`** i **`LC_LOAD_DYLIB`**. Na osnovu **vrednosti** ovih naredbi, **biblioteke** će se **učitavati** iz **različitih direktorijuma**.
  - **`LC_RPATH`** sadrži putanje do fascikli koje binarna datoteka koristi za učitavanje biblioteka.
  - **`LC_LOAD_DYLIB`** sadrži putanju do konkretnih biblioteka koje treba učitati. Ove putanje mogu da sadrže **`@rpath`**, koji će biti **zamenjen** vrednostima iz **`LC_RPATH`**. Ako postoji nekoliko putanja u **`LC_RPATH`** , svaka će se koristiti za pronalaženje biblioteke koju treba učitati. Primer:
    - Ако **`LC_LOAD_DYLIB`** садржи `@rpath/library.dylib`, а **`LC_RPATH`** садржи `/application/app.app/Contents/Framework/v1/` и `/application/app.app/Contents/Framework/v2/`. Обе фасцикле ће се користити за учитавање библиотеке `library.dylib`. Ако библиотека не постоји у `[...]/v1/`, нападач би могао да је постави тамо и отме учитавање библиотеке из `[...]/v2/`, јер се прати редослед путања у **`LC_LOAD_DYLIB`** .
  - **Пронађите rpath путање и библиотеке** у бинарним датотекама помоћу: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: представља **путању** до директоријума који садржи **главну извршну датотеку**.
>
> **`@loader_path`**: представља **путању** до **директоријума** који садржи **Mach-O бинарну датотеку** у којој се налази команда за учитавање.
>
> - Када се користи у извршној датотеци, **`@loader_path`** је практично **исто** што и **`@executable_path`**.
> - Када се користи у **dylib** библиотеци, **`@loader_path`** даје **путању** до те **dylib** библиотеке.

Начин да се **повећају привилегије** злоупотребом ове функционалности био би у ретком случају када је **апликација** покренута **као** **root** и **тражи** неку **библиотеку у фасцикли у коју нападач може да уписује.**

> [!TIP]
> Добар **скенер** за проналажење **недостајућих библиотека** у апликацијама је [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) или [**верзија CLI**](https://github.com/pandazheng/DylibHijack).\
> Добар **извештај са техничким детаљима** о овој техници можете пронаћи [**овде**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Пример**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Извршна датотека са симболичком везом и App Translocation

При првом покретању са преузете слике диска или ZIP архиве, [App Translocation](../../macos-security-protections/macos-gatekeeper.md) обично покреће апликацију са насумично изабране локације само за читање. Спољне датотеке наведене релативно у односу на оригинални пакет тада нису доступне.<sup>[[6]](#references)</sup> У демонстрацији за macOS 26, отварање **симболичке везе ка извршној датотеци апликације** уместо датотеке `.app` покренуло ју је са оригиналне путање слике диска. Тако спољна релативна локација dylib библиотеке остаје доступна, што омогућава отмицу која би иначе била валидна.<sup>[[5]](#references)</sup>

Да бисте испробали ову варијанту, прво пронађите поуздану апликацију која релативно тражи спољну dylib библиотеку и проверите услове за [проверу ваљаности библиотеке](#library-validation). Не мењајте потписану апликацију. Поставите потенцијалну dylib библиотеку на ранију путању коју ће учитавач претражити, а затим направите релативну симболичку везу до извршне датотеке апликације `Contents/MacOS` пре паковања тестног контејнера. Након преузимања и монтирања контејнера, отворите ту симболичку везу у Finder-у и проверите путању процеса и учитане слике; путања која садржи `AppTranslocation` значи да до заобилажења није дошло. За усклађивање верзија библиотека и извоза користите [пример конструкције отмичара](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example).<sup>[[5]](#references)</sup>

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

Ово се односи само на транслокацију. Gatekeeper процена, оверa код нотара и провера ваљаности библиотеке и даље могу да одбију апликацију или dylib библиотеку; одсуство `AppTranslocation` у `ps` није доказ да је отмичар учитан.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Отмица помоћу Dlopen-а

> [!CAUTION]
> Имајте на уму да се **претходно наведена ограничења провере ваљаности библиотека такође примењују** на нападе отмице помоћу Dlopen-а.

Iz **`man dlopen`**:

- Kada **putanja ne sadrži kosu crtu** (tj. samo je naziv datoteke), **dlopen() će pretraživati**. Ako je **`$DYLD_LIBRARY_PATH`** postavljen pri pokretanju, dyld će prvo **potražiti u tom direktorijumu**. Zatim, ako pozivajući mach-o fajl ili glavni izvršni fajl navode **`LC_RPATH`**, dyld će **pretražiti te** direktorijume. Zatim, ako je proces **neograničen**, dyld će pretražiti **trenutni radni direktorijum**. Na kraju, za stare binarne fajlove, dyld će pokušati neke rezervne lokacije. Ako je **`$DYLD_FALLBACK_LIBRARY_PATH`** postavljen pri pokretanju, dyld će pretražiti **te direktorijume**, u suprotnom će dyld potražiti u **`/usr/local/lib/`** (ako je proces neograničen), a zatim u **`/usr/lib/`** (ova informacija je preuzeta iz **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(ako je neograničen)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (ako je neograničen)
  6. `/usr/lib/`

> [!CAUTION]
> Ako naziv ne sadrži kose crte, postoje 2 načina za otmicu:
>
> - Ako je neki **`LC_RPATH`** **upisiv** (ali potpis se proverava, tako da i binarni fajl mora biti neograničen)
> - Ako je binarni fajl **neograničen** , moguće je učitati nešto iz CWD-a (ili zloupotrebiti neku od pomenutih promenljivih okruženja)

- Kada putanja **izgleda kao putanja do framework-a** (npr. `/stuff/foo.framework/foo`), ako je **`$DYLD_FRAMEWORK_PATH`** postavljen pri pokretanju, dyld će prvo potražiti u tom direktorijumu **delimičnu putanju do framework-a** (npr. `foo.framework/foo`). Zatim će dyld pokušati sa **navedenom putanjom kakva jeste** (koristeći trenutni radni direktorijum za relativne putanje). Na kraju, za stare binarne fajlove, dyld će pokušati neke rezervne lokacije. Ako je **`$DYLD_FALLBACK_FRAMEWORK_PATH`** postavljen pri pokretanju, dyld će pretražiti te direktorijume. U suprotnom, pretražiće **`/Library/Frameworks`** (na macOS-u ako je proces neograničen), a zatim **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. navedena putanja (koristeći trenutni radni direktorijum za relativne putanje ako je proces neograničen)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (ako je neograničen)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Ako je u pitanju putanja do framework-a, otmica bi se izvela ovako:
>
> - Ako je proces **neograničen**, zloupotrebom **relativne putanje iz CWD-a** i pomenutih promenljivih okruženja (iako u dokumentaciji nije navedeno, ako je proces ograničen DYLD\_\* promenljive okruženja se uklanjaju)

- Kada **putanja sadrži kosu crtu, ali nije putanja do framework-a** (tj. puna putanja ili delimična putanja do dylib-a), dlopen() prvo traži (ako je postavljen) u **`$DYLD_LIBRARY_PATH`** (koristeći naziv datoteke iz putanje). Zatim dyld **pokušava navedenu putanju** (koristeći trenutni radni direktorijum za relativne putanje, ali samo za neograničene procese). Na kraju, za starije binarne fajlove, dyld će pokušati rezervne lokacije. Ako je **`$DYLD_FALLBACK_LIBRARY_PATH`** postavljen pri pokretanju, dyld će pretražiti te direktorijume, u suprotnom će dyld potražiti u **`/usr/local/lib/`** (ako je proces neograničen), a zatim u **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. navedena putanja (koristeći trenutni radni direktorijum za relativne putanje ako je proces neograničen)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (ako nije ograničeno)
  5. `/usr/lib/`

> [!CAUTION]
> Ako naziv sadrži kose crte i nije u pitanju okvir, način za preuzimanje kontrole bio bi:
>
> - Ako je binarna datoteka **neograničena** , tada je moguće učitati nešto iz CWD-a ili iz `/usr/local/lib` (ili zloupotrebiti neku od pomenutih promenljivih okruženja)

> [!TIP]
> Napomena: Ne postoje **nikakve** konfiguracione datoteke za **kontrolu pretrage koju vrši dlopen**.
>
> Napomena: Izvršnoj datoteci sa setuid/setgid dozvolama ili drugom procesu koji AMFI smatra ograničenim uklanjaju se promenljive **`DYLD_*`**, a ne sve promenljive okruženja. Sama ovlašćenja ne podrazumevaju ovo ograničenje; proverite zasebno [AMFI uklanjanje promenljivih](#prune-dyld_-env-variables) i [validaciju biblioteka](#library-validation).<sup>[[1]](#references)</sup>
>
> Napomena: Apple platforme koriste „univerzalne“ datoteke za objedinjavanje 32-bitnih i 64-bitnih biblioteka. To znači da **ne postoje zasebne putanje za pretragu 32-bitnih i 64-bitnih biblioteka**.
>
> Napomena: Na Apple platformama većina OS dylib biblioteka je **objedinjena u dyld kešu** i ne postoji na disku. Zato **`stat()`** ne može da se pozove da bi se unapred proverilo da li OS dylib biblioteka postoji — **to neće raditi**. Međutim, **`dlopen_preflight()`** koristi iste korake kao **`dlopen()`** da bi pronašao kompatibilnu mach-o datoteku.

**Provera putanja**

Hajde da proverimo sve opcije pomoću sledećeg koda:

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

Ako ga kompajlirate i izvršite, videćete **gde je svaka biblioteka neuspešno tražena**. Možete i da **filtrirate FS dnevnike**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Otmica relativne putanje

Ako **privilegovana binarna datoteka/aplikacija** (kao što je SUID ili neka binarna datoteka sa moćnim ovlašćenjima) **učitava biblioteku putem relativne putanje** (na primer koristeći `@executable_path` ili `@loader_path`) i ima **onemogućenu validaciju biblioteka**, moguće je premestiti binarnu datoteku na lokaciju na kojoj napadač može da **izmeni biblioteku učitanu preko relativne putanje** i zloupotrebi je za ubacivanje koda u proces.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Uklanjanje promenljivih okruženja `DYLD_*`

Starija izdanja `dyld` (`dyld2.cpp`) odlučivala su o tome unutar procesa pomoću `issetugid()`, `hasRestrictedSegment()` i `csops(CS_OPS_STATUS)`. U **aktuelnom `dyld` odlučivanje je povereno AMFI-ju**, a kod se nalazi u `ProcessConfig::Security::Security()` u datoteci `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Vredi izdvojiti dve stvari:

- Uklanjanje se dešava samo na **macOS-u / Mac Catalyst-u / DriverKit-u** — i samo kada AMFI nije odobrio **nijednu** od stavki `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- AMFI upit koristi svojstva same izvršne datoteke:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

gde je `isRestricted()` zapravo provera segmenta `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` zatim uklanja **svaku** promenljivu čije ime počinje sa `DYLD_` i pomera parametre `apple[]` unapred, tako da ih ne nasleđuju ni deca ograničenog procesa:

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
> Praktična posledica: **`DYLD_*` se uklanja kada je proces ograničen** — setuid/setgid, odeljak `__RESTRICT/__restrict` ili binarne datoteke sa ojačanom zaštitom tokom rada/entitlements, kojima AMFI odbija da dodeli zastavice za putanju/ispis. Ako proces umesto toga ima samo **proveru biblioteka** (`CS_REQUIRE_LV`), promenljive ostaju, ali umetnuta dylib biblioteka mora biti potpisana istim **Team ID-jem** (ili od strane kompanije Apple), pa su vam potrebna jedna od ovlašćenja koja isključuju proveru biblioteka da bi se kod zaista učitao.

Pošto odluku sada donosi AMFI, najbrži način da saznate šta će određena binarna datoteka dobiti jeste da proverite na šta se AMFI oslanja — ovlašćenja i zastavice potpisivanja — umesto da gledate sam `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Proverite ograničenja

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

### <span class="translation-source-anchor" id="hardened-runtime"></span>Ojačana zaštita tokom rada

Napravite novi sertifikat u Keychain-u i upotrebite ga da potpišete binarnu datoteku:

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
> Imajte na umu da čak i ako postoje binarne datoteke potpisane zastavicama **`0x0(none)`**, prilikom izvršavanja mogu dinamički dobiti zastavicu **`CS_RESTRICT`** , pa ovaj postupak u njima neće funkcionisati.
>
> Možete proveriti da li proces ima ovu zastavicu pomoću (preuzmite [**csops ovde**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> zatim proverite da li je zastavica 0x800 omogućena.

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (provera `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (pokretanje procesa i umetanje biblioteka)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Otimanje dylib biblioteka na macOS-u: prošlost ili budućnost?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Pakovanje Mac softvera za distribuciju](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
