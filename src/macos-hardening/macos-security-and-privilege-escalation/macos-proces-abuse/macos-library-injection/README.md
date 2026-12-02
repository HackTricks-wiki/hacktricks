# <span class="translation-source-anchor" id="macos-library-injection"></span>Iniezione di librerie in macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Il codice di **dyld è open source** ed è disponibile su [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/); è inoltre possibile scaricare un archivio tar usando un **URL come** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Il processo Dyld**

Per vedere come Dyld carica le librerie all'interno dei binari, consulta:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Vedi anche: [Caricamento riflessivo di Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

È simile a [**LD_PRELOAD su Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Consente di indicare a un processo che sta per essere eseguito di caricare una libreria specifica da un percorso (se la variabile d'ambiente è abilitata)<sup>[[4]](#references)</sup>

Questa tecnica può essere anche **usata come tecnica ASEP**, poiché ogni applicazione installata ha un plist chiamato "Info.plist" che consente di **assegnare variabili d'ambiente** tramite una chiave chiamata `LSEnvironmental`.

> [!TIP]
> Dal 2012 **Apple ha ridotto drasticamente l'efficacia** di **`DYLD_INSERT_LIBRARIES`**. Un processo è considerato **soggetto a restrizioni** — e quindi `dyld` elimina dal suo ambiente ogni variabile `DYLD_*` — quando si verifica una qualsiasi delle seguenti condizioni:
>
> - Il binario è `setuid/setgid`
> - Il Mach-O contiene una sezione **`__RESTRICT/__restrict`**
> - Il binario è firmato con l'hardened runtime e AMFI non gli concede le autorizzazioni per le «path/print variables», ossia non dispone di [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Controlla gli **entitlement** di un binario con: `codesign -dv --entitlements :- </path/to/bin>`
>
> Nell'attuale `dyld`, questa decisione non spetta più soltanto a `dyld`: `ProcessConfig::Security::Security()` interroga **AMFI** tramite `amfi_check_dyld_policy_self()` e poi chiama `pruneEnvVars()`. Il codice esatto è esaminato più avanti in [Rimozione delle variabili d'ambiente `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Validazione delle librerie

Anche se il binario consente la variabile d'ambiente **`DYLD_INSERT_LIBRARIES`**, non caricherà una libreria personalizzata se ne valida la firma.

Per caricare una libreria personalizzata, il binario deve avere **uno dei seguenti entitlement**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

oppure il binario **non deve** avere il **flag dell'hardened runtime** o il **flag di validazione delle librerie**.

Puoi verificare se un binario ha l'**hardened runtime** con `codesign --display --verbose <bin>`, controllando il flag runtime in **`CodeDirectory`**, ad esempio: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Puoi anche caricare una libreria se è **firmata con lo stesso certificato del binario**.

Per un esempio di come (ab)usare questa tecnica e verificare le restrizioni, consulta:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib hijacking

> [!CAUTION]
> Ricorda che **si applicano anche le precedenti restrizioni sulla validazione delle librerie** quando si eseguono attacchi di dylib hijacking.

Come su Windows, su macOS puoi **dirottare le dylib** per indurre le **applicazioni a eseguire codice arbitrario**. Da un account utente normale questo potrebbe non essere possibile, perché scrivere all'interno di un bundle `.app` per dirottare una libreria può richiedere un'autorizzazione TCC.\
Tuttavia, il modo in cui le applicazioni **macOS** **caricano** le librerie è **più limitato** rispetto a Windows. Gli sviluppatori di malware possono comunque usare questa tecnica per **non farsi rilevare**, ma è molto meno probabile che possano sfruttarla per elevare i privilegi.

Innanzitutto, è **più comune** che i **binari MacOS indichino il percorso completo** delle librerie da caricare. In secondo luogo, **MacOS non cerca mai** le librerie nelle cartelle del **$PATH**.

La parte **principale** del **codice** relativa a questa funzionalità si trova in **`ImageLoader::recursiveLoadLibraries`**, nel file `ImageLoader.cpp`.

Un binario Mach-O può usare **4 diversi comandi nell'header** per caricare librerie:

- Il comando **`LC_LOAD_DYLIB`** è quello comunemente usato per caricare una dylib.
- Il comando **`LC_LOAD_WEAK_DYLIB`** funziona come il precedente, ma se la dylib non viene trovata, l'esecuzione prosegue senza errori.
- Il comando **`LC_REEXPORT_DYLIB`** funge da proxy per i simboli di un'altra libreria (o li riesporta).
- Il comando **`LC_LOAD_UPWARD_DYLIB`** viene usato quando due librerie dipendono l'una dall'altra (questa è chiamata _dipendenza verso l'alto_).

Esistono però **2 tipi di dylib hijacking**:

- **Librerie collegate debolmente mancanti**: significa che l'applicazione tenterà di caricare una libreria inesistente configurata con **LC_LOAD_WEAK_DYLIB**. Quindi, **se un attaccante colloca una dylib nel percorso previsto, questa verrà caricata**.
  - Il fatto che il collegamento sia «debole» significa che l'applicazione continuerà a funzionare anche se la libreria non viene trovata.
  - Il **codice relativo** si trova nella funzione `ImageLoaderMachO::doGetDependentLibraries` di `ImageLoaderMachO.cpp`, dove `lib->required` è `false` solo quando `LC_LOAD_WEAK_DYLIB` è true.
  - **Trova le librerie collegate debolmente** nei binari con (più avanti trovi un esempio di come creare librerie per l'hijacking):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configurati con @rpath**: i binari Mach-O possono contenere i comandi **`LC_RPATH`** e **`LC_LOAD_DYLIB`**. In base ai **valori** di questi comandi, le **librerie** vengono **caricate** da **directory diverse**.
  - **`LC_RPATH`** contiene i percorsi di alcune cartelle usate dal binario per caricare le librerie.
  - **`LC_LOAD_DYLIB`** contiene il percorso delle librerie specifiche da caricare. Questi percorsi possono contenere **`@rpath`**, che viene **sostituito** con i valori presenti in **`LC_RPATH`**. Se **`LC_RPATH`** contiene più percorsi, ciascuno viene usato per cercare la libreria da caricare. Esempio:
    - Se **`LC_LOAD_DYLIB`** contiene `@rpath/library.dylib` e **`LC_RPATH`** contiene `/application/app.app/Contents/Framework/v1/` e `/application/app.app/Contents/Framework/v2/`, entrambe le cartelle vengono usate per cercare `library.dylib`**.** Se la libreria non esiste in `[...]/v1/`, un attaccante potrebbe collocarla lì per dirottare il caricamento della libreria presente in `[...]/v2/`, poiché viene seguito l'ordine dei percorsi in **`LC_LOAD_DYLIB`**.
  - **Trova i percorsi rpath e le librerie** nei binari con: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: è il **percorso** della directory che contiene il **file eseguibile principale**.
>
> **`@loader_path`**: è il **percorso** della **directory** che contiene il **binario Mach-O** in cui si trova il comando di caricamento.
>
> - Quando viene usato in un eseguibile, **`@loader_path`** è di fatto **uguale** a **`@executable_path`**.
> - Quando viene usato in una **dylib**, **`@loader_path`** indica il **percorso** della **dylib**.

Il modo per **aumentare i privilegi** sfruttando questa funzionalità si presenta nel raro caso in cui un'**applicazione** eseguita **da** **root** **cerchi** una **libreria in una cartella in cui l'attaccante dispone dei permessi di scrittura.**

> [!TIP]
> Un utile **scanner** per trovare le **librerie mancanti** nelle applicazioni è [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html), disponibile anche in una [**versione CLI**](https://github.com/pandazheng/DylibHijack).\
> Un interessante **resoconto con dettagli tecnici** su questa tecnica è disponibile [**qui**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Esempio**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dirottamento di dlopen

> [!CAUTION]
> Ricorda che **le restrizioni di Library Validation descritte in precedenza si applicano anche** agli attacchi di dirottamento di dlopen.

Da **`man dlopen`**:

- Quando il percorso **non contiene una barra** (cioè è solo il nome di un file), **dlopen() esegue una ricerca**. Se **`$DYLD_LIBRARY_PATH`** è stata impostata all'avvio, dyld **cerca prima in quella directory**. Successivamente, se il file Mach-O chiamante o l'eseguibile principale specifica un **`LC_RPATH`**, dyld **cerca in quelle** directory. Poi, se il processo è **privo di restrizioni**, dyld cerca nella **directory di lavoro corrente**. Infine, per i binari meno recenti, dyld prova alcuni percorsi alternativi. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** è stata impostata all'avvio, dyld cerca in **quelle directory**; altrimenti, dyld cerca in **`/usr/local/lib/`** (se il processo è privo di restrizioni) e poi in **`/usr/lib/`** (queste informazioni provengono da **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(se privo di restrizioni)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (se privo di restrizioni)
  6. `/usr/lib/`

> [!CAUTION]
> Se il nome non contiene barre, ci sono 2 modi per dirottare il caricamento:
>
> - Se uno dei percorsi **`LC_RPATH`** è **scrivibile** (ma la firma viene verificata, quindi è anche necessario che il binario sia privo di restrizioni)
> - Se il binario è **privo di restrizioni**, è possibile caricare qualcosa dalla CWD (oppure sfruttare una delle variabili d'ambiente menzionate)

- Quando il percorso **ha la forma di un percorso di framework** (ad esempio `/stuff/foo.framework/foo`), se **`$DYLD_FRAMEWORK_PATH`** è stata impostata all'avvio, dyld cerca prima in quella directory il **percorso parziale del framework** (ad esempio `foo.framework/foo`). Poi dyld prova il **percorso fornito così com'è** (usando la directory di lavoro corrente per i percorsi relativi). Infine, per i binari meno recenti, dyld prova alcuni percorsi alternativi. Se **`$DYLD_FALLBACK_FRAMEWORK_PATH`** è stata impostata all'avvio, dyld cerca in quelle directory. Altrimenti, cerca in **`/Library/Frameworks`** (su macOS, se il processo è privo di restrizioni) e poi in **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. percorso fornito (usando la directory di lavoro corrente per i percorsi relativi se il processo è privo di restrizioni)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (se il processo è privo di restrizioni)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Se si tratta del percorso di un framework, il modo per dirottarne il caricamento è:
>
> - Se il processo è **privo di restrizioni**, sfruttare il **percorso relativo dalla CWD** o le variabili d'ambiente menzionate (anche se la documentazione non lo dice, quando il processo è soggetto a restrizioni le variabili d'ambiente DYLD\_\* vengono rimosse)

- Quando il percorso **contiene una barra ma non è il percorso di un framework** (cioè è un percorso completo o parziale di una dylib), dlopen() cerca prima, se impostata, in **`$DYLD_LIBRARY_PATH`** (usando il nome del file ricavato dal percorso). Poi dyld **prova il percorso fornito** (usando la directory di lavoro corrente per i percorsi relativi, ma solo per i processi privi di restrizioni). Infine, per i binari meno recenti, dyld prova percorsi alternativi. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** è stata impostata all'avvio, dyld cerca in quelle directory; altrimenti, dyld cerca in **`/usr/local/lib/`** (se il processo è privo di restrizioni) e poi in **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. percorso fornito (usando la directory di lavoro corrente per i percorsi relativi se il processo è privo di restrizioni)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (se il processo è privo di restrizioni)
  5. `/usr/lib/`

> [!CAUTION]
> Se il nome contiene barre e non si tratta di un framework, il modo per dirottarne il caricamento è:
>
> - Se il binario è **privo di restrizioni**, è possibile caricare qualcosa dalla CWD o da `/usr/local/lib` (oppure sfruttare una delle variabili d'ambiente menzionate)

> [!TIP]
> Nota: **non esistono** file di configurazione per **controllare la ricerca di dlopen**.
>
> Nota: se l'eseguibile principale è un **binario set\[ug]id o firmato con entitlements**, **tutte le variabili d'ambiente vengono ignorate** e si può usare solo un percorso completo ([consulta le restrizioni di DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) per informazioni più dettagliate).
>
> Nota: le piattaforme Apple usano file «universali» per combinare librerie a 32 e 64 bit. Ciò significa che **non esistono percorsi di ricerca separati per le librerie a 32 e 64 bit**.
>
> Nota: sulle piattaforme Apple la maggior parte delle dylib del sistema operativo è **incorporata nella cache di dyld** e non esiste come file su disco. Pertanto, chiamare **`stat()`** per verificare preventivamente l'esistenza di una dylib del sistema operativo **non funziona**. Tuttavia, **`dlopen_preflight()`** usa gli stessi passaggi di **`dlopen()`** per trovare un file Mach-O compatibile.

**Verifica i percorsi**

Verifichiamo tutte le possibilità con il seguente codice:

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

Se lo compili e lo esegui, puoi vedere **dove è stata cercata senza successo ciascuna libreria**. Inoltre, puoi **filtrare i log del file system**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Dirottamento dei percorsi relativi

Se un **binario o un'app privilegiati** (come un binario SUID o un binario con entitlement di alto livello) **carica una libreria tramite un percorso relativo** (per esempio usando `@executable_path` o `@loader_path`) e ha la **Library Validation disabilitata**, potrebbe essere possibile spostare il binario in una posizione in cui l'attaccante possa **modificare la libreria caricata tramite il percorso relativo** e sfruttarla per iniettare codice nel processo.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Rimozione delle variabili d'ambiente `DYLD_*`

Le versioni precedenti di `dyld` (`dyld2.cpp`) prendevano questa decisione all'interno del processo tramite `issetugid()`, `hasRestrictedSegment()` e `csops(CS_OPS_STATUS)`. Nell'**attuale `dyld`, la decisione è delegata ad AMFI** e il codice si trova in `ProcessConfig::Security::Security()` nel file `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Da questo si possono ricavare due aspetti:

- La rimozione avviene solo su **macOS / Mac Catalyst / DriverKit** — e solo quando AMFI non ha concesso **nessuno** tra `allowEnvVarsPrint`, `allowEnvVarsPath` e `allowEnvVarsSharedCache`.
- La query ad AMFI riceve le proprietà dell'eseguibile stesso:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

dove `isRestricted()` è letteralmente il controllo della presenza del segmento `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` rimuove quindi **ogni** variabile il cui nome inizia con `DYLD_` e fa scorrere verso il basso i parametri `apple[]`, così nemmeno i processi figli di un processo con restrizioni le ereditano:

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
> Conseguenza pratica: **`DYLD_*` viene rimosso quando il processo è soggetto a restrizioni** — nel caso di setuid/setgid, di una sezione `__RESTRICT/__restrict` o di binari con hardened runtime o entitlement per i quali AMFI rifiuta di concedere i flag relativi ai percorsi e alla stampa. Se invece il processo ha soltanto la **library validation** (`CS_REQUIRE_LV`), le variabili rimangono, ma la dylib inserita deve essere firmata con lo **stesso Team ID** (o da Apple); per riuscire a eseguire codice serve quindi uno degli entitlement che disabilitano la library validation.

Poiché ora la decisione spetta ad AMFI, il modo più rapido per sapere quali autorizzazioni otterrà un determinato binario è esaminare ciò su cui AMFI basa la decisione — entitlement e flag di firma — anziché `dyld` stesso:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Verificare le restrizioni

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

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Sezione `__RESTRICT` con segmento `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Runtime con protezioni avanzate

Crea un nuovo certificato nel Portachiavi e usalo per firmare il binario:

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
> Nota che, anche se alcuni binari sono firmati con i flag **`0x0(none)`**, possono ricevere dinamicamente il flag **`CS_RESTRICT`** quando vengono eseguiti e quindi questa tecnica non funzionerà con essi.
>
> Puoi verificare se un processo ha questo flag con (scarica [**csops qui**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> e poi verifica se il flag 0x800 è abilitato.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (verifica di `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (avvio del processo e inserimento di librerie)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
