# <span class="translation-source-anchor" id="macos-library-injection"></span>Iniezione di librerie in macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Il codice di **dyld è open source** ed è disponibile in [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/); è possibile scaricare un archivio tar usando un’**URL come** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Processo Dyld**

Dai un’occhiata a come Dyld carica le librerie nei binari:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Vedi anche: [Caricamento riflessivo di Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

È simile a [**LD_PRELOAD su Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Consente di indicare a un processo in esecuzione di caricare una libreria specifica da un percorso (se la variabile d’ambiente è abilitata)<sup>[[4]](#references)</sup>

Questa tecnica può essere **usata anche come tecnica ASEP** , poiché ogni applicazione installata ha un plist chiamato "Info.plist" che consente di **assegnare variabili d’ambiente** tramite una chiave chiamata `LSEnvironmental`.

> [!TIP]
> Dal 2012 **Apple ha drasticamente ridotto la potenza** di **`DYLD_INSERT_LIBRARIES`**. Un processo è considerato **con restrizioni** — e quindi `dyld` elimina dal suo ambiente tutte le variabili `DYLD_*` — se si verifica una delle seguenti condizioni:
>
> - Il binario è `setuid/setgid`
> - Il Mach-O contiene una sezione **`__RESTRICT/__restrict`**
> - Il binario è firmato con il runtime rinforzato e AMFI non gli concede i permessi "path/print variables", ovvero non include [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Controlla gli **entitlement** di un binario con: `codesign -dv --entitlements :- </path/to/bin>`
>
> Nelle versioni attuali di `dyld`, la decisione non spetta più soltanto a `dyld`: `ProcessConfig::Security::Security()` interroga **AMFI** tramite `amfi_check_dyld_policy_self()` e poi chiama `pruneEnvVars()`. Il codice esatto è illustrato passo passo in [Rimuovere le variabili d’ambiente `DYLD_*`](#prune-dyld_-env-variables) più avanti.

### <span class="translation-source-anchor" id="library-validation"></span>Convalida delle librerie

Anche se il binario consente la variabile d’ambiente **`DYLD_INSERT_LIBRARIES`** , non caricherà una libreria personalizzata se ne convalida la firma.

Per caricare una libreria personalizzata, il binario deve avere **uno dei seguenti entitlement**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

oppure il binario **non deve** avere il **flag del runtime rinforzato** o il **flag di convalida delle librerie**.

Puoi verificare se un binario ha il **runtime rinforzato** con `codesign --display --verbose <bin>` controllando il flag runtime in **`CodeDirectory`** , ad esempio: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Puoi anche caricare una libreria se è **firmata con lo stesso certificato del binario**.

Trova un esempio di come abusare di questa tecnica e verifica le restrizioni in:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib hijacking

> [!CAUTION]
> Ricorda che **si applicano anche le precedenti restrizioni di Library Validation** per eseguire attacchi di hijacking delle dylib.

Come su Windows, su macOS è possibile **dirottare le dylib** per fare in modo che le **applicazioni eseguano codice arbitrario**. Da un account utente standard potrebbe non essere possibile, perché scrivere all'interno di un bundle `.app` per dirottare una libreria può richiedere un'autorizzazione TCC.\
Tuttavia, il modo in cui le applicazioni **macOS** **caricano** le librerie è **più limitato** rispetto a Windows. Gli sviluppatori di malware possono comunque usare questa tecnica per la **stealth**, ma è molto meno probabile che la sfruttino per aumentare i privilegi.

Innanzitutto, è **più comune** che i **binari macOS indichino il percorso completo** delle librerie da caricare. In secondo luogo, **macOS non cerca mai** le librerie nelle cartelle di **$PATH** .

La parte **principale** del **codice** relativo a questa funzionalità si trova in **`ImageLoader::recursiveLoadLibraries`** in `ImageLoader.cpp`.

Esistono **4 diversi comandi dell'header** che un binario Mach-O può usare per caricare librerie:

- Il comando **`LC_LOAD_DYLIB`** è il comando standard per caricare una dylib.
- Il comando **`LC_LOAD_WEAK_DYLIB`** funziona come il precedente, ma se la dylib non viene trovata, l'esecuzione continua senza errori.
- Il comando **`LC_REEXPORT_DYLIB`** fa da proxy (o riesporta) ai simboli di un'altra libreria.
- Il comando **`LC_LOAD_UPWARD_DYLIB`** viene usato quando due librerie dipendono l'una dall'altra (si parla di _dipendenza ascendente_).

Esistono tuttavia **2 tipi di hijacking delle dylib**:

- **Librerie collegate debolmente mancanti**: significa che l'applicazione tenterà di caricare una libreria inesistente, configurata con **LC_LOAD_WEAK_DYLIB**. Quindi, **se un aggressore inserisce una dylib nel percorso previsto, questa verrà caricata**.
  - Il fatto che il collegamento sia «debole» significa che l'applicazione continuerà a funzionare anche se la libreria non viene trovata.
  - Il **codice correlato** si trova nella funzione `ImageLoaderMachO::doGetDependentLibraries` di `ImageLoaderMachO.cpp`, dove `lib->required` è solo `false` quando `LC_LOAD_WEAK_DYLIB` è true.
  - **Trova le librerie collegate debolmente** nei binari con (più avanti trovi un esempio di come creare librerie per il dirottamento):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Configurate con @rpath**: i binari Mach-O possono contenere i comandi **`LC_RPATH`** e **`LC_LOAD_DYLIB`**. In base ai **valori** di questi comandi, le **librerie** verranno **caricate** da **directory diverse**.
  - **`LC_RPATH`** contiene i percorsi di alcune cartelle usate dal binario per caricare librerie.
  - **`LC_LOAD_DYLIB`** contiene il percorso delle librerie specifiche da caricare. Questi percorsi possono contenere **`@rpath`**, che verrà **sostituito** con i valori di **`LC_RPATH`**. Se in **`LC_RPATH`** sono presenti più percorsi, verranno usati tutti per cercare la libreria da caricare. Esempio:
    - যদি **`LC_LOAD_DYLIB`** -এ `@rpath/library.dylib` থাকে এবং **`LC_RPATH`** -এ `/application/app.app/Contents/Framework/v1/` ও `/application/app.app/Contents/Framework/v2/` থাকে। Entrambe le cartelle verranno utilizzate per caricare `library.dylib`. Se la libreria non esiste in `[...]/v1/` e un aggressore potesse inserirvela, potrebbe dirottare il caricamento della libreria in `[...]/v2/`, poiché viene rispettato l'ordine dei percorsi in **`LC_LOAD_DYLIB`** .
  - বাইনারিতে **rpath পাথ ও লাইব্রেরি খুঁজুন** : `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: এটি **পাথ** , যা **প্রধান এক্সিকিউটেবল ফাইল** থাকা ডিরেক্টরিকে নির্দেশ করে।
>
> **`@loader_path`**: È il **percorso** della **directory** contenente il **binario Mach-O** che contiene il comando di caricamento.
>
> - এক্সিকিউটেবলে ব্যবহার করলে, **`@loader_path`** কার্যত **`@executable_path`**-এর **সমতুল্য**।
> - কোনো **dylib**-এ ব্যবহার করলে, **`@loader_path`** **dylib**-এর **পাথ** নির্দেশ করে।

এই কার্যকারিতার অপব্যবহার করে **বিশেষাধিকার বাড়ানোর** উপায়টি এমন বিরল ক্ষেত্রে ঘটতে পারে, যেখানে **অ্যাপ্লিকেশন**টি **root** **দ্বারা** চালিত হচ্ছে এবং কিছু **খুঁজছে** **una libreria in una cartella in cui l’attaccante dispone di permessi di scrittura.**

> [!TIP]
> অ্যাপ্লিকেশনে **অনুপস্থিত লাইব্রেরি** খুঁজে বের করার জন্য একটি ভালো **স্ক্যানার** হলো [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html), অথবা একটি [**CLI সংস্করণ**](https://github.com/pandazheng/DylibHijack)।\
> এই কৌশল সম্পর্কে **প্রযুক্তিগত বিবরণসহ একটি প্রতিবেদন** [**এখানে**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) পাওয়া যাবে।

**উদাহরণ**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>সিমলিঙ্কযুক্ত এক্সিকিউটেবল এবং App Translocation

ডাউনলোড করা ডিস্ক ইমেজ বা ZIP থেকে প্রথমবার চালু করলে, [App Translocation](../../macos-security-protections/macos-gatekeeper.md) সাধারণত অ্যাপটিকে একটি এলোমেলো, শুধু-পঠনযোগ্য অবস্থান থেকে চালায়। মূল বান্ডেলের আপেক্ষিক পাথে নির্দেশিত বাহ্যিক ফাইলগুলো তখন আর পাওয়া যায় না।<sup>[[6]](#references)</sup> macOS 26-এর একটি প্রদর্শনীতে, `.app`-এর বদলে **অ্যাপের এক্সিকিউটেবলের সিমলিঙ্ক** খুললে সেটি মূল ডিস্ক-ইমেজ পাথ থেকে চালু হয়েছিল। এতে অন্যথায় বৈধ হাইজ্যাকের ক্ষেত্রে বাহ্যিক আপেক্ষিক dylib-এর অবস্থানটি পৌঁছানো সম্ভব থাকে।<sup>[[5]](#references)</sup>

Per testare questa variante, individua innanzitutto un'app attendibile con una ricerca relativa di dylib esterna e verifica le condizioni di [convalida della libreria](#library-validation). Mantieni invariata l'app firmata. Posiziona la dylib candidata nel percorso precedente in cui il loader effettuerà la ricerca, quindi crea un collegamento simbolico relativo all'eseguibile `Contents/MacOS` dell'app prima di impacchettare il contenitore di test. Dopo aver scaricato e montato il contenitore, apri quel collegamento simbolico in Finder e controlla il percorso del processo e le immagini caricate; un percorso sotto `AppTranslocation` indica che l’elusione non è avvenuta. Usa l'[esempio di creazione dell'hijacker](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) per abbinare le versioni della libreria e le esportazioni.<sup>[[5]](#references)</sup>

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

Questo riguarda solo la traslocazione. La valutazione di Gatekeeper, la notarizzazione e la convalida della libreria possono comunque rifiutare l'app o la dylib; l'assenza di `AppTranslocation` in `ps` non dimostra che il dirottatore sia stato caricato.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen হাইজ্যাকিং

> [!CAUTION]
> Ricorda che **si applicano anche le precedenti restrizioni di convalida della libreria** per eseguire attacchi di hijacking di Dlopen.

Da **`man dlopen`**:

- Quando il percorso **non contiene una barra** (cioè è solo un nome semplice), **dlopen() effettuerà una ricerca**. Se **`$DYLD_LIBRARY_PATH`** era impostata all'avvio, dyld **cercherà prima in quella directory**. Poi, se il file Mach-O chiamante o l'eseguibile principale specificano un **`LC_RPATH`**, dyld **cercherà in quelle** directory. Poi, se il processo è **senza restrizioni**, dyld cercherà nella **directory di lavoro corrente**. Infine, per i vecchi binari, dyld proverà alcuni percorsi di fallback. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** era impostata all'avvio, dyld cercherà in **quelle directory**; altrimenti cercherà in **`/usr/local/lib/`** (se il processo è senza restrizioni), e poi in **`/usr/lib/`** (queste informazioni sono tratte da **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (se senza restrizioni)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (se senza restrizioni)
  6. `/usr/lib/`

> [!CAUTION]
> Se il nome non contiene barre, ci sono due modi per effettuare un dirottamento:
>
> - Se un **`LC_RPATH`** è **scrivibile** (ma la firma viene verificata, quindi per farlo è necessario anche che il binario sia senza restrizioni)
> - Se il binario è **senza restrizioni** , è possibile caricare qualcosa dalla directory di lavoro corrente (o abusare di una delle variabili d'ambiente menzionate)

- Quando il percorso **sembra un percorso a un framework** (ad es. `/stuff/foo.framework/foo`), se **`$DYLD_FRAMEWORK_PATH`** era impostata all'avvio, dyld cercherà prima in quella directory il **percorso parziale del framework** (ad es. `foo.framework/foo`). Poi, dyld proverà il **percorso fornito così com'è** (usando la directory di lavoro corrente per i percorsi relativi). Infine, per i vecchi binari, dyld proverà alcuni percorsi di fallback. Se **`$DYLD_FALLBACK_FRAMEWORK_PATH`** era impostata all'avvio, dyld cercherà in quelle directory. Altrimenti, cercherà in **`/Library/Frameworks`** (su macOS, se il processo è senza restrizioni), poi in **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. percorso fornito (usando la directory di lavoro corrente per i percorsi relativi, se senza restrizioni)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (se senza restrizioni)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Se il percorso è di un framework, il modo per dirottarlo sarebbe:
>
> - Se il processo è **senza restrizioni**, abusando del **percorso relativo dalla directory di lavoro corrente** e delle variabili d'ambiente menzionate (anche se la documentazione non specifica se, quando il processo è soggetto a restrizioni, DYLD\_\* le variabili d'ambiente vengono rimosse)

- Quando il percorso **contiene una barra ma non è un percorso a un framework** (cioè è un percorso completo o parziale a una libreria dinamica), dlopen() cerca innanzitutto, se impostata, in **`$DYLD_LIBRARY_PATH`** (usando la parte finale del percorso). Poi, dyld **prova il percorso fornito** (usando la directory di lavoro corrente per i percorsi relativi, ma solo per i processi senza restrizioni). Infine, per i binari meno recenti, dyld proverà i percorsi di fallback. Se **`$DYLD_FALLBACK_LIBRARY_PATH`** era impostata all'avvio, dyld cercherà in quelle directory; altrimenti, cercherà in **`/usr/local/lib/`** (se il processo è senza restrizioni), e poi in **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. percorso fornito (usando la directory di lavoro corrente per i percorsi relativi, se senza restrizioni)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (se non è soggetto a restrizioni)
  5. `/usr/lib/`

> [!CAUTION]
> Se il nome contiene barre e non si tratta di un framework, il modo per dirottarlo sarebbe:
>
> - Se il binario è **senza restrizioni** , è possibile caricare qualcosa dalla directory di lavoro corrente (CWD) o da `/usr/local/lib` (oppure abusare di una delle variabili d'ambiente menzionate).

> [!TIP]
> Nota: **non esistono** file di configurazione per **controllare la ricerca di dlopen**.
>
> Nota: un eseguibile setuid/setgid o un altro processo che AMFI considera soggetto a restrizioni ha le variabili **`DYLD_*` eliminate**, ma non tutte le variabili d'ambiente. I soli entitlement non implicano questa restrizione; controlla separatamente [l'eliminazione da parte di AMFI](#prune-dyld_-env-variables) e la [convalida delle librerie](#library-validation).<sup>[[1]](#references)</sup>
>
> Nota: le piattaforme Apple usano file «universali» per combinare librerie a 32 e 64 bit. Ciò significa che **non esistono percorsi di ricerca separati per 32 e 64 bit**.
>
> Nota: sulle piattaforme Apple, la maggior parte delle librerie dinamiche del sistema operativo è **integrata nella cache dyld** e non esiste su disco. Pertanto, chiamare **`stat()`** per verificare in anticipo se una libreria dinamica del sistema operativo esiste **non funziona**. Tuttavia, **`dlopen_preflight()`** usa gli stessi passaggi di **`dlopen()`** per trovare un file Mach-O compatibile.

**Controllare i percorsi**

Esaminiamo tutte le opzioni con il codice seguente:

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

Se lo compili e lo esegui, puoi vedere **dove è stata cercata senza successo ciascuna libreria**. Puoi anche **filtrare i log del file system**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Dirottamento dei percorsi relativi

Se un **binario/app con privilegi** (come un SUID o un binario con entitlement potenti) sta **caricando una libreria tramite un percorso relativo** (ad esempio usando `@executable_path` o `@loader_path`) e ha la **convalida delle librerie disabilitata**, potrebbe essere possibile spostare il binario in una posizione in cui l'aggressore possa **modificare la libreria caricata tramite il percorso relativo** e sfruttarla per iniettare codice nel processo.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Eliminazione delle variabili d'ambiente `DYLD_*`

Le versioni precedenti di `dyld` (`dyld2.cpp`) decidevano questo all'interno del processo, usando `issetugid()`, `hasRestrictedSegment()` e `csops(CS_OPS_STATUS)`. Nella **versione attuale di `dyld`, la decisione è delegata ad AMFI** e il codice si trova in `ProcessConfig::Security::Security()` in `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Vale la pena estrarre due aspetti:

- L'eliminazione avviene solo su **macOS / Mac Catalyst / DriverKit** e solo quando AMFI non ha concesso **nessuno** dei seguenti entitlement: `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- La query ad AMFI riceve le proprietà dell'eseguibile stesso:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

dove `isRestricted()` verifica letteralmente la presenza del segmento `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` rimuove quindi **ogni** variabile il cui nome inizia con `DYLD_` e fa scorrere in basso i parametri `apple[]`, così che nemmeno i processi figli di un processo soggetto a restrizioni li ereditino:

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
> Conseguenza pratica: **`DYLD_*` viene eliminata quando il processo è soggetto a restrizioni** — setuid/setgid, una sezione `__RESTRICT/__restrict` oppure binari con runtime rafforzato/entitlement a cui AMFI nega i flag path/print. Se invece il processo ha solo la **convalida delle librerie** (`CS_REQUIRE_LV`), le variabili rimangono, ma la dylib inserita deve essere firmata dallo **stesso Team ID** (o da Apple); quindi, per poter effettivamente caricare codice, serve uno degli entitlement che disabilitano la convalida delle librerie.

Poiché ora la decisione spetta ad AMFI, il modo più rapido per sapere cosa otterrà un determinato binario è verificare su cosa si basa AMFI — entitlement e flag di firma — anziché guardare direttamente `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Verifica le restrizioni

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID e SGID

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

### <span class="translation-source-anchor" id="hardened-runtime"></span>Runtime rafforzato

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
> Nota che, anche se alcuni binari sono firmati con i flag **`0x0(none)`**, all'esecuzione possono ricevere dinamicamente il flag **`CS_RESTRICT`** e quindi questa tecnica non funzionerà.
>
> Puoi verificare se un processo ha questo flag con (ottieni [**csops qui**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> e poi verificare se il flag 0x800 è abilitato.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (controllo di `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (avvio del processo e inserimento delle librerie)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Dylib Hijacking su macOS: morto o vivo?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Creazione di pacchetti software per Mac da distribuire](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
