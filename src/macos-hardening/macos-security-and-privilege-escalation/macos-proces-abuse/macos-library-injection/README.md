# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS-Bibliotheksinjektion

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Der Code von **dyld ist Open Source** und unter [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) zu finden. Außerdem kann er als Tar-Archiv über eine **URL wie** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) heruntergeladen werden.

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld-Prozess**

Sieh dir hier an, wie Dyld Bibliotheken in Binärdateien lädt:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Siehe auch: [Reflektives Laden von Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Dies entspricht [**LD_PRELOAD unter Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Damit lässt sich für einen Prozess, der gestartet werden soll, festlegen, dass er eine bestimmte Bibliothek von einem Pfad lädt (sofern die Umgebungsvariable aktiviert ist)<sup>[[4]](#references)</sup>

Diese Technik kann auch **als ASEP-Technik verwendet werden**, da jede installierte Anwendung eine Plist namens „Info.plist“ besitzt, die über einen Schlüssel namens `LSEnvironmental` die **Zuweisung von Umgebungsvariablen** ermöglicht.

> [!TIP]
> Seit 2012 hat **Apple die Wirkung** von **`DYLD_INSERT_LIBRARIES`** **drastisch eingeschränkt**. Ein Prozess gilt als **eingeschränkt** – und `dyld` entfernt dann sämtliche `DYLD_*`-Variablen aus seiner Umgebung –, wenn eine der folgenden Bedingungen zutrifft:
>
> - Die Binärdatei ist `setuid/setgid`
> - Die Mach-O-Datei enthält eine **`__RESTRICT/__restrict`**-Sektion
> - Die Binärdatei ist mit der Hardened Runtime signiert, und AMFI gewährt ihr keine Berechtigungen für „path/print variables“, d. h., ihr fehlt [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Prüfe die **Entitlements** einer Binärdatei mit: `codesign -dv --entitlements :- </path/to/bin>`
>
> Im aktuellen `dyld` wird dies nicht mehr allein von `dyld` entschieden: `ProcessConfig::Security::Security()` fragt **AMFI** über `amfi_check_dyld_policy_self()` ab und ruft dann `pruneEnvVars()` auf. Der genaue Code wird weiter unten unter [`DYLD_*`-Umgebungsvariablen entfernen](#prune-dyld_-env-variables) durchgegangen.

### <span class="translation-source-anchor" id="library-validation"></span>Bibliotheksvalidierung

Selbst wenn die Binärdatei die Umgebungsvariable **`DYLD_INSERT_LIBRARIES`** zulässt, lädt sie keine benutzerdefinierte Bibliothek, wenn sie deren Signatur validiert.

Um eine benutzerdefinierte Bibliothek zu laden, benötigt die Binärdatei **eines der folgenden Entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

Andernfalls sollte die Binärdatei **weder** das **Hardened-Runtime-Flag** noch das **Library-Validation-Flag** haben.

Ob für eine Binärdatei die **Hardened Runtime** aktiviert ist, kannst du mit `codesign --display --verbose <bin>` prüfen, indem du das Runtime-Flag in **`CodeDirectory`** überprüfst, etwa so: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Du kannst eine Bibliothek auch laden, wenn sie **mit demselben Zertifikat wie die Binärdatei signiert** ist.

Ein Beispiel dafür, wie sich dies (miss)brauchen lässt und wie du die Einschränkungen überprüfst, findest du hier:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib-Hijacking

> [!CAUTION]
> Denke daran, dass **die zuvor genannten Einschränkungen der Bibliotheksvalidierung auch gelten**, wenn du Dylib-Hijacking-Angriffe durchführst.

Wie unter Windows kannst du auch unter macOS **Dylibs kapern**, um **Anwendungen zur Ausführung beliebigen Codes zu bringen**. Mit einem gewöhnlichen Benutzerkonto ist dies möglicherweise nicht möglich, da das Schreiben in ein `.app`-Bundle zum Kapern einer Bibliothek eine TCC-Berechtigung erfordern kann.\
Allerdings ist die Art und Weise, wie **macOS**-Anwendungen Bibliotheken **laden**, **stärker eingeschränkt** als unter Windows. Malware-Entwickler können diese Technik weiterhin zur **Tarnung** nutzen, aber ein Missbrauch zur Rechteausweitung ist deutlich weniger wahrscheinlich.

Erstens kommt es **häufiger vor**, dass **MacOS-Binärdateien den vollständigen Pfad** der zu ladenden Bibliotheken angeben. Zweitens **sucht MacOS niemals** in den Verzeichnissen von **$PATH** nach Bibliotheken.

Der **Hauptteil** des hierfür relevanten **Codes** befindet sich in **`ImageLoader::recursiveLoadLibraries`** in `ImageLoader.cpp`.

Eine Mach-O-Binärdatei kann **4 verschiedene Header-Commands** verwenden, um Bibliotheken zu laden:

- Das Command **`LC_LOAD_DYLIB`** ist das übliche Command zum Laden einer Dylib.
- Das Command **`LC_LOAD_WEAK_DYLIB`** funktioniert wie das vorherige, aber wenn die Dylib nicht gefunden wird, läuft die Ausführung ohne Fehler weiter.
- Das Command **`LC_REEXPORT_DYLIB`** leitet die Symbole einer anderen Bibliothek weiter (oder exportiert sie erneut).
- Das Command **`LC_LOAD_UPWARD_DYLIB`** wird verwendet, wenn zwei Bibliotheken voneinander abhängen (dies wird als _Aufwärtsabhängigkeit_ bezeichnet).

Allerdings gibt es **2 Arten von Dylib-Hijacking**:

- **Fehlende schwach verknüpfte Bibliotheken**: Das bedeutet, dass die Anwendung versucht, eine nicht vorhandene Bibliothek zu laden, die mit **LC_LOAD_WEAK_DYLIB** konfiguriert ist. **Wenn ein Angreifer eine Dylib dort platziert, wo sie erwartet wird, wird sie geladen**.
  - Dass die Verknüpfung „schwach“ ist, bedeutet, dass die Anwendung weiterläuft, auch wenn die Bibliothek nicht gefunden wird.
  - Der **zugehörige Code** befindet sich in der Funktion `ImageLoaderMachO::doGetDependentLibraries` von `ImageLoaderMachO.cpp`, wo `lib->required` nur dann `false` ist, wenn `LC_LOAD_WEAK_DYLIB` wahr ist.
  - **Finde schwach verknüpfte Bibliotheken** in Binärdateien mit Folgendem (weiter unten findest du ein Beispiel dafür, wie du Bibliotheken für Hijacking erstellst):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Mit @rpath konfiguriert**: Mach-O-Binärdateien können die Befehle **`LC_RPATH`** und **`LC_LOAD_DYLIB`** enthalten. Abhängig von den **Werten** dieser Befehle werden **Bibliotheken** aus **verschiedenen Verzeichnissen** **geladen**.
  - **`LC_RPATH`** enthält die Pfade einiger Ordner, aus denen die Binärdatei Bibliotheken lädt.
  - **`LC_LOAD_DYLIB`** enthält die Pfade zu bestimmten Bibliotheken, die geladen werden sollen. Diese Pfade können **`@rpath`** enthalten, das durch die Werte in **`LC_RPATH`** **ersetzt** wird. Wenn **`LC_RPATH`** mehrere Pfade enthält, werden alle für die Suche nach der zu ladenden Bibliothek verwendet. Beispiel:
    - Wenn **`LC_LOAD_DYLIB`** den Wert `@rpath/library.dylib` enthält und **`LC_RPATH`** die Werte `/application/app.app/Contents/Framework/v1/` und `/application/app.app/Contents/Framework/v2/` enthält, werden beide Ordner verwendet, um `library.dylib` zu laden. Falls die Bibliothek in `[...]/v1/` nicht existiert, könnte ein Angreifer sie dort platzieren, um das Laden der Bibliothek aus `[...]/v2/` zu übernehmen, da die Reihenfolge der Pfade in **`LC_LOAD_DYLIB`** eingehalten wird.
  - **Rpath-Pfade und Bibliotheken finden** in Binärdateien mit: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Ist der **Pfad** zum Verzeichnis, das die **ausführbare Hauptdatei** enthält.
>
> **`@loader_path`**: Ist der **Pfad** zum **Verzeichnis**, das die **Mach-O-Binärdatei** mit dem Ladebefehl enthält.
>
> - Bei Verwendung in einer ausführbaren Datei ist **`@loader_path`** praktisch **identisch** mit **`@executable_path`**.
> - Bei Verwendung in einer **dylib** liefert **`@loader_path`** den **Pfad** zur **dylib**.

Diese Funktionalität ließe sich zur **Rechteausweitung** in dem seltenen Fall missbrauchen, dass eine **Anwendung**, die **von** **root** ausgeführt wird, in einem Ordner, für den der Angreifer Schreibrechte hat, **nach** einer **Bibliothek sucht**.

> [!TIP]
> Ein nützlicher **Scanner**, um **fehlende Bibliotheken** in Anwendungen zu finden, ist [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) oder eine [**CLI-Version**](https://github.com/pandazheng/DylibHijack).\
> Einen nützlichen **Bericht mit technischen Details** zu dieser Technik gibt es [**hier**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Beispiel**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dlopen-Hijacking

> [!CAUTION]
> Beachte, dass für Dlopen-Hijacking-Angriffe auch die **zuvor genannten Einschränkungen der Library Validation gelten**.

Aus **`man dlopen`**:

- Wenn der Pfad **keinen Schrägstrich enthält** (also nur aus einem Dateinamen besteht), **führt dlopen() eine Suche durch**. Wenn **`$DYLD_LIBRARY_PATH`** beim Start gesetzt war, sucht dyld zuerst **in diesem Verzeichnis**. Wenn die aufrufende Mach-O-Datei oder die ausführbare Hauptdatei eine **`LC_RPATH`** angibt, sucht dyld anschließend **in diesen** Verzeichnissen. Ist der Prozess **uneingeschränkt**, sucht dyld danach im **aktuellen Arbeitsverzeichnis**. Für alte Binärdateien versucht dyld schließlich noch einige Ausweichpfade. Wenn **`$DYLD_FALLBACK_LIBRARY_PATH`** beim Start gesetzt war, sucht dyld in **diesen Verzeichnissen**; andernfalls sucht dyld in **`/usr/local/lib/`** (falls der Prozess uneingeschränkt ist) und danach in **`/usr/lib/`** (diese Informationen stammen aus **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(falls uneingeschränkt)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (falls uneingeschränkt)
  6. `/usr/lib/`

> [!CAUTION]
> Wenn der Name keine Schrägstriche enthält, gibt es zwei Möglichkeiten für ein Hijacking:
>
> - Wenn ein **`LC_RPATH`** **beschreibbar** ist (die Signatur wird allerdings geprüft; dafür muss die Binärdatei also ebenfalls uneingeschränkt sein)
> - Wenn die Binärdatei **uneingeschränkt** ist und sich dadurch etwas aus dem aktuellen Arbeitsverzeichnis laden lässt (oder indem eine der genannten Umgebungsvariablen missbraucht wird)

- Wenn der Pfad **wie ein Framework-Pfad aussieht** (z. B. `/stuff/foo.framework/foo`), sucht dyld, sofern **`$DYLD_FRAMEWORK_PATH`** beim Start gesetzt war, zuerst in diesem Verzeichnis nach dem **relativen Framework-Pfad** (z. B. `foo.framework/foo`). Danach versucht dyld, den **angegebenen Pfad unverändert** zu verwenden (bei relativen Pfaden unter Verwendung des aktuellen Arbeitsverzeichnisses). Für alte Binärdateien versucht dyld schließlich noch einige Ausweichpfade. Wenn **`$DYLD_FALLBACK_FRAMEWORK_PATH`** beim Start gesetzt war, sucht dyld in diesen Verzeichnissen. Andernfalls sucht dyld in **`/Library/Frameworks`** (unter macOS, falls der Prozess uneingeschränkt ist) und danach in **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. angegebener Pfad (bei relativen Pfaden unter Verwendung des aktuellen Arbeitsverzeichnisses, falls uneingeschränkt)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (falls uneingeschränkt)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Bei einem Framework-Pfad wäre ein Hijacking folgendermaßen möglich:
>
> - Wenn der Prozess **uneingeschränkt** ist, durch Missbrauch des **relativen Pfads aus dem aktuellen Arbeitsverzeichnis** oder der genannten Umgebungsvariablen (auch wenn die Dokumentation es nicht erwähnt: Bei einem eingeschränkten Prozess werden DYLD\_\*-Umgebungsvariablen entfernt)

- Wenn der Pfad **einen Schrägstrich enthält, aber kein Framework-Pfad ist** (also ein vollständiger Pfad oder ein Teilpfad zu einer dylib), sucht dlopen() zuerst, sofern gesetzt, in **`$DYLD_LIBRARY_PATH`** (mit dem Dateinamen aus dem Pfad). Danach **versucht dyld den angegebenen Pfad** (bei relativen Pfaden unter Verwendung des aktuellen Arbeitsverzeichnisses, aber nur bei uneingeschränkten Prozessen). Für ältere Binärdateien versucht dyld schließlich Ausweichpfade. Wenn **`$DYLD_FALLBACK_LIBRARY_PATH`** beim Start gesetzt war, sucht dyld in diesen Verzeichnissen; andernfalls sucht dyld in **`/usr/local/lib/`** (falls der Prozess uneingeschränkt ist) und danach in **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. angegebener Pfad (bei relativen Pfaden unter Verwendung des aktuellen Arbeitsverzeichnisses, falls uneingeschränkt)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (falls uneingeschränkt)
  5. `/usr/lib/`

> [!CAUTION]
> Wenn der Name Schrägstriche enthält, aber kein Framework-Pfad ist, wäre ein Hijacking folgendermaßen möglich:
>
> - Wenn die Binärdatei **uneingeschränkt** ist und sich dadurch etwas aus dem aktuellen Arbeitsverzeichnis oder aus `/usr/local/lib` laden lässt (oder indem eine der genannten Umgebungsvariablen missbraucht wird)

> [!TIP]
> Hinweis: Es gibt **keine** Konfigurationsdateien, mit denen sich die **Suche von dlopen steuern** lässt.
>
> Hinweis: Wenn die ausführbare Hauptdatei eine **set\[ug]id-Binärdatei ist oder mit Entitlements codesigniert wurde**, werden **alle Umgebungsvariablen ignoriert**, und es kann nur ein vollständiger Pfad verwendet werden ([siehe Einschränkungen für DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) für weitere Details).
>
> Hinweis: Apple-Plattformen verwenden „universelle“ Dateien, um 32-Bit- und 64-Bit-Bibliotheken zu kombinieren. Das bedeutet, dass es **keine getrennten Suchpfade für 32-Bit- und 64-Bit-Bibliotheken** gibt.
>
> Hinweis: Auf Apple-Plattformen sind die meisten OS-dylibs **im dyld-Cache zusammengefasst** und existieren nicht als Dateien auf dem Datenträger. Daher funktioniert es **nicht**, mit **`stat()`** vorab zu prüfen, ob eine OS-dylib existiert. **`dlopen_preflight()`** verwendet jedoch dieselben Schritte wie **`dlopen()`**, um eine kompatible Mach-O-Datei zu finden.

**Pfade prüfen**

Prüfen wir alle Möglichkeiten mit dem folgenden Code:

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

Wenn du es kompilierst und ausführst, kannst du sehen, **an welchen Orten nach jeder Bibliothek erfolglos gesucht wurde**. Außerdem könntest du **die FS-Logs filtern**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Hijacking relativer Pfade

Wenn ein **privilegiertes Binary oder eine privilegierte App** (etwa ein SUID-Binary oder ein Binary mit weitreichenden Berechtigungen) eine Bibliothek über einen **relativen Pfad lädt** (beispielsweise mit `@executable_path` oder `@loader_path`) und **Library Validation deaktiviert ist**, könnte sich das Binary an einen Ort verschieben lassen, an dem ein Angreifer **die über den relativen Pfad geladene Bibliothek verändern** und dadurch Code in den Prozess einschleusen kann.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Bereinigung von `DYLD_*`-Umgebungsvariablen

In älteren `dyld`-Versionen (`dyld2.cpp`) wurde dies innerhalb des Prozesses mit `issetugid()`, `hasRestrictedSegment()` und `csops(CS_OPS_STATUS)` entschieden. In **aktuellen `dyld` wird die Entscheidung an AMFI delegiert**, und der Code befindet sich in `ProcessConfig::Security::Security()` in `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Daraus lassen sich zwei Dinge ableiten:

- Pruning findet nur unter **macOS / Mac Catalyst / DriverKit** statt — und nur dann, wenn AMFI **keine** der Berechtigungen `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` gewährt hat.
- Die AMFI-Abfrage erhält die Eigenschaften der ausführbaren Datei selbst:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

wobei `isRestricted()` wörtlich die `__RESTRICT`-Segmentprüfung (`mach_o/UnsafeHeader.cpp`) ist:<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` entfernt dann **jede** Variable, deren Name mit `DYLD_` beginnt, und verschiebt die `apple[]`-Parameter nach unten, sodass auch die Kindprozesse eines eingeschränkten Prozesses sie nicht erben:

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
> Praktische Konsequenz: **`DYLD_*` wird entfernt, wenn der Prozess eingeschränkt ist** — etwa durch setuid/setgid, einen `__RESTRICT/__restrict`-Abschnitt oder Binärdateien mit Hardened Runtime bzw. entsprechenden Entitlements, denen AMFI die path/print-Flags nicht gewährt. Wenn der Prozess dagegen nur der **Library Validation** (`CS_REQUIRE_LV`) unterliegt, bleiben die Variablen erhalten, aber die eingeschleuste dylib muss mit derselben **Team ID** (oder von Apple) signiert sein. Damit der Code tatsächlich zur Ausführung kommt, benötigst du also eines der Entitlements, die Library Validation deaktivieren.

Da nun AMFI die Entscheidung trifft, lässt sich am schnellsten feststellen, welche Berechtigungen eine bestimmte Binärdatei erhält, indem man die Kriterien prüft, auf die AMFI achtet — Entitlements und Signierungs-Flags —, statt `dyld` selbst zu untersuchen:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Einschränkungen prüfen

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

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Abschnitt `__RESTRICT` mit Segment `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Gehärtete Laufzeitumgebung

Erstelle ein neues Zertifikat in Keychain und verwende es, um die Binärdatei zu signieren:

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
> Beachte, dass Binärdateien, die mit den Flags **`0x0(none)`** signiert sind, bei der Ausführung dynamisch das Flag **`CS_RESTRICT`** erhalten können. Daher funktioniert diese Technik bei ihnen nicht.
>
> Du kannst prüfen, ob ein Prozess dieses Flag hat (siehe [**csops hier**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> und dann prüfen, ob das Flag 0x800 aktiviert ist.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT`-Prüfung)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (Prozessstart und Einfügen von Bibliotheken)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
