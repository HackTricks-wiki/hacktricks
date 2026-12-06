# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS-Bibliotheksinjektion

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Der Code von **dyld ist Open Source** und ist unter [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) zu finden. Er kann als Tar-Archiv über eine **URL wie** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**dyld-Prozess**

Sieh dir an, wie dyld Bibliotheken in Binärdateien lädt:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Siehe auch: [Reflektives Mach-O-Laden](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Dies ist vergleichbar mit [**LD_PRELOAD unter Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Damit kann für einen auszuführenden Prozess angegeben werden, eine bestimmte Bibliothek aus einem Pfad zu laden (sofern die Umgebungsvariable aktiviert ist)<sup>[[4]](#references)</sup>

Diese Technik kann auch **als ASEP-Technik verwendet werden** , da jede installierte Anwendung eine plist-Datei namens „Info.plist“ besitzt, über die sich mithilfe eines Schlüssels namens `LSEnvironmental` **Umgebungsvariablen zuweisen lassen** .

> [!TIP]
> Seit 2012 hat **Apple die Wirkung** von **`DYLD_INSERT_LIBRARIES`** drastisch eingeschränkt. Ein Prozess gilt als **eingeschränkt** – und `dyld` entfernt dann alle `DYLD_*`-Variablen aus seiner Umgebung –, wenn eine der folgenden Bedingungen erfüllt ist:
>
> - Die Binärdatei hat das Attribut `setuid/setgid`.
> - Die Mach-O-Datei enthält einen Abschnitt **`__RESTRICT/__restrict`** .
> - Die Binärdatei ist mit der gehärteten Laufzeitumgebung signiert, und AMFI gewährt ihr nicht die Berechtigungen „path/print variables“, d. h. ihr fehlt [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - **Berechtigungen** einer Binärdatei prüfen mit: `codesign -dv --entitlements :- </path/to/bin>`
>
> In aktuellen Versionen von `dyld` wird dies nicht mehr allein von `dyld` entschieden: `ProcessConfig::Security::Security()` fragt **AMFI** über `amfi_check_dyld_policy_self()` ab und ruft anschließend `pruneEnvVars()` auf. Der genaue Code wird weiter unten unter [DYLD_*-Umgebungsvariablen `DYLD_*`](#prune-dyld_-env-variables) erläutert.

### <span class="translation-source-anchor" id="library-validation"></span>Bibliotheksvalidierung

Selbst wenn die Binärdatei die Umgebungsvariable **`DYLD_INSERT_LIBRARIES`** zulässt, wird keine benutzerdefinierte Bibliothek geladen, wenn die Signatur der Bibliothek überprüft wird.

Um eine benutzerdefinierte Bibliothek zu laden, muss die Binärdatei über **eine der folgenden Berechtigungen** verfügen:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

oder die Binärdatei **darf nicht** über das **Flag für die gehärtete Laufzeitumgebung** oder das **Flag für die Bibliotheksvalidierung** verfügen.

Ob eine Binärdatei über eine **gehärtete Laufzeitumgebung** verfügt, lässt sich mit `codesign --display --verbose <bin>` prüfen, indem man das Runtime-Flag in **`CodeDirectory`** überprüft, zum Beispiel: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Eine Bibliothek lässt sich auch laden, wenn sie **mit demselben Zertifikat wie die Binärdatei signiert ist**.

Ein Beispiel für den (missbräuchlichen) Einsatz dieser Technik und eine Prüfung der Einschränkungen findest du unter:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib-Hijacking

> [!CAUTION]
> Denken Sie daran, dass **die vorherigen Einschränkungen der Library Validation ebenfalls gelten** , um Dylib-Hijacking-Angriffe durchzuführen.

Wie unter Windows können Sie unter macOS **Dylibs hijacken** , damit **Anwendungen beliebigen Code ausführen**. Von einem normalen Benutzerkonto aus ist dies möglicherweise nicht möglich, da das Schreiben in ein `.app`-Bundle zum Hijacken einer Bibliothek eine TCC-Berechtigung erfordern kann.\
Die Art und Weise, wie **macOS** -Anwendungen Bibliotheken **laden** , ist jedoch **stärker eingeschränkt** als unter Windows. Malware-Entwickler können diese Technik weiterhin zur **Tarnung** einsetzen, aber ein Missbrauch zur Ausweitung von Berechtigungen ist wesentlich unwahrscheinlicher.

Zunächst einmal ist es **häufiger** , dass **MacOS-Binärdateien den vollständigen Pfad** zu den zu ladenden Bibliotheken angeben. Zweitens sucht **MacOS niemals** in den Verzeichnissen von **$PATH** nach Bibliotheken.

Der **wichtigste** Teil des **Codes** , der mit dieser Funktionalität zusammenhängt, befindet sich in **`ImageLoader::recursiveLoadLibraries`** in `ImageLoader.cpp`.

Es gibt **4 verschiedene Header-Befehle** , mit denen eine Mach-O-Binärdatei Bibliotheken laden kann:

- Der Befehl **`LC_LOAD_DYLIB`** ist der gängige Befehl zum Laden einer Dylib.
- Der Befehl **`LC_LOAD_WEAK_DYLIB`** funktioniert wie der vorherige, aber wenn die Dylib nicht gefunden wird, wird die Ausführung ohne Fehler fortgesetzt.
- Der Befehl **`LC_REEXPORT_DYLIB`** vermittelt die Symbole einer anderen Bibliothek (oder exportiert sie erneut).
- Der Befehl **`LC_LOAD_UPWARD_DYLIB`** wird verwendet, wenn zwei Bibliotheken voneinander abhängen (dies wird als _aufwärts gerichtete Abhängigkeit_ bezeichnet).

Es gibt jedoch **2 Arten von Dylib-Hijacking**:

- **Fehlende schwach verknüpfte Bibliotheken**: Das bedeutet, dass die Anwendung versucht, eine Bibliothek zu laden, die nicht existiert und mit **LC_LOAD_WEAK_DYLIB** konfiguriert wurde. Wenn **ein Angreifer dann eine Dylib an der erwarteten Stelle ablegt, wird sie geladen**.
  - Die „schwache“ Verknüpfung bedeutet, dass die Anwendung weiterläuft, selbst wenn die Bibliothek nicht gefunden wird.
  - Der **zugehörige Code** befindet sich in der Funktion `ImageLoaderMachO::doGetDependentLibraries` von `ImageLoaderMachO.cpp`, wobei `lib->required` nur dann `false` ist, wenn `LC_LOAD_WEAK_DYLIB` zutrifft.
  - **Schwach verknüpfte Bibliotheken** in Binärdateien finden mit (weiter unten finden Sie ein Beispiel dafür, wie man Hijacking-Bibliotheken erstellt):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Konfiguration mit @rpath**: Mach-O-Binärdateien können die Befehle **`LC_RPATH`** und **`LC_LOAD_DYLIB`** enthalten. Je nach den **Werten** dieser Befehle werden **Bibliotheken** aus **verschiedenen Verzeichnissen** **geladen** .
  - **`LC_RPATH`** enthält die Pfade einiger Verzeichnisse, aus denen die Binärdatei Bibliotheken lädt.
  - **`LC_LOAD_DYLIB`** enthält den Pfad zu den zu ladenden Bibliotheken. Diese Pfade können **`@rpath`** enthalten, das durch die Werte in **`LC_RPATH`** **ersetzt** wird. Wenn **`LC_RPATH`** mehrere Pfade enthält, werden sie alle für die Suche nach der zu ladenden Bibliothek verwendet. Beispiel:
    - Wenn **`LC_LOAD_DYLIB`** `@rpath/library.dylib` enthält und **`LC_RPATH`** `/application/app.app/Contents/Framework/v1/` und `/application/app.app/Contents/Framework/v2/` enthält. Beide Ordner werden zum Laden von `library.dylib` verwendet. Wenn die Bibliothek nicht unter `[...]/v1/` vorhanden ist und ein Angreifer sie dort platzieren kann, kann er das Laden der Bibliothek unter `[...]/v2/` kapern, da die Reihenfolge der Pfade in **`LC_LOAD_DYLIB`** eingehalten wird.
  - **rpath-Pfade und Bibliotheken** in Binärdateien finden mit: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Ist der **Pfad** zum Verzeichnis, das die **Hauptausführungsdatei** enthält.
>
> **`@loader_path`**: Ist der **Pfad** zum **Verzeichnis** , das die **Mach-O-Binärdatei** enthält, in der sich der Ladebefehl befindet.
>
> - Bei Verwendung in einer ausführbaren Datei ist **`@loader_path`** im Grunde **dasselbe** wie **`@executable_path`**.
> - Bei Verwendung in einer **dylib** gibt **`@loader_path`** den **Pfad** zur **dylib** an.

Die Möglichkeit, diese Funktionalität zu missbrauchen, um **Rechte auszuweiten** , bestünde in dem seltenen Fall, dass eine **Anwendung** , die **von** **root** ausgeführt wird, auf der **Suche** nach einer **Bibliothek in einem Ordner sucht, in den der Angreifer Schreibrechte hat.**

> [!TIP]
> Ein nützlicher **Scanner** , um **fehlende Bibliotheken** in Anwendungen zu finden, ist [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) oder eine [**CLI-Version**](https://github.com/pandazheng/DylibHijack).\
> **Einen Bericht mit technischen Details** zu dieser Technik finden Sie [**hier**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Beispiel**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Symlink-Ausführungsdatei und App-Translocation

Beim ersten Start von einem heruntergeladenen Disk-Image oder einer ZIP-Datei wird die App durch [App Translocation](../../macos-security-protections/macos-gatekeeper.md) normalerweise von einem zufällig gewählten, schreibgeschützten Speicherort aus ausgeführt. Externe Dateien, auf die relativ zum ursprünglichen Bundle verwiesen wird, sind dann nicht verfügbar.<sup>[[6]](#references)</sup> In einer Demonstration mit macOS 26 wurde die App beim Öffnen eines **Symlinks zur ausführbaren App-Datei** anstelle der `.app` vom ursprünglichen Pfad des Disk-Images aus gestartet. Dadurch bleibt ein externer relativer Speicherort für eine dylib erreichbar, sodass ein ansonsten gültiger Hijack möglich ist.<sup>[[5]](#references)</sup>

Um diese Variante zu testen, ermitteln Sie zunächst eine vertrauenswürdige App mit einer relativen Suche nach einer externen dylib und überprüfen Sie die Bedingungen für die [Bibliotheksvalidierung](#library-validation). Verändern Sie die signierte App nicht. Legen Sie die infrage kommende dylib am früheren Pfad ab, den der Loader durchsuchen wird, und erstellen Sie anschließend vor dem Verpacken des Testcontainers einen relativen Symlink zur ausführbaren Datei unter `Contents/MacOS` der App. Laden Sie den Container herunter, hängen Sie ihn ein, öffnen Sie den Symlink im Finder und überprüfen Sie den Prozesspfad sowie die geladenen Images. Ein Pfad unter `AppTranslocation` bedeutet, dass die Umgehung nicht funktioniert hat. Verwenden Sie das [Beispiel zum Erstellen des Hijackers](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example), um passende Bibliotheksversionen und Exporte zu finden.<sup>[[5]](#references)</sup>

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

Dies betrifft nur die Translocation. Die Überprüfung durch Gatekeeper, die Notarisierung und die Bibliotheksvalidierung können die App oder die dylib weiterhin ablehnen. Das Fehlen von `AppTranslocation` in `ps` beweist nicht, dass der Hijacker geladen wurde.<sup>[[5]](#references)[[6]](#references)</sup>

## Dlopen-Hijacking

> [!CAUTION]
> Denken Sie daran, dass **auch die zuvor genannten Einschränkungen der Bibliotheksvalidierung** für Dlopen-Hijacking-Angriffe gelten.

Aus **`man dlopen`**:

- Wenn der Pfad **kein Schrägstrichzeichen enthält** (d. h. nur ein einfacher Dateiname ist), **führt dlopen() eine Suche durch**. Falls **`$DYLD_LIBRARY_PATH`** beim Start gesetzt wurde, wird dyld zuerst **in diesem Verzeichnis** suchen. Wenn als Nächstes die aufrufende Mach-O-Datei oder die Hauptprogrammdatei ein **`LC_RPATH`** angibt, wird dyld **in diesen** Verzeichnissen suchen. Wenn der Prozess als Nächstes **uneingeschränkt** ist, sucht dyld im **aktuellen Arbeitsverzeichnis**. Zuletzt versucht dyld bei älteren Binärdateien einige Ausweichmöglichkeiten. Falls **`$DYLD_FALLBACK_LIBRARY_PATH`** beim Start gesetzt wurde, sucht dyld in **diesen Verzeichnissen**; andernfalls sucht dyld in **`/usr/local/lib/`** (sofern der Prozess uneingeschränkt ist), und anschließend in **`/usr/lib/`** (diese Information stammt aus **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (sofern uneingeschränkt)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (sofern uneingeschränkt)
  6. `/usr/lib/`

> [!CAUTION]
> Wenn der Name keine Schrägstriche enthält, gibt es zwei Möglichkeiten für eine Übernahme:
>
> - Wenn ein **`LC_RPATH`** **beschreibbar** ist (die Signatur wird jedoch überprüft; dafür muss die Binärdatei also ebenfalls uneingeschränkt sein)
> - Wenn die Binärdatei **uneingeschränkt** ist; dann lässt sich etwas aus dem aktuellen Arbeitsverzeichnis laden (oder eine der erwähnten Umgebungsvariablen missbrauchen)

- Wenn der Pfad **wie ein Framework-Pfad aussieht** (z. B. `/stuff/foo.framework/foo`) und **`$DYLD_FRAMEWORK_PATH`** beim Start gesetzt wurde, sucht dyld zuerst in diesem Verzeichnis nach dem **Teilpfad des Frameworks** (z. B. `foo.framework/foo`). Als Nächstes versucht dyld den **angegebenen Pfad unverändert** (bei relativen Pfaden wird das aktuelle Arbeitsverzeichnis verwendet). Zuletzt versucht dyld bei älteren Binärdateien einige Ausweichmöglichkeiten. Falls **`$DYLD_FALLBACK_FRAMEWORK_PATH`** beim Start gesetzt wurde, sucht dyld in diesen Verzeichnissen. Andernfalls sucht es in **`/Library/Frameworks`** (unter macOS, sofern der Prozess uneingeschränkt ist) und anschließend in **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. angegebener Pfad (bei relativen Pfaden wird das aktuelle Arbeitsverzeichnis verwendet, sofern uneingeschränkt)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (sofern uneingeschränkt)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Bei einem Framework-Pfad wäre eine Übernahme folgendermaßen möglich:
>
> - Wenn der Prozess **uneingeschränkt** ist: Missbrauch des **relativen Pfads vom aktuellen Arbeitsverzeichnis** und der erwähnten Umgebungsvariablen (auch wenn in der Dokumentation nicht steht, dass die Umgebungsvariablen entfernt werden, wenn der Prozess eingeschränkt ist DYLD\_\*)

- Wenn der Pfad **einen Schrägstrich enthält, aber kein Framework-Pfad ist** (d. h. ein vollständiger oder partieller Pfad zu einer dylib), sucht dlopen() zuerst (sofern gesetzt) in **`$DYLD_LIBRARY_PATH`** (mit dem letzten Pfadbestandteil aus dem Pfad). Als Nächstes **versucht dyld den angegebenen Pfad** (bei relativen Pfaden wird das aktuelle Arbeitsverzeichnis verwendet, jedoch nur bei uneingeschränkten Prozessen). Zuletzt versucht dyld bei älteren Binärdateien einige Ausweichmöglichkeiten. Falls **`$DYLD_FALLBACK_LIBRARY_PATH`** beim Start gesetzt wurde, sucht dyld in diesen Verzeichnissen; andernfalls sucht dyld in **`/usr/local/lib/`** (sofern der Prozess uneingeschränkt ist) und anschließend in **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. angegebener Pfad (bei relativen Pfaden wird das aktuelle Arbeitsverzeichnis verwendet, sofern uneingeschränkt)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (wenn uneingeschränkt)
  5. `/usr/lib/`

> [!CAUTION]
> Wenn der Name Schrägstriche enthält und es sich nicht um ein Framework handelt, lässt es sich folgendermaßen kapern:
>
> - Wenn die Binärdatei **uneingeschränkt** ist, ist es möglich, etwas aus dem CWD oder `/usr/local/lib` zu laden (oder eine der genannten Umgebungsvariablen zu missbrauchen).

> [!TIP]
> Hinweis: Es gibt **keine** Konfigurationsdateien, mit denen sich die **Suche von dlopen steuern** lässt.
>
> Hinweis: Bei einer setuid-/setgid-ausführbaren Datei oder einem anderen Prozess, den AMFI als eingeschränkt behandelt, werden die **`DYLD_*`-Variablen entfernt**, nicht alle Umgebungsvariablen. Entitlements allein bedeuten nicht, dass diese Einschränkung gilt; prüfe [AMFI-Bereinigung](#prune-dyld_-env-variables) und [Bibliotheksvalidierung](#library-validation) getrennt.<sup>[[1]](#references)</sup>
>
> Hinweis: Apple-Plattformen verwenden „Universal“-Dateien, um 32-Bit- und 64-Bit-Bibliotheken zusammenzufassen. Das bedeutet, dass es **keine separaten Suchpfade für 32-Bit und 64-Bit** gibt.
>
> Hinweis: Auf Apple-Plattformen sind die meisten Betriebssystem-Dylibs **im dyld-Cache zusammengefasst** und nicht auf der Festplatte vorhanden. Daher **funktioniert es nicht**, vorab mit **`stat()`** zu prüfen, ob eine OS-Dylib existiert. **`dlopen_preflight()`** verwendet jedoch dieselben Schritte wie **`dlopen()`** , um eine kompatible mach-o-Datei zu finden.

**Pfade prüfen**

Sehen wir uns alle Optionen anhand des folgenden Codes an:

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

Wenn du den Code kompilierst und ausführst, kannst du sehen, **an welchen Orten erfolglos nach den einzelnen Bibliotheken gesucht wurde**. Außerdem kannst du die **FS-Protokolle filtern**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Hijacking relativer Pfade

Wenn eine **privilegierte Binärdatei/App** (wie eine SUID-Datei oder eine Binärdatei mit weitreichenden Entitlements) eine Bibliothek über einen **relativen Pfad lädt** (zum Beispiel über `@executable_path` oder `@loader_path`) und die **Bibliotheksvalidierung deaktiviert** ist, könnte es möglich sein, die Binärdatei an einen Ort zu verschieben, an dem der Angreifer die **über den relativen Pfad geladene Bibliothek verändern** kann, und sie zu missbrauchen, um Code in den Prozess einzuschleusen.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>`DYLD_*`-Umgebungsvariablen entfernen

Ältere Versionen von `dyld` (`dyld2.cpp`) entschieden dies prozessintern mithilfe von `issetugid()`, `hasRestrictedSegment()` und `csops(CS_OPS_STATUS)`. Bei aktuellem **`dyld` wird die Entscheidung an AMFI delegiert**, und der Code befindet sich in `ProcessConfig::Security::Security()` in `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Zwei Dinge sind dabei besonders hervorzuheben:

- Die Bereinigung erfolgt nur unter **macOS / Mac Catalyst / DriverKit** — und nur, wenn AMFI **keines** der folgenden Elemente gewährt hat: `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Die AMFI-Abfrage erhält die Eigenschaften der ausführbaren Datei:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

wobei `isRestricted()` schlicht die Prüfung des `__RESTRICT`-Segments ist (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` entfernt dann **jede** Variable, deren Name mit `DYLD_` beginnt, und verschiebt die Parameter in `apple[]` nach unten, sodass auch die Kindprozesse eines eingeschränkten Prozesses sie nicht erben:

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
> Praktische Folge: **`DYLD_*` wird entfernt, wenn der Prozess eingeschränkt ist** — etwa bei setuid/setgid, einem Abschnitt `__RESTRICT/__restrict` oder gehärteten Laufzeitumgebungen bzw. mit Berechtigungen versehenen Binärdateien, denen AMFI die Pfad-/Ausgabe-Flags verweigert. Wenn der Prozess stattdessen nur über **Library Validation** (`CS_REQUIRE_LV`) verfügt, bleiben die Variablen erhalten, aber die eingefügte dylib muss mit derselben **Team-ID** (oder von Apple) signiert sein. Daher benötigen Sie eine der Berechtigungen, die die Library Validation deaktivieren, damit tatsächlich Code geladen wird.

Da die Entscheidung nun bei AMFI liegt, lässt sich am schnellsten feststellen, was eine bestimmte Binärdatei erhält, indem man prüft, worauf AMFI achtet – Berechtigungen und Signierungsflags – statt auf `dyld` selbst:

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

Erstellen Sie ein neues Zertifikat im Schlüsselbund und verwenden Sie es, um die Binärdatei zu signieren:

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
> Beachten Sie, dass selbst Binärdateien, die mit den Flags **`0x0(none)`** signiert sind, bei der Ausführung dynamisch das Flag **`CS_RESTRICT`** erhalten können. Daher funktioniert diese Technik bei ihnen nicht.
>
> Sie können mit [**csops hier**](https://github.com/axelexic/CSOps) prüfen, ob ein Prozess dieses Flag hat:
>
> ```bash
> csops -status <pid>
> ```
>
> Prüfen Sie dann, ob das Flag 0x800 aktiviert ist.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [dyld – `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (Prüfung von `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer – `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (Prozessstart und Einfügen von Bibliotheken)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Dylib-Hijacking unter macOS: tot oder lebendig?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Mac-Software für die Verteilung paketieren](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
