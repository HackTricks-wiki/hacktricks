# <span class="translation-source-anchor" id="macos-library-injection"></span>Wstrzykiwanie bibliotek w macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Kod **dyld jest otwartoźródłowy** i można go znaleźć pod adresem [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), a archiwum tar można pobrać z **adresu URL, takiego jak** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Proces dyld**

Zobacz, jak dyld ładuje biblioteki w plikach binarnych:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Zobacz też: [Odbicie przy ładowaniu Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Działa to podobnie jak [**LD_PRELOAD w systemie Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Pozwala wskazać procesowi, który ma zostać uruchomiony, konkretną bibliotekę do załadowania z określonej ścieżki (jeśli zmienna środowiskowa jest włączona)<sup>[[4]](#references)</sup>

Technika ta może być również **wykorzystana jako technika ASEP** , ponieważ każda zainstalowana aplikacja ma plik plist o nazwie „Info.plist”, który umożliwia **przypisywanie zmiennych środowiskowych** za pomocą klucza o nazwie `LSEnvironmental`.

> [!TIP]
> Od 2012 roku **Apple drastycznie ograniczyło możliwości** **`DYLD_INSERT_LIBRARIES`**. Proces uznaje się za **ograniczony** — a następnie `dyld` usuwa ze środowiska wszystkie zmienne `DYLD_*` — jeśli zachodzi którykolwiek z poniższych warunków:
>
> - Plik binarny ma ustawiony bit `setuid/setgid`
> - Plik Mach-O zawiera sekcję **`__RESTRICT/__restrict`**
> - Plik binarny jest podpisany z użyciem hardened runtime, a AMFI nie przyznaje mu uprawnień „path/print variables”, tj. nie ma uprawnienia [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Sprawdź **uprawnienia** pliku binarnego za pomocą: `codesign -dv --entitlements :- </path/to/bin>`
>
> W bieżącej wersji `dyld` decyzja ta nie jest już podejmowana wyłącznie przez `dyld`: `ProcessConfig::Security::Security()` odpytuje **AMFI** za pomocą `amfi_check_dyld_policy_self()`, a następnie wywołuje `pruneEnvVars()`. Dokładny przebieg kodu omówiono poniżej w sekcji [Przycinanie zmiennych środowiskowych `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Weryfikacja bibliotek

Nawet jeśli plik binarny zezwala na użycie zmiennej środowiskowej **`DYLD_INSERT_LIBRARIES`** , nie załaduje niestandardowej biblioteki, jeśli weryfikuje jej podpis.

Aby załadować niestandardową bibliotekę, plik binarny musi mieć **jedno z poniższych uprawnień**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

albo plik binarny **nie powinien** mieć **flagi hardened runtime** ani **flagi weryfikacji bibliotek**.

Możesz sprawdzić, czy plik binarny ma włączony **hardened runtime** , używając `codesign --display --verbose <bin>` i sprawdzając flagę runtime w **`CodeDirectory`** , na przykład: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Możesz też załadować bibliotekę, jeśli jest **podpisana tym samym certyfikatem co plik binarny**.

Przykład wykorzystania tej techniki i omówienie ograniczeń znajdziesz w:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Przechwytywanie dylib

> [!CAUTION]
> Pamiętaj, że **wcześniejsze ograniczenia weryfikacji bibliotek również mają zastosowanie** przy przeprowadzaniu ataków polegających na przechwytywaniu dylib.

Podobnie jak w systemie Windows, w macOS możesz **przechwytywać dylib** , aby skłonić **aplikacje do wykonywania dowolnego kodu**. Zwykłe konto użytkownika może nie mieć takiej możliwości, ponieważ zapis wewnątrz pakietu `.app` w celu przechwycenia biblioteki może wymagać uprawnienia TCC.\
Jednak sposób, w jaki aplikacje **macOS** **ładują** biblioteki, jest **bardziej ograniczony** niż w systemie Windows. Twórcy złośliwego oprogramowania nadal mogą wykorzystywać tę technikę do **ukrywania się**, ale znacznie rzadziej wykorzystują ją do eskalacji uprawnień.

Przede wszystkim **częściej** można spotkać pliki binarne systemu **MacOS, które wskazują pełną ścieżkę** do ładowanych bibliotek. Po drugie, **MacOS nigdy nie przeszukuje** folderów zdefiniowanych w **$PATH** w poszukiwaniu bibliotek.

**Główna** część **kodu** obsługującego tę funkcjonalność znajduje się w **`ImageLoader::recursiveLoadLibraries`** w pliku `ImageLoader.cpp`.

Plik binarny macho może użyć **4 różnych poleceń nagłówka** do ładowania bibliotek:

- Polecenie **`LC_LOAD_DYLIB`** jest standardowym poleceniem służącym do ładowania dylib.
- Polecenie **`LC_LOAD_WEAK_DYLIB`** działa tak jak poprzednie, ale jeśli dylib nie zostanie znaleziona, wykonywanie jest kontynuowane bez błędu.
- Polecenie **`LC_REEXPORT_DYLIB`** pośredniczy w udostępnianiu (lub ponownie eksportuje) symbole z innej biblioteki.
- Polecenie **`LC_LOAD_UPWARD_DYLIB`** jest używane, gdy dwie biblioteki zależą od siebie (nazywa się to _zależnością w górę_).

Istnieją jednak **2 rodzaje przechwytywania dylib**:

- **Brakujące biblioteki z słabym wiązaniem**: Oznacza to, że aplikacja spróbuje załadować nieistniejącą bibliotekę skonfigurowaną za pomocą **LC_LOAD_WEAK_DYLIB**. Następnie **jeśli atakujący umieści dylib w oczekiwanym miejscu, zostanie ona załadowana**.
  - Fakt, że wiązanie jest „słabe”, oznacza, że aplikacja będzie działać dalej, nawet jeśli biblioteka nie zostanie znaleziona.
  - **Powiązany z tym kod** znajduje się w funkcji `ImageLoaderMachO::doGetDependentLibraries` w pliku `ImageLoaderMachO.cpp`, gdzie `lib->required` ma wartość `false` tylko wtedy, gdy `LC_LOAD_WEAK_DYLIB` ma wartość true.
  - **Znajdź biblioteki z słabym wiązaniem** w plikach binarnych za pomocą (poniżej znajduje się przykład tworzenia bibliotek do przechwytywania):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Skonfigurowane z użyciem @rpath**: pliki binarne Mach-O mogą zawierać polecenia **`LC_RPATH`** i **`LC_LOAD_DYLIB`**. Na podstawie **wartości** tych poleceń **biblioteki** będą **ładowane** z **różnych katalogów**.
  - **`LC_RPATH`** zawiera ścieżki do folderów używanych przez plik binarny do ładowania bibliotek.
  - **`LC_LOAD_DYLIB`** zawiera ścieżkę do konkretnych bibliotek, które mają zostać załadowane. Te ścieżki mogą zawierać **`@rpath`**, które zostanie **zastąpione** wartościami z **`LC_RPATH`**. Jeśli w **`LC_RPATH`** znajduje się kilka ścieżek, każda z nich zostanie użyta do wyszukania biblioteki, która ma zostać załadowana. Przykład:
    - Jeśli **`LC_LOAD_DYLIB`** zawiera `@rpath/library.dylib`, a **`LC_RPATH`** zawiera `/application/app.app/Contents/Framework/v1/` oraz `/application/app.app/Contents/Framework/v2/`. Oba foldery zostaną użyte do załadowania `library.dylib`. Jeśli biblioteka nie istnieje w `[...]/v1/`, a atakujący może ją tam umieścić, może przejąć ładowanie biblioteki z `[...]/v2/`, ponieważ przestrzegana jest kolejność ścieżek w **`LC_LOAD_DYLIB`** .
  - **Znajdź ścieżki rpath i biblioteki** w plikach binarnych za pomocą: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: To **ścieżka** do katalogu zawierającego **główny plik wykonywalny**.
>
> **`@loader_path`**: To **ścieżka** do **katalogu** zawierającego **plik binarny Mach-O** , w którym znajduje się polecenie ładowania.
>
> - W przypadku użycia w pliku wykonywalnym **`@loader_path`** jest w praktyce **tym samym** co **`@executable_path`**.
> - W przypadku użycia w **bibliotece dylib** **`@loader_path`** wskazuje **ścieżkę** do **biblioteki dylib**.

Sposobem na **eskalację uprawnień** z wykorzystaniem tej funkcji byłby rzadki przypadek, gdy **aplikacja** uruchamiana **przez** **użytkownika root** **szuka** jakiejś **biblioteki w folderze, do którego atakujący ma uprawnienia do zapisu.**

> [!TIP]
> Dobrym **skanerem** do znajdowania **brakujących bibliotek** w aplikacjach jest [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) albo [**wersja CLI**](https://github.com/pandazheng/DylibHijack).\
> Dobry **raport ze szczegółami technicznymi** na temat tej techniki można znaleźć [**tutaj**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Przykład**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Dowiązany symbolicznie plik wykonywalny i App Translocation

Przy pierwszym uruchomieniu z pobranego obrazu dysku lub archiwum ZIP [App Translocation](../../macos-security-protections/macos-gatekeeper.md) zwykle uruchamia aplikację z losowej lokalizacji tylko do odczytu. Zewnętrzne pliki wskazywane ścieżką względną względem oryginalnego pakietu stają się wtedy niedostępne.<sup>[[6]](#references)</sup> W demonstracji na macOS 26 otwarcie **dowiązania symbolicznego do pliku wykonywalnego aplikacji** zamiast pliku `.app` uruchomiło ją ze ścieżki oryginalnego obrazu dysku. Dzięki temu zewnętrzna lokalizacja biblioteki dylib wskazywana ścieżką względną pozostaje dostępna, co umożliwia przeprowadzenie skądinąd poprawnego ataku polegającego na przejęciu ładowania.<sup>[[5]](#references)</sup>

Aby przetestować ten wariant, najpierw znajdź zaufaną aplikację, która wyszukuje zewnętrzną bibliotekę dylib za pomocą ścieżki względnej, i sprawdź warunki [weryfikacji bibliotek](#library-validation). Nie modyfikuj podpisanej aplikacji. Umieść potencjalnie używaną bibliotekę dylib we wcześniejszej lokalizacji przeszukiwanej przez program ładujący, a następnie przed spakowaniem kontenera testowego utwórz względne dowiązanie symboliczne do pliku wykonywalnego aplikacji w `Contents/MacOS`. Po pobraniu i zamontowaniu kontenera otwórz to dowiązanie symboliczne w Finderze i sprawdź ścieżkę procesu oraz załadowane obrazy; ścieżka zawierająca `AppTranslocation` oznacza, że obejście się nie powiodło. Skorzystaj z [przykładu tworzenia hijackera](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example), aby dopasować wersje bibliotek i eksportowane symbole.<sup>[[5]](#references)</sup>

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

Dotyczy to wyłącznie translocation. Weryfikacja Gatekeepera, notaryzacja i weryfikacja bibliotek nadal mogą odrzucić aplikację lub bibliotekę dylib; brak `AppTranslocation` w `ps` nie dowodzi, że hijacker został załadowany.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Przejęcie za pomocą Dlopen

> [!CAUTION]
> Pamiętaj, że **obowiązują również opisane wcześniej ograniczenia weryfikacji bibliotek** przy przeprowadzaniu ataków polegających na przejęciu za pomocą Dlopen.

Z **`man dlopen`**:

- Gdy ścieżka **nie zawiera ukośnika** (tj. jest tylko nazwą pliku), **dlopen() wyszukuje plik**. Jeśli podczas uruchamiania ustawiono **`$DYLD_LIBRARY_PATH`** , dyld najpierw **szuka w tym katalogu**. Następnie, jeśli plik mach-o wywołujący funkcję lub główny plik wykonywalny określa **`LC_RPATH`**, dyld **szuka w tych** katalogach. Następnie, jeśli proces jest **nieograniczony**, dyld przeszuka **bieżący katalog roboczy**. Na koniec, w przypadku starszych plików binarnych, dyld spróbuje użyć ścieżek zapasowych. Jeśli podczas uruchamiania ustawiono **`$DYLD_FALLBACK_LIBRARY_PATH`** , dyld przeszuka **te katalogi**; w przeciwnym razie sprawdzi **`/usr/local/lib/`** (jeśli proces jest nieograniczony), a następnie **`/usr/lib/`** (informacje pochodzą z **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (jeśli proces jest nieograniczony)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (jeśli proces jest nieograniczony)
  6. `/usr/lib/`

> [!CAUTION]
> Jeśli nazwa nie zawiera ukośników, istnieją 2 sposoby przejęcia:
>
> - Jeśli dowolny **`LC_RPATH`** jest **zapisywalny** (ale sygnatura jest sprawdzana, więc w tym celu plik binarny również musi być nieograniczony)
> - Jeśli plik binarny jest **nieograniczony** , można załadować coś z bieżącego katalogu roboczego (CWD) (lub nadużyć jednej ze wspomnianych zmiennych środowiskowych)

- Gdy ścieżka **wygląda jak ścieżka do frameworka** (np. `/stuff/foo.framework/foo`), jeśli podczas uruchamiania ustawiono **`$DYLD_FRAMEWORK_PATH`** , dyld najpierw poszuka w tym katalogu **częściowej ścieżki do frameworka** (np. `foo.framework/foo`). Następnie dyld spróbuje użyć **podanej ścieżki bez zmian** (w przypadku ścieżek względnych wykorzystując bieżący katalog roboczy). Na koniec, w przypadku starszych plików binarnych, dyld spróbuje użyć ścieżek zapasowych. Jeśli podczas uruchamiania ustawiono **`$DYLD_FALLBACK_FRAMEWORK_PATH`** , dyld przeszuka wskazane katalogi. W przeciwnym razie przeszuka **`/Library/Frameworks`** (w macOS, jeśli proces jest nieograniczony), a następnie **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. podana ścieżka (w przypadku ścieżek względnych wykorzystująca bieżący katalog roboczy, jeśli proces jest nieograniczony)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (jeśli proces jest nieograniczony)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Jeśli jest to ścieżka do frameworka, można go przejąć w następujący sposób:
>
> - Jeśli proces jest **nieograniczony**, nadużywając **ścieżki względnej względem bieżącego katalogu roboczego** lub wspomnianych zmiennych środowiskowych (dokumentacja nie wspomina, czy w przypadku ograniczonego procesu DYLD\_\* zmienne środowiskowe są usuwane)

- Gdy ścieżka **zawiera ukośnik, ale nie jest ścieżką do frameworka** (tj. jest pełną lub częściową ścieżką do dylib), dlopen() najpierw sprawdza (jeśli ustawiono) **`$DYLD_LIBRARY_PATH`** (z wykorzystaniem końcowej części ścieżki). Następnie dyld **próbuje użyć podanej ścieżki** (w przypadku ścieżek względnych wykorzystując bieżący katalog roboczy, ale tylko w przypadku nieograniczonych procesów). Na koniec, w przypadku starszych plików binarnych, dyld spróbuje użyć ścieżek zapasowych. Jeśli podczas uruchamiania ustawiono **`$DYLD_FALLBACK_LIBRARY_PATH`** , dyld przeszuka wskazane katalogi; w przeciwnym razie sprawdzi **`/usr/local/lib/`** (jeśli proces jest nieograniczony), a następnie **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. podana ścieżka (w przypadku ścieżek względnych wykorzystująca bieżący katalog roboczy, jeśli proces jest nieograniczony)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (jeśli bez ograniczeń)
  5. `/usr/lib/`

> [!CAUTION]
> Jeśli nazwa zawiera ukośniki i nie jest frameworkiem, można ją przejąć w następujący sposób:
>
> - Jeśli plik binarny jest **nieograniczony** , możliwe jest załadowanie czegoś z bieżącego katalogu roboczego (CWD) lub `/usr/local/lib` (albo nadużycie jednej ze wspomnianych zmiennych środowiskowych)

> [!TIP]
> Uwaga: **Nie ma** plików konfiguracyjnych pozwalających **kontrolować wyszukiwanie przez dlopen**.
>
> Uwaga: Wykonywalne pliki setuid/setgid lub inne procesy, które AMFI traktuje jako ograniczone, mają usunięte zmienne **`DYLD_*`**; nie dotyczy to wszystkich zmiennych środowiskowych. Same uprawnienia nie oznaczają tego ograniczenia; osobno sprawdź [usuwanie zmiennych przez AMFI](#prune-dyld_-env-variables) i [walidację bibliotek](#library-validation).<sup>[[1]](#references)</sup>
>
> Uwaga: Platformy Apple używają plików „uniwersalnych” do łączenia bibliotek 32- i 64-bitowych. Oznacza to, że **nie ma oddzielnych ścieżek wyszukiwania dla wersji 32- i 64-bitowych**.
>
> Uwaga: Na platformach Apple większość bibliotek dylib systemu operacyjnego jest **połączona w pamięci podręcznej dyld** i nie istnieje na dysku. Dlatego wywołanie **`stat()`** w celu sprawdzenia, czy biblioteka dylib systemu operacyjnego istnieje, **nie zadziała**. Jednak **`dlopen_preflight()`** stosuje te same kroki co **`dlopen()`** , aby znaleźć zgodny plik mach-o.

**Sprawdzanie ścieżek**

Sprawdźmy wszystkie opcje za pomocą poniższego kodu:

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

Po skompilowaniu i uruchomieniu można zobaczyć, **gdzie bezskutecznie szukano każdej biblioteki**. Można też **filtrować dzienniki systemu plików**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Przejęcie przez ścieżkę względną

Jeśli **uprzywilejowany plik binarny/aplikacja** (na przykład SUID lub plik binarny z potężnymi uprawnieniami) **ładuje bibliotekę ze ścieżki względnej** (na przykład przy użyciu `@executable_path` lub `@loader_path`) i ma **wyłączoną walidację bibliotek**, możliwe może być przeniesienie pliku binarnego do lokalizacji, w której atakujący może **zmodyfikować bibliotekę załadowaną ze ścieżki względnej** i wykorzystać ją do wstrzyknięcia kodu do procesu.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Usuwanie zmiennych środowiskowych `DYLD_*`

Starsze wydania `dyld` (`dyld2.cpp`) podejmowały tę decyzję wewnątrz procesu, korzystając z `issetugid()`, `hasRestrictedSegment()` i `csops(CS_OPS_STATUS)`. W **obecnym `dyld` decyzję podejmuje AMFI**, a kod znajduje się w `ProcessConfig::Security::Security()` w pliku `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Warto zwrócić uwagę na dwie kwestie:

- Usuwanie zmiennych odbywa się tylko w systemach **macOS / Mac Catalyst / DriverKit** — i tylko wtedy, gdy AMFI nie przyznało **żadnego** z uprawnień `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Zapytanie AMFI otrzymuje właściwości samego pliku wykonywalnego:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

gdzie `isRestricted()` oznacza dosłownie sprawdzenie segmentu `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Następnie `pruneEnvVars()` usuwa **każdą** zmienną, której nazwa zaczyna się od `DYLD_`, i przesuwa w dół parametry `apple[]`, więc dzieci ograniczonego procesu również ich nie dziedziczą:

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
> Praktyczny skutek: **`DYLD_*` jest usuwane, gdy proces podlega ograniczeniom** — setuid/setgid, sekcja `__RESTRICT/__restrict` albo pliki binarne z włączonym hardened runtime lub uprawnieniami, którym AMFI odmawia przyznania flag path/print. Jeśli proces ma jedynie **weryfikację bibliotek** (`CS_REQUIRE_LV`), zmienne pozostają, ale wstawiona biblioteka dylib musi być podpisana przez **ten sam identyfikator Team ID** (lub przez Apple), więc aby faktycznie załadować kod, potrzebujesz jednego z uprawnień wyłączających weryfikację bibliotek.

Ponieważ decyzję podejmuje teraz AMFI, najszybszym sposobem ustalenia, co otrzyma dany plik binarny, jest sprawdzenie, na czym opiera się AMFI — uprawnień i flag podpisu — zamiast samego `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Sprawdź ograniczenia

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

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Sekcja `__RESTRICT` z segmentem `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Utwardzone środowisko wykonawcze

Utwórz nowy certyfikat w pęku kluczy i użyj go do podpisania pliku binarnego:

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
> Pamiętaj, że nawet jeśli istnieją pliki binarne podpisane z flagami **`0x0(none)`**, podczas uruchamiania mogą dynamicznie otrzymać flagę **`CS_RESTRICT`** , dlatego ta metoda nie zadziała w ich przypadku.
>
> Możesz sprawdzić, czy proces ma tę flagę, za pomocą (tutaj znajdziesz [**csops**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> a następnie sprawdź, czy flaga 0x800 jest włączona.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (kontrola `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (uruchamianie procesu i wstawianie bibliotek)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Przejmowanie bibliotek dylib w macOS: martwe czy żywe?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Pakowanie oprogramowania Mac do dystrybucji](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
