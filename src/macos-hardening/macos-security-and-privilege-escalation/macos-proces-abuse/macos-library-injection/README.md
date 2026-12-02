# <span class="translation-source-anchor" id="macos-library-injection"></span>Wstrzykiwanie bibliotek w macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Kod **dyld jest dostępny jako open source** pod adresem [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/). Można go też pobrać jako archiwum tar, używając **adresu URL takiego jak** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz).

## <span class="translation-source-anchor" id="dyld-process"></span>**Proces Dyld**

Zobacz, jak Dyld ładuje biblioteki w plikach binarnych:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Zobacz także: [Refleksyjne ładowanie Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Działa to podobnie jak [**LD_PRELOAD w Linuksie**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Pozwala wskazać bibliotece określoną ścieżkę, z której ma zostać załadowana przez uruchamiany proces (jeśli zmienna środowiskowa jest włączona)<sup>[[4]](#references)</sup>.

Tę technikę można również **wykorzystać jako technikę ASEP**, ponieważ każda zainstalowana aplikacja ma plik plist o nazwie „Info.plist”, który umożliwia **przypisywanie zmiennych środowiskowych** za pomocą klucza `LSEnvironmental`.

> [!TIP]
> Od 2012 roku **Apple drastycznie ograniczyło możliwości** mechanizmu **`DYLD_INSERT_LIBRARIES`**. Proces jest uznawany za **objęty ograniczeniami** — a `dyld` usuwa wtedy z jego środowiska wszystkie zmienne `DYLD_*` — gdy zachodzi którykolwiek z poniższych warunków:
>
> - Plik binarny ma ustawiony bit `setuid/setgid`
> - Plik Mach-O zawiera sekcję **`__RESTRICT/__restrict`**
> - Plik binarny jest podpisany z włączonym hardened runtime, a AMFI nie przyznaje mu uprawnień do „zmiennych ścieżki/wypisywania”, czyli nie ma uprawnienia [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Sprawdź **uprawnienia** pliku binarnego poleceniem: `codesign -dv --entitlements :- </path/to/bin>`
>
> W obecnym `dyld` nie decyduje już o tym wyłącznie `dyld`: `ProcessConfig::Security::Security()` odpytuje **AMFI** za pośrednictwem `amfi_check_dyld_policy_self()`, a następnie wywołuje `pruneEnvVars()`. Dokładny kod omówiono poniżej w sekcji [Usuwanie zmiennych środowiskowych `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Walidacja bibliotek

Nawet jeśli plik binarny dopuszcza zmienną środowiskową **`DYLD_INSERT_LIBRARIES`**, nie załaduje niestandardowej biblioteki, jeśli weryfikuje jej podpis.

Aby załadować niestandardową bibliotekę, plik binarny musi mieć **jedno z poniższych uprawnień**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

albo plik binarny **nie powinien** mieć **flagi hardened runtime** ani **flagi walidacji bibliotek**.

Możesz sprawdzić, czy plik binarny ma włączony **hardened runtime**, uruchamiając `codesign --display --verbose <bin>` i szukając flagi runtime w polu **`CodeDirectory`**, na przykład: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Możesz też załadować bibliotekę, jeśli jest **podpisana tym samym certyfikatem co plik binarny**.

Przykład wykorzystania tej możliwości oraz sprawdzania ograniczeń znajdziesz tutaj:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Przechwytywanie bibliotek dylib

> [!CAUTION]
> Pamiętaj, że **opisane wcześniej ograniczenia walidacji bibliotek również obowiązują** przy atakach polegających na przechwytywaniu bibliotek dylib.

Podobnie jak w systemie Windows, w macOS można **przechwytywać biblioteki dylib**, aby **aplikacje wykonywały dowolny kod**. Ze zwykłego konta użytkownika może to być niemożliwe, ponieważ zapis wewnątrz pakietu `.app` w celu przechwycenia biblioteki może wymagać uprawnienia TCC.\
Sposób, w jaki aplikacje **macOS** **ładują** biblioteki, jest jednak **bardziej ograniczony** niż w systemie Windows. Autorzy złośliwego oprogramowania nadal mogą wykorzystywać tę technikę do **ukrywania działań**, ale znacznie mniej prawdopodobne jest użycie jej do eskalacji uprawnień.

Po pierwsze, **częściej** zdarza się, że **pliki binarne MacOS wskazują pełną ścieżkę** do ładowanych bibliotek. Po drugie, **MacOS nigdy nie szuka** bibliotek w katalogach wymienionych w **$PATH**.

**Główna** część **kodu** odpowiedzialna za tę funkcję znajduje się w **`ImageLoader::recursiveLoadLibraries`** w pliku `ImageLoader.cpp`.

Plik binarny Mach-O może używać **4 różnych poleceń nagłówka** do ładowania bibliotek:

- Polecenie **`LC_LOAD_DYLIB`** jest standardowym poleceniem służącym do ładowania biblioteki dylib.
- Polecenie **`LC_LOAD_WEAK_DYLIB`** działa podobnie do poprzedniego, ale jeśli biblioteka dylib nie zostanie znaleziona, wykonywanie trwa dalej bez błędu.
- Polecenie **`LC_REEXPORT_DYLIB`** udostępnia pośrednio (lub reeksportuje) symbole z innej biblioteki.
- Polecenie **`LC_LOAD_UPWARD_DYLIB`** jest używane, gdy dwie biblioteki zależą od siebie nawzajem (nazywa się to _zależnością skierowaną w górę_).

Istnieją jednak **2 rodzaje przechwytywania bibliotek dylib**:

- **Brakujące biblioteki z zależnością słabą**: Oznacza to, że aplikacja spróbuje załadować nieistniejącą bibliotekę skonfigurowaną za pomocą **LC_LOAD_WEAK_DYLIB**. Wtedy **jeśli atakujący umieści bibliotekę dylib w oczekiwanym miejscu, zostanie ona załadowana**.
  - „Słaba” zależność oznacza, że aplikacja będzie działać dalej, nawet jeśli biblioteka nie zostanie znaleziona.
  - **Kod odpowiedzialny** za to znajduje się w funkcji `ImageLoaderMachO::doGetDependentLibraries` w pliku `ImageLoaderMachO.cpp`, gdzie `lib->required` ma wartość `false` tylko wtedy, gdy ustawiono `LC_LOAD_WEAK_DYLIB`.
  - **Znajdź biblioteki z zależnością słabą** w plikach binarnych za pomocą poniższego polecenia (dalej znajduje się przykład tworzenia bibliotek do przechwytywania):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Skonfigurowane z @rpath**: Pliki binarne Mach-O mogą zawierać polecenia **`LC_RPATH`** i **`LC_LOAD_DYLIB`**. Na podstawie **wartości** tych poleceń **biblioteki** będą **ładowane** z **różnych katalogów**.
  - **`LC_RPATH`** zawiera ścieżki do katalogów, z których plik binarny ładuje biblioteki.
  - **`LC_LOAD_DYLIB`** zawiera ścieżkę do konkretnych bibliotek, które mają zostać załadowane. Ścieżki te mogą zawierać **`@rpath`**, które zostanie **zastąpione** wartościami z **`LC_RPATH`**. Jeśli w **`LC_RPATH`** znajduje się kilka ścieżek, każda z nich zostanie użyta do wyszukania biblioteki do załadowania. Przykład:
    - Jeśli **`LC_LOAD_DYLIB`** zawiera `@rpath/library.dylib`, a **`LC_RPATH`** zawiera `/application/app.app/Contents/Framework/v1/` i `/application/app.app/Contents/Framework/v2/`, oba katalogi zostaną użyte do wyszukania `library.dylib`**.** Jeśli biblioteka nie istnieje w `[...]/v1/`, a atakujący może ją tam umieścić, może przejąć ładowanie biblioteki z `[...]/v2/`, ponieważ zachowywana jest kolejność ścieżek w **`LC_LOAD_DYLIB`**.
  - **Znajdź ścieżki rpath i biblioteki** w plikach binarnych za pomocą: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: To **ścieżka** do katalogu zawierającego **główny plik wykonywalny**.
>
> **`@loader_path`**: To **ścieżka** do **katalogu** zawierającego **plik binarny Mach-O**, w którym znajduje się polecenie ładowania.
>
> - Gdy **`@loader_path`** jest używane w pliku wykonywalnym, działa w praktyce **tak samo** jak **`@executable_path`**.
> - Gdy **`@loader_path`** jest używane w **dylib**, wskazuje **ścieżkę** do tej **dylib**.

Sposobem na **eskalację uprawnień** przez wykorzystanie tej funkcjonalności byłby rzadki przypadek, w którym **aplikacja** uruchamiana **przez** **root** **szuka** **biblioteki w katalogu, do którego atakujący ma uprawnienia zapisu.**

> [!TIP]
> Przydatnym **skanerem** do wyszukiwania **brakujących bibliotek** w aplikacjach jest [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) lub jego [**wersja CLI**](https://github.com/pandazheng/DylibHijack).\
> Szczegółowy **raport techniczny** na temat tej techniki można znaleźć [**tutaj**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Przykład**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Przejmowanie wywołań dlopen

> [!CAUTION]
> Pamiętaj, że do przeprowadzania ataków polegających na przejmowaniu wywołań dlopen **mają również zastosowanie opisane wcześniej ograniczenia Library Validation**.

Z **`man dlopen`**:

- Gdy ścieżka **nie zawiera ukośnika** (czyli składa się wyłącznie z nazwy pliku), **dlopen() przeprowadza wyszukiwanie**. Jeśli podczas uruchamiania ustawiono **`$DYLD_LIBRARY_PATH`**, dyld najpierw **szuka w tym katalog**u. Następnie, jeśli wywołujący plik mach-o lub główny plik wykonywalny określa **`LC_RPATH`**, dyld **szuka w tych** katalogach. Później, jeśli proces jest **nieograniczony**, dyld przeszukuje **bieżący katalog roboczy**. Na koniec, w przypadku starych plików binarnych, dyld próbuje użyć ścieżek zapasowych. Jeśli podczas uruchamiania ustawiono **`$DYLD_FALLBACK_LIBRARY_PATH`**, dyld przeszukuje **wskazane tam katalogi**; w przeciwnym razie sprawdza **`/usr/local/lib/`** (jeśli proces jest nieograniczony), a następnie **`/usr/lib/`** (informacje te pochodzą z **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(jeśli proces jest nieograniczony)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (jeśli proces jest nieograniczony)
  6. `/usr/lib/`

> [!CAUTION]
> Jeśli nazwa nie zawiera ukośników, istnieją 2 sposoby przejęcia ładowania:
>
> - Jeśli którakolwiek ścieżka **`LC_RPATH`** jest **zapisywalna** (ale podpis jest sprawdzany, więc plik binarny musi być również nieograniczony)
> - Jeśli plik binarny jest **nieograniczony**, można załadować coś z CWD (lub wykorzystać jedną z wymienionych zmiennych środowiskowych)

- Gdy ścieżka **wygląda jak ścieżka do frameworka** (np. `/stuff/foo.framework/foo`), a podczas uruchamiania ustawiono **`$DYLD_FRAMEWORK_PATH`**, dyld najpierw szuka w tym katalogu **części ścieżki do frameworka** (np. `foo.framework/foo`). Następnie dyld próbuje użyć **podanej ścieżki bez zmian** (w przypadku ścieżek względnych względem bieżącego katalogu roboczego). Na koniec, w przypadku starych plików binarnych, dyld próbuje użyć ścieżek zapasowych. Jeśli podczas uruchamiania ustawiono **`$DYLD_FALLBACK_FRAMEWORK_PATH`**, dyld przeszukuje wskazane tam katalogi. W przeciwnym razie przeszukuje **`/Library/Frameworks`** (w macOS, jeśli proces jest nieograniczony), a następnie **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. podana ścieżka (w przypadku ścieżek względnych względem bieżącego katalogu roboczego, jeśli proces jest nieograniczony)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (jeśli proces jest nieograniczony)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Jeśli jest to ścieżka do frameworka, można przejąć jego ładowanie w następujący sposób:
>
> - Jeśli proces jest **nieograniczony**, wykorzystując **ścieżkę względną względem CWD** lub wspomniane zmienne środowiskowe (choć dokumentacja o tym nie mówi, w procesach ograniczonych zmienne środowiskowe DYLD\_\* są usuwane)

- Gdy ścieżka **zawiera ukośnik, ale nie jest ścieżką do frameworka** (czyli jest pełną lub częściową ścieżką do dylib), dlopen() najpierw szuka, jeśli jest ustawiona, w **`$DYLD_LIBRARY_PATH`** (używając ostatniego elementu ścieżki). Następnie dyld **próbuje użyć podanej ścieżki** (w przypadku ścieżek względnych względem bieżącego katalogu roboczego, ale tylko dla procesów nieograniczonych). Na koniec, w przypadku starszych plików binarnych, dyld próbuje użyć ścieżek zapasowych. Jeśli podczas uruchamiania ustawiono **`$DYLD_FALLBACK_LIBRARY_PATH`**, dyld przeszukuje wskazane tam katalogi; w przeciwnym razie sprawdza **`/usr/local/lib/`** (jeśli proces jest nieograniczony), a następnie **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. podana ścieżka (w przypadku ścieżek względnych względem bieżącego katalogu roboczego, jeśli proces jest nieograniczony)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (jeśli proces jest nieograniczony)
  5. `/usr/lib/`

> [!CAUTION]
> Jeśli nazwa zawiera ukośniki, ale nie jest ścieżką do frameworka, można przejąć ładowanie w następujący sposób:
>
> - Jeśli plik binarny jest **nieograniczony**, można załadować coś z CWD lub `/usr/local/lib` (lub wykorzystać jedną z wymienionych zmiennych środowiskowych)

> [!TIP]
> Uwaga: **Nie ma** plików konfiguracyjnych pozwalających **kontrolować wyszukiwanie przez dlopen**.
>
> Uwaga: Jeśli główny plik wykonywalny jest **plikiem binarnym set\[ug]id lub plikiem podpisanym kodowo z uprawnieniami entitlements**, **wszystkie zmienne środowiskowe są ignorowane** i można użyć tylko pełnej ścieżki (więcej szczegółów znajdziesz w sekcji [ograniczenia DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions))
>
> Uwaga: Platformy Apple używają plików „uniwersalnych”, które łączą biblioteki 32-bitowe i 64-bitowe. Oznacza to, że **nie ma osobnych ścieżek wyszukiwania dla wersji 32-bitowych i 64-bitowych**.
>
> Uwaga: Na platformach Apple większość bibliotek dylib systemu operacyjnego jest **połączona w pamięci podręcznej dyld** i nie istnieje na dysku. Dlatego wcześniejsze sprawdzenie, czy systemowa biblioteka dylib istnieje, przez wywołanie **`stat()`** **nie zadziała**. Natomiast **`dlopen_preflight()`** wykonuje te same kroki co **`dlopen()`**, aby znaleźć zgodny plik mach-o.

**Sprawdź ścieżki**

Sprawdźmy wszystkie możliwości za pomocą poniższego kodu:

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

Jeśli skompilujesz i uruchomisz ten program, zobaczysz, **w których lokalizacjach bezskutecznie szukano każdej biblioteki**. Możesz też **filtrować logi FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Przejmowanie ścieżek względnych

Jeśli **uprzywilejowany plik binarny/aplikacja** (na przykład plik binarny SUID lub plik binarny z uprawnieniami systemowymi o szerokim zakresie) **ładuje bibliotekę przez ścieżkę względną** (na przykład za pomocą `@executable_path` lub `@loader_path`) i ma **wyłączoną walidację bibliotek**, możliwe może być przeniesienie pliku binarnego do lokalizacji, w której atakujący mógłby **zmodyfikować bibliotekę ładowaną przez ścieżkę względną**, a następnie wykorzystać to do wstrzyknięcia kodu do procesu.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Usuwanie zmiennych środowiskowych `DYLD_*`

Starsze wersje `dyld` (`dyld2.cpp`) podejmowały tę decyzję wewnątrz procesu za pomocą `issetugid()`, `hasRestrictedSegment()` i `csops(CS_OPS_STATUS)`. W **obecnym `dyld` decyzja jest przekazywana do AMFI**, a odpowiadający za nią kod znajduje się w `ProcessConfig::Security::Security()` w pliku `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Warto z tego wyciągnąć dwie rzeczy:

- Usuwanie następuje tylko na **macOS / Mac Catalyst / DriverKit** — i tylko wtedy, gdy AMFI nie przyznał **żadnego** z uprawnień `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Do zapytania AMFI przekazywane są właściwości samego pliku wykonywalnego:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

gdzie `isRestricted()` dosłownie sprawdza obecność segmentu `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Następnie `pruneEnvVars()` usuwa **każdą** zmienną, której nazwa zaczyna się od `DYLD_`, i przesuwa parametry `apple[]` w dół, dzięki czemu procesy potomne procesu objętego ograniczeniami również ich nie dziedziczą:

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
> Praktyczna konsekwencja: **`DYLD_*` jest usuwane, gdy proces podlega ograniczeniom** — dotyczy to plików setuid/setgid, sekcji `__RESTRICT/__restrict` oraz plików binarnych z hardened runtime lub uprawnieniami, którym AMFI odmawia przyznania flag ścieżki i wypisywania. Jeśli natomiast proces ma tylko **walidację bibliotek** (`CS_REQUIRE_LV`), zmienne pozostają, ale wstrzykiwana biblioteka dylib musi być podpisana przez **ten sam Team ID** (lub przez Apple), więc aby faktycznie wstrzyknąć kod, potrzebujesz jednego z uprawnień wyłączających walidację bibliotek.

Ponieważ decyzję podejmuje teraz AMFI, najszybszym sposobem ustalenia, jakie uprawnienia otrzyma dany plik binarny, jest sprawdzenie tego, na czym AMFI opiera decyzję — uprawnień i flag podpisu — zamiast analizowania samego `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Sprawdzanie ograniczeń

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

### <span class="translation-source-anchor" id="hardened-runtime"></span>Wzmocnione środowisko uruchomieniowe

Utwórz nowy certyfikat w Keychain i użyj go do podpisania pliku binarnego:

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
> Pamiętaj, że nawet jeśli pliki binarne są podpisane z flagami **`0x0(none)`**, podczas wykonywania mogą dynamicznie otrzymać flagę **`CS_RESTRICT`**, przez co ta technika nie będzie w ich przypadku działać.
>
> Możesz sprawdzić, czy proces ma tę flagę (pobierz [**csops tutaj**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> a następnie sprawdź, czy ustawiona jest flaga 0x800.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (sprawdzenie `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (uruchamianie procesu i wstrzykiwanie biblioteki)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
