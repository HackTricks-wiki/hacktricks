# <span class="translation-source-anchor" id="macos-dyld-process"></span>Proces dyld w macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Rzeczywistym **punktem wejścia** binarnego pliku Mach-o jest dynamiczny linker określony w `LC_LOAD_DYLINKER`, którym zazwyczaj jest `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Ten linker musi znaleźć wszystkie biblioteki pliku wykonywalnego, odwzorować je w pamięci i połączyć wszystkie biblioteki nieładowane leniwie. Dopiero po tym procesie zostanie wykonany punkt wejścia pliku binarnego.

Oczywiście **`dyld`** nie ma żadnych zależności (korzysta z wywołań systemowych i fragmentów libSystem).

> [!CAUTION]
> Jeśli ten linker zawiera jakąkolwiek lukę w zabezpieczeniach, ponieważ jest wykonywany przed uruchomieniem dowolnego pliku binarnego (nawet tego o wysokich uprawnieniach), możliwe byłoby **eskalowanie uprawnień**.

### <span class="translation-source-anchor" id="flow"></span>Przebieg

Dyld zostanie załadowany przez **`dyldboostrap::start`**, który załaduje również takie elementy jak **wartość canary stosu**. Dzieje się tak, ponieważ funkcja ta otrzyma w swoim wektorze argumentów **`apple`** tę i inne **wrażliwe** **wartości**.<sup>[[1]](#references)</sup>

**`dyls::_main()`** jest punktem wejścia dyld, a jego pierwszym zadaniem jest uruchomienie `configureProcessRestrictions()`, które zazwyczaj ogranicza zmienne środowiskowe **`DYLD_*`** , opisane w:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Następnie odwzorowuje w pamięci współdzieloną pamięć podręczną dyld, która wstępnie łączy wszystkie ważne biblioteki systemowe, po czym odwzorowuje biblioteki, od których zależy plik binarny, i kontynuuje rekurencyjnie, aż załaduje wszystkie wymagane biblioteki. W związku z tym:

1. zaczyna ładować wstawione biblioteki za pomocą `DYLD_INSERT_LIBRARIES` (jeśli jest to dozwolone)
2. Następnie te z pamięci podręcznej
3. Następnie zaimportowane
   1. Następnie rekurencyjnie kontynuuje importowanie bibliotek

Po załadowaniu wszystkich bibliotek uruchamiane są ich **inicjalizatory** . Są one kodowane za pomocą **`__attribute__((constructor))`** , zdefiniowanego w `LC_ROUTINES[_64]` (obecnie przestarzałym), lub za pomocą wskaźnika w sekcji oznaczonej flagą `S_MOD_INIT_FUNC_POINTERS` (zazwyczaj: **`__DATA.__MOD_INIT_FUNC`**).

Terminatory są kodowane za pomocą **`__attribute__((destructor))`** i znajdują się w sekcji oznaczonej flagą `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Zobacz też: [Odbicie przy ładowaniu Mach-O](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Stuby

Wszystkie pliki binarne w macOS są łączone dynamicznie. Zawierają więc sekcje stubów, które pomagają plikowi binarnemu przejść do właściwego kodu na różnych maszynach i w różnych kontekstach. Po uruchomieniu pliku binarnego to dyld musi rozwiązać te adresy (przynajmniej te nieładowane leniwie).

Niektóre sekcje stubów w pliku binarnym:

- **`__TEXT.__[auth_]stubs`**: Wskaźniki z sekcji `__DATA`
- **`__TEXT.__stub_helper`**: Krótki kod wywołujący dynamiczne łączenie i zawierający informacje o wywoływanej funkcji
- **`__DATA.__[auth_]got`**: Globalna tablica offsetów (adresy importowanych funkcji, gdy zostaną rozwiązane; wiązane podczas ładowania, jeśli oznaczono je flagą `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`**: Wskaźniki do symboli niewiązanych leniwie (wiązane podczas ładowania, ponieważ oznaczono je flagą `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`**: Wskaźniki do symboli wiązanych leniwie (wiązane przy pierwszym dostępie)

> [!WARNING]
> Zwróć uwagę, że wskaźniki z prefiksem „auth\_” korzystają z jednego klucza szyfrowania w obrębie procesu, aby je chronić (PAC). Ponadto można użyć instrukcji arm64 `BLRA[A/B]`, aby zweryfikować wskaźnik przed jego użyciem. Można też użyć RETA\[A/B] zamiast adresu RET.\
> Właściwie, kod w **`__TEXT.__auth_stubs`** użyje **`braa`** zamiast **`bl`** , aby wywołać żądaną funkcję i uwierzytelnić wskaźnik.
>
> Zwróć też uwagę, że obecne wersje dyld ładują **wszystko bez wiązania leniwego**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Wyszukiwanie symboli wiązanych leniwie

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Ciekawy fragment deasemblacji:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

Można zauważyć, że skok wywołujący printf prowadzi do **`__TEXT.__stubs`**:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

W deasemblacji sekcji **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

widać, że **skaczemy pod adres GOT**, który w tym przypadku został rozwiązany bez wiązania leniwego i będzie zawierać adres funkcji printf.

W innych sytuacjach zamiast skoku bezpośrednio do GOT może nastąpić skok do **`__DATA.__la_symbol_ptr`** , który załaduje wartość reprezentującą funkcję, którą próbuje załadować, a następnie skok do **`__TEXT.__stub_helper`** , który skacze do **`__DATA.__nl_symbol_ptr`** , zawierającego adres **`dyld_stub_binder`** . Przyjmuje on jako parametry numer funkcji i adres.\
Binder rozwiązuje symbol i aktualizuje jego slot **`__DATA.__la_symbol_ptr`** . Przy kolejnych wywołaniach stub używa tego rozwiązanego wskaźnika; nie jest on przepisywany w `__TEXT.__stub_helper`.<sup>[[5]](#references)</sup>

> [!TIP]
> Należy jednak zauważyć, że obecne wersje dyld ładują wszystko bez wiązania leniwego.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Kody operacyjne dyld

Na koniec **`dyld_stub_binder`** musi znaleźć wskazaną funkcję i zapisać jej adres we właściwym miejscu, aby nie wyszukiwać jej ponownie. W tym celu korzysta z kodów operacyjnych (maszyny stanów skończonych) w dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>apple\[]wektor argumentów

W macOS funkcja main otrzymuje w rzeczywistości 4 argumenty zamiast 3. Czwarty nazywa się apple, a każdy wpis ma postać `key=value`. Na przykład:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> Zanim te wartości dotrą do funkcji main, usunięto z nich już poufne informacje, w przeciwnym razie doszłoby do wycieku danych.

można wyświetlić wszystkie te interesujące wartości podczas debugowania, przed wejściem do main, za pomocą:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

Jest to struktura eksportowana przez dyld, zawierająca informacje o jego stanie, które można znaleźć w [**kodzie źródłowym**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h), takie jak wersja, wskaźnik do tablicy dyld_image_info, do dyld_image_notifier, informacja, czy proces jest odłączony od pamięci podręcznej współdzielonej, czy wywołano inicjalizator libSystem, wskaźnik do własnego nagłówka Mach dyld, wskaźnik do ciągu wersji dyld...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>Zmienne środowiskowe dyld

### <span class="translation-source-anchor" id="debug-dyld"></span>Debugowanie dyld

Interesujące zmienne środowiskowe, które pomagają zrozumieć, co robi dyld:

- **DYLD_PRINT_LIBRARIES**

Sprawdź, które biblioteki są ładowane:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

Sprawdź, jak ładowana jest każda biblioteka:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

Wyświetlaj komunikat o uruchomieniu inicjalizatora każdej biblioteki:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Śledzenie rozwiązywania bibliotek w czasie wykonywania

W przypadku kontrolowanego uruchomienia śledź kandydata `@rpath` lub biblioteki słabo powiązanej, zanim umieścisz zastępczą bibliotekę dylib. `DYLD_PRINT_SEARCHING` zgłasza ścieżki sprawdzane przez dyld, a `DYLD_PRINT_LIBRARIES` pokazuje faktycznie załadowane obrazy. `DYLD_PRINT_LOADERS` pozwala odróżnić `JustInTimeLoader` od `PrebuiltLoader` i informuje o użyciu zestawu prebuilt loaderów.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Znajdź wiersz `LC_RPATH` wskazujący obraz, który dostarczył ścieżkę uruchomieniową, a następnie porównaj kandydatów `possible path(...)` z wpisami `found: dylib-from-disk`, `found: dylib-from-cache` lub informacją o odrzuceniu. Ścieżka kandydująca **nie** stanowi dowodu, że biblioteka dylib została załadowana. Pierwszą dostępną ścieżkę dyskową przed oczekiwaną biblioteką należy sprawdzić pod kątem możliwości zapisu oraz [ograniczeń walidacji bibliotek](./#library-validation).<sup>[[7]](#references)</sup>

Prebuilt loader może ponownie użyć zapisanych informacji o zależnościach, zamiast ponownie przeszukiwać wszystkie ścieżki. Skąpe wyniki wyszukiwania nie świadczą zatem o braku zależności obrazu; sprawdź jego polecenia ładowania za pomocą `otool -l` i porównaj listę bibliotek.<sup>[[8]](#references)</sup> Diagnostyka ta wymaga również uprawnienia dyld do używania zmiennych drukowania, więc chroniony cel może całkowicie je ignorować.<sup>[[2]](#references)</sup> Zobacz [przejmowanie bibliotek dylib](./#dylib-hijacking), aby poznać rzeczywiste wymagania dotyczące zastępowania bibliotek.

### <span class="translation-source-anchor" id="others"></span>Inne

Niektóre z poniższych przełączników są dostępne tylko w starszych wersjach dyld. Sprawdź ich obsługę w docelowej wersji, zamiast zakładać, że każda zmienna nadal działa.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: wiązania leniwe są rozwiązywane razem z nieleniwymi
- `DYLD_DISABLE_PREFETCH`: wyłącza wstępne pobieranie zawartości \_\_DATA i \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE`: wiązania w przestrzeni nazw jednopoziomowej
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Ścieżki rozwiązywania
- `DYLD_INSERT_LIBRARIES`: Wczytaj określoną bibliotekę
- `DYLD_PRINT_TO_FILE`: Zapisz informacje debugowania dyld w pliku
- `DYLD_PRINT_APIS`: Wypisz wywołania API libdyld
- `DYLD_PRINT_APIS_APP`: Wypisz wywołania API libdyld wykonane przez główny program
- `DYLD_PRINT_BINDINGS`: Wypisz symbole podczas ich wiązania
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Wypisz wiązania symboli słabych
- `DYLD_PRINT_CODE_SIGNATURES`: Wypisz operacje rejestracji podpisów kodu
- `DYLD_PRINT_DOFS`: Wypisz sekcje formatu obiektów D-Trace podczas ich wczytywania
- `DYLD_PRINT_ENV`: Wypisz zmienne środowiskowe widziane przez dyld
- `DYLD_PRINT_INTERPOSING`: Wypisz operacje przechwytywania
- `DYLD_PRINT_LIBRARIES`: Wypisz wczytane biblioteki
- `DYLD_PRINT_OPTS`: Wypisz opcje wczytywania
- `DYLD_PRINT_REBASINGS` (dyld2): Wypisz operacje zmiany baz symboli
- `DYLD_PRINT_RPATHS` (dyld2): Wypisz rozwinięcia `@rpath`
- `DYLD_PRINT_SEGMENTS`: Wypisz mapowania segmentów Mach-O
- `DYLD_PRINT_STATISTICS`: Wypisz statystyki czasowe
- `DYLD_PRINT_STATISTICS_DETAILS`: Wypisz szczegółowe statystyki czasowe
- `DYLD_PRINT_WARNINGS`: Wypisz komunikaty ostrzegawcze
- `DYLD_SHARED_CACHE_DIR`: Ścieżka do katalogu współdzielonej pamięci podręcznej bibliotek
- `DYLD_SHARED_REGION`: „use”, „private”, „avoid”
- `DYLD_USE_CLOSURES`: Włącz domknięcia

Więcej można znaleźć na przykład za pomocą:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Można też pobrać projekt dyld z [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) i uruchomić w jego katalogu:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [dyld — `dyld/dyldMain.cpp` (ścieżka uruchamiania procesu)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (konfiguracja procesu i zabezpieczeń)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (jądrowa część `execve`, ładowanie dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (struktura `dyld_all_image_infos`)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — wiązanie wskaźników symboli leniwych i nieleniwych](https://github.com/meta/fishhook)
- [6] [dyld(1) — diagnostyka konsolidatora dynamicznego](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — wyszukiwanie ścieżek bibliotek w czasie wykonywania](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — prekompilowane i kompilowane na bieżąco moduły ładujące](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — starsze nazwy zmiennych diagnostycznych](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
