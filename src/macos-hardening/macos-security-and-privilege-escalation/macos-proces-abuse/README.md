# <span class="translation-source-anchor" id="macos-process-abuse"></span>Nadużywanie procesów w macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="processes-basic-information"></span>Podstawowe informacje o procesach

Proces to instancja uruchomionego pliku wykonywalnego, jednak procesy nie wykonują kodu — robią to wątki. Dlatego **procesy są jedynie kontenerami dla uruchomionych wątków** , zapewniającymi pamięć, deskryptory, porty, uprawnienia...

Tradycyjnie procesy uruchamiano wewnątrz innych procesów (z wyjątkiem PID 1), wywołując **`fork`** , który tworzył dokładną kopię bieżącego procesu, a następnie **proces potomny** zazwyczaj wywoływał **`execve`** , aby załadować nowy plik wykonywalny i go uruchomić. Następnie wprowadzono **`vfork`** , aby przyspieszyć ten proces bez kopiowania pamięci.\
Następnie wprowadzono **`posix_spawn`** , łączące **`vfork`** i **`execve`** w jednym wywołaniu i przyjmujące flagi:

- `POSIX_SPAWN_RESETIDS`: Resetuj efektywne identyfikatory do identyfikatorów rzeczywistych
- `POSIX_SPAWN_SETPGROUP`: Ustaw przynależność do grupy procesów
- `POSUX_SPAWN_SETSIGDEF`: Ustaw domyślne działanie sygnałów
- `POSIX_SPAWN_SETSIGMASK`: Ustaw maskę sygnałów
- `POSIX_SPAWN_SETEXEC`: Wykonaj w tym samym procesie (jak `execve`, ale z większą liczbą opcji)
- `POSIX_SPAWN_START_SUSPENDED`: Uruchom w stanie wstrzymania
- `_POSIX_SPAWN_DISABLE_ASLR`: Uruchom bez ASLR
- `_POSIX_SPAWN_NANO_ALLOCATOR:` Użyj alokatora Nano z libmalloc
- `_POSIX_SPAWN_ALLOW_DATA_EXEC:` Zezwól na `rwx` w segmentach danych
- `POSIX_SPAWN_CLOEXEC_DEFAULT`: Domyślnie zamykaj wszystkie deskryptory plików podczas exec(2)
- `_POSIX_SPAWN_HIGH_BITS_ASLR:` Losuj górne bity przesunięcia ASLR

Ponadto `posix_spawn` przyjmuje ustawienia **`posix_spawnattr`** , które kontrolują aspekty uruchamianego procesu, oraz wpisy **`posix_spawn_file_actions`** , które modyfikują deskryptory plików.

Gdy proces kończy działanie, wysyła **kod powrotu do procesu nadrzędnego** (jeśli proces nadrzędny zakończył działanie, nowym procesem nadrzędnym jest PID 1) wraz z sygnałem `SIGCHLD`. Proces nadrzędny musi pobrać tę wartość, wywołując `wait4()` lub `waitid()`; do tego czasu proces potomny pozostaje w stanie zombie, w którym nadal jest widoczny na liście, ale nie zużywa zasobów.

### <span class="translation-source-anchor" id="pids"></span>Identyfikatory procesów (PID)

PID-y, czyli identyfikatory procesów, identyfikują unikatowy proces. W XNU **PID-y** mają **64 bity** , rosną monotonicznie i **nigdy się nie zawijają** (aby zapobiegać nadużyciom).

### <span class="translation-source-anchor" id="process-groups-sessions--coalations"></span>Grupy procesów, sesje i koalicje

**Procesy** można umieszczać w **grupach** , aby łatwiej nimi zarządzać. Na przykład polecenia w skrypcie powłoki będą należeć do tej samej grupy procesów, dzięki czemu można **wysłać do nich sygnał jednocześnie** , używając na przykład polecenia kill.\
Możliwe jest również **grupowanie procesów w sesje**. Gdy proces rozpoczyna sesję (`setsid(2)`), procesy potomne są umieszczane w tej sesji, chyba że same rozpoczną własną sesję.

Koalicja to kolejny sposób grupowania procesów w Darwinie. Dołączenie procesu do koalicji umożliwia mu korzystanie ze wspólnej puli zasobów, współdzielenie księgi rozliczeniowej lub podleganie mechanizmowi Jetsam. Koalicje mają różne role: lider, usługa XPC i rozszerzenie.

### <span class="translation-source-anchor" id="credentials--personae"></span>Poświadczenia i persony

Każdy proces ma **poświadczenia** , które **określają jego uprawnienia** w systemie. Każdy proces ma jeden podstawowy identyfikator użytkownika (`uid`) i jeden podstawowy identyfikator grupy (`gid`), choć może należeć do kilku grup.\
Możliwa jest również zmiana identyfikatora użytkownika i grupy, jeśli plik binarny ma ustawiony bit `setuid/setgid`.\
Istnieje kilka funkcji umożliwiających **ustawienie nowych identyfikatorów uid/gid**.

Wywołanie systemowe **`persona`** udostępnia **alternatywny** zestaw **poświadczeń**. Przyjęcie persony oznacza jednoczesne przejęcie jej identyfikatorów uid i gid oraz członkostwa w grupach **naraz**. W [**kodzie źródłowym**](https://github.com/apple/darwin-xnu/blob/main/bsd/sys/persona.h) można znaleźć strukturę:

```c
struct kpersona_info { uint32_t persona_info_version;
    uid_t    persona_id; /* overlaps with UID */
    int      persona_type;
    gid_t    persona_gid;
    uint32_t persona_ngroups;
    gid_t    persona_groups[NGROUPS];
    uid_t    persona_gmuid;
    char     persona_name[MAXLOGNAME + 1];

    /* TODO: MAC policies?! */
}
```

## <span class="translation-source-anchor" id="threads-basic-information"></span>Podstawowe informacje o wątkach

1. **Wątki POSIX (pthreads):** macOS obsługuje wątki POSIX (`pthreads`), które stanowią część standardowego interfejsu API wątków dla C/C++. Implementację pthreads w macOS można znaleźć w `/usr/lib/system/libsystem_pthread.dylib`, która pochodzi z publicznie dostępnego projektu `libpthread`. Biblioteka ta udostępnia funkcje potrzebne do tworzenia wątków i zarządzania nimi.
2. **Tworzenie wątków:** Do tworzenia nowych wątków służy funkcja `pthread_create()`. Wewnętrznie funkcja ta wywołuje `bsdthread_create()`, czyli wywołanie systemowe niższego poziomu, specyficzne dla jądra XNU (na którym opiera się macOS). To wywołanie systemowe przyjmuje różne flagi pochodzące z `pthread_attr` (atrybutów), które określają zachowanie wątku, w tym zasady planowania i rozmiar stosu.
   - **Domyślny rozmiar stosu:** Domyślny rozmiar stosu dla nowych wątków wynosi 512 KB, co wystarcza do typowych operacji. Można go jednak dostosować za pomocą atrybutów wątku, jeśli potrzeba więcej lub mniej miejsca.
3. **Inicjalizacja wątku:** Funkcja `__pthread_init()` odgrywa kluczową rolę podczas konfigurowania wątku. Wykorzystuje argument `env[]` do analizowania zmiennych środowiskowych, które mogą zawierać informacje o lokalizacji i rozmiarze stosu.

#### <span class="translation-source-anchor" id="thread-termination-in-macos"></span>Kończenie wątków w macOS

1. **Zakończenie wątków:** Wątki są zazwyczaj kończone przez wywołanie `pthread_exit()`. Funkcja ta pozwala wątkowi zakończyć działanie w uporządkowany sposób, wykonać niezbędne czynności porządkowe i przekazać wartość zwrotną wątkom, które go dołączają.
2. **Sprzątanie po wątku:** Po wywołaniu `pthread_exit()` uruchamiana jest funkcja `pthread_terminate()`, która usuwa wszystkie powiązane struktury wątku. Zwalnia ona porty wątków Mach (Mach to podsystem komunikacyjny w jądrze XNU) i wywołuje `bsdthread_terminate` — wywołanie systemowe usuwające struktury jądra powiązane z wątkiem.

#### <span class="translation-source-anchor" id="synchronization-mechanisms"></span>Mechanizmy synchronizacji

Aby zarządzać dostępem do współdzielonych zasobów i unikać sytuacji wyścigu, macOS udostępnia kilka prymitywów synchronizacyjnych. Są one kluczowe w środowiskach wielowątkowych, aby zapewnić integralność danych i stabilność systemu:

1. **Muteksy:**
   - **Zwykły mutex (sygnatura: 0x4D555458):** Standardowy mutex zajmujący 60 bajtów pamięci (56 bajtów na mutex i 4 bajty na sygnaturę).
   - **Szybki mutex (sygnatura: 0x4d55545A):** Podobny do zwykłego mutexu, ale zoptymalizowany pod kątem szybszego działania; zajmuje również 60 bajtów.
2. **Zmienne warunkowe:**
   - Służą do oczekiwania na wystąpienie określonych warunków; zajmują 44 bajty (40 bajtów plus 4-bajtową sygnaturę).
   - **Atrybuty zmiennych warunkowych (sygnatura: 0x434e4441):** Atrybuty konfiguracyjne zmiennych warunkowych, zajmujące 12 bajtów.
3. **Zmienna Once (sygnatura: 0x4f4e4345):**
   - Zapewnia, że dany fragment kodu inicjalizacyjnego zostanie wykonany tylko raz. Zajmuje 12 bajtów.
4. **Blokady do odczytu i zapisu:**
   - Umożliwiają jednoczesny dostęp wielu czytelnikom lub jednemu zapisującemu, zapewniając wydajny dostęp do współdzielonych danych.
   - **Blokada do odczytu i zapisu (sygnatura: 0x52574c4b):** Zajmuje 196 bajtów.
   - **Atrybuty blokady do odczytu i zapisu (sygnatura: 0x52574c41):** Atrybuty blokad do odczytu i zapisu, zajmujące 20 bajtów.

> [!TIP]
> Ostatnie 4 bajty tych obiektów służą do wykrywania przepełnień.

### <span class="translation-source-anchor" id="thread-local-variables-tlv"></span>Zmienne lokalne dla wątków (TLV)

**Zmienne lokalne dla wątków (TLV)** w kontekście plików Mach-O (formatu plików wykonywalnych w macOS) służą do deklarowania zmiennych specyficznych dla **każdego wątku** w aplikacji wielowątkowej. Dzięki temu każdy wątek ma własną, oddzielną instancję zmiennej, co pozwala uniknąć konfliktów i zachować integralność danych bez konieczności stosowania jawnych mechanizmów synchronizacji, takich jak muteksy.

W języku C i językach pokrewnych zmienną lokalną dla wątku można zadeklarować za pomocą słowa kluczowego **`__thread`** . Oto jak działa to w podanym przykładzie:

```c
cCopy code__thread int tlv_var;

void main (int argc, char **argv){
    tlv_var = 10;
}
```

Ten fragment kodu definiuje `tlv_var` jako zmienną lokalną dla wątku. Każdy wątek wykonujący ten kod będzie mieć własną zmienną `tlv_var`, a zmiany wprowadzone przez jeden wątek do `tlv_var` nie wpłyną na `tlv_var` w innym wątku.

W pliku binarnym Mach-O dane związane ze zmiennymi lokalnymi dla wątków są zorganizowane w określonych sekcjach:

- **`__DATA.__thread_vars`**: Ta sekcja zawiera metadane dotyczące zmiennych lokalnych dla wątków, takie jak ich typy i stan inicjalizacji.
- **`__DATA.__thread_bss`**: Ta sekcja jest przeznaczona dla zmiennych lokalnych dla wątków, które nie zostały jawnie zainicjalizowane. Jest to obszar pamięci zarezerwowany na dane inicjalizowane zerami.

Mach-O udostępnia również specjalne API o nazwie **`tlv_atexit`** do zarządzania zmiennymi lokalnymi dla wątków przy kończeniu działania wątku. To API umożliwia **rejestrowanie destruktorów** — specjalnych funkcji, które usuwają dane lokalne dla wątku, gdy wątek kończy działanie.

### <span class="translation-source-anchor" id="threading-priorities"></span>Priorytety wątków

Zrozumienie priorytetów wątków wymaga przyjrzenia się temu, jak system operacyjny decyduje, które wątki uruchamiać i kiedy. Decyzja ta zależy od poziomu priorytetu przypisanego do każdego wątku. W systemach macOS i uniksopodobnych służą do tego między innymi mechanizmy takie jak `nice`, `renice` oraz klasy Quality of Service (QoS).

#### <span class="translation-source-anchor" id="nice-and-renice"></span>Nice i renice

1. **Nieźle:**
   - Wartość `nice` procesu to liczba wpływająca na jego priorytet. Wartość nice każdego procesu mieści się w zakresie od -20 (najwyższy priorytet) do 19 (najniższy priorytet). Domyślna wartość nice przypisywana nowemu procesowi wynosi zazwyczaj 0.
   - Niższa wartość nice (bliższa -20) sprawia, że proces jest bardziej „samolubny” i otrzymuje więcej czasu procesora niż inne procesy o wyższych wartościach nice.
2. **Zmień priorytet:**
   - `renice` to polecenie służące do zmiany wartości nice już uruchomionego procesu. Można go użyć do dynamicznego dostosowania priorytetu procesów, zwiększając lub zmniejszając przydzielany im czas procesora w zależności od nowych wartości nice.
   - Na przykład, jeśli proces tymczasowo potrzebuje więcej zasobów procesora, można obniżyć jego wartość nice za pomocą polecenia `renice`.

#### <span class="translation-source-anchor" id="quality-of-service-qos-classes"></span>Klasy Quality of Service (QoS)

Klasy QoS to nowocześniejsze podejście do zarządzania priorytetami wątków, stosowane zwłaszcza w systemach takich jak macOS, które obsługują **Grand Central Dispatch (GCD)**. Klasy QoS pozwalają programistom **kategoryzować** zadania według ich ważności lub pilności. macOS automatycznie zarządza priorytetami wątków na podstawie tych klas QoS:

1. **Interaktywne dla użytkownika:**
   - Ta klasa obejmuje zadania, które w danej chwili wchodzą w interakcję z użytkownikiem lub wymagają natychmiastowego wyniku, aby zapewnić dobre wrażenia z korzystania z systemu. Zadaniom tym przypisuje się najwyższy priorytet, aby interfejs pozostawał responsywny (np. animacje lub obsługa zdarzeń).
2. **Inicjowane przez użytkownika:**
   - Zadania inicjowane przez użytkownika, od których oczekuje on natychmiastowych rezultatów, takie jak otwarcie dokumentu lub kliknięcie przycisku wymagające wykonania obliczeń. Mają wysoki priorytet, ale niższy niż zadania interaktywne dla użytkownika.
3. **Narzędziowe:**
   - Są to zadania długotrwałe, którym zazwyczaj towarzyszy wskaźnik postępu (np. pobieranie plików lub importowanie danych). Mają niższy priorytet niż zadania inicjowane przez użytkownika i nie muszą kończyć się natychmiast.
4. **Tło:**
   - Ta klasa obejmuje zadania wykonywane w tle, niewidoczne dla użytkownika. Mogą to być na przykład indeksowanie, synchronizacja lub tworzenie kopii zapasowych. Mają najniższy priorytet i minimalny wpływ na wydajność systemu.

Korzystając z klas QoS, programiści nie muszą zarządzać konkretnymi wartościami priorytetów, lecz mogą skupić się na charakterze zadania, a system odpowiednio optymalizuje wykorzystanie zasobów procesora.

Ponadto istnieją różne **zasady planowania wątków** , które określają zestaw parametrów planowania uwzględnianych przez program planujący. Można je ustawić za pomocą `thread_policy_[set/get]`. Może to być przydatne w atakach wykorzystujących warunki wyścigu.

## <span class="translation-source-anchor" id="macos-process-abuse-1"></span>Nadużywanie procesów w macOS

macOS udostępnia wiele mechanizmów umożliwiających **współdziałanie procesów, komunikację między nimi i udostępnianie danych**. Chociaż mechanizmy te są niezbędne do prawidłowego działania systemu, atakujący mogą je wykorzystywać do wstrzykiwania kodu, jego wykonywania lub uzyskiwania dostępu do danych.

### <span class="translation-source-anchor" id="library-injection"></span>Wstrzykiwanie bibliotek

Wstrzykiwanie bibliotek to technika, w której atakujący **wymusza załadowanie złośliwej biblioteki przez proces**. Po wstrzyknięciu biblioteka działa w kontekście procesu docelowego, zapewniając atakującemu takie same uprawnienia i dostęp jak temu procesowi.


{{#ref}}
macos-library-injection/
{{#endref}}

### <span class="translation-source-anchor" id="reflective-mach-o-loading"></span>Odzwierciedlone ładowanie Mach-O

{{#ref}}
reflective-mach-o-loading.md
{{#endref}}

### <span class="translation-source-anchor" id="function-hooking"></span>Podpinanie funkcji

Podpinanie funkcji polega na **przechwytywaniu wywołań funkcji** lub komunikatów w kodzie oprogramowania. Dzięki podpinaniu funkcji atakujący może **zmienić zachowanie** procesu, obserwować poufne dane, a nawet przejąć kontrolę nad przebiegiem wykonywania.


{{#ref}}
macos-function-hooking.md
{{#endref}}

### <span class="translation-source-anchor" id="arm64arm64e-call-stack-spoofing"></span>Fałszowanie stosu wywołań ARM64/ARM64e

Ta strona omawia metadane odwijania stosu ARM64, ograniczenia PAC w arm64e oraz syntetyczne łańcuchy wywołań.

{{#ref}}
arm64-arm64e-call-stack-spoofing.md
{{#endref}}

### <span class="translation-source-anchor" id="inter-process-communication"></span>Komunikacja międzyprocesowa

Komunikacja międzyprocesowa (IPC) oznacza różne metody, za pomocą których oddzielne procesy **współdzielą i wymieniają dane**. Chociaż IPC ma fundamentalne znaczenie dla wielu legalnych aplikacji, może być również nadużywana do obchodzenia izolacji procesów, wycieku poufnych informacji lub wykonywania nieautoryzowanych działań.


{{#ref}}
macos-ipc-inter-process-communication/
{{#endref}}

### <span class="translation-source-anchor" id="electron-applications-injection"></span>Wstrzykiwanie do aplikacji Electron

Aplikacje Electron uruchamiane z określonymi zmiennymi środowiskowymi mogą być podatne na wstrzykiwanie do procesu:


{{#ref}}
macos-electron-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="chromium-injection"></span>Wstrzykiwanie do Chromium

Flagi `--load-extension` i `--use-fake-ui-for-media-stream` można wykorzystać do przeprowadzenia **ataku typu man-in-the-browser** , który pozwala przechwytywać naciśnięcia klawiszy i ruch sieciowy, kraść pliki cookie, wstrzykiwać skrypty na strony…:


{{#ref}}
macos-chromium-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="dirty-nib"></span>Złośliwy plik NIB

Pliki NIB **definiują elementy interfejsu użytkownika (UI)** i ich interakcje w aplikacji. Mogą jednak **wykonywać dowolne polecenia** , a **Gatekeeper nie powstrzymuje** ponownego uruchomienia aplikacji, która została już uruchomiona, jeśli **zmodyfikowano plik NIB**. Można więc wykorzystać je do tego, by dowolne programy wykonywały dowolne polecenia:


{{#ref}}
macos-dirty-nib.md
{{#endref}}

### <span class="translation-source-anchor" id="java-applications-injection"></span>Wstrzykiwanie do aplikacji Java

Opcje JVM można wstrzykiwać za pośrednictwem **`_JAVA_OPTIONS`**, **`JAVA_TOOL_OPTIONS`** lub **`JDK_JAVA_OPTIONS`** , aby załadować agenta Java lub natywnego agenta przed uruchomieniem aplikacji.


{{#ref}}
macos-java-apps-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="nodejs-injection"></span>Wstrzykiwanie do Node.js

**`NODE_OPTIONS`** wstępnie ładuje skrypt JavaScript atakującego za pomocą `--require` (plik) lub `--import data:text/javascript,…` (bez pliku, Node ≥ 20.6); **`NODE_REPL_EXTERNAL_MODULE`** ładuje moduł do interaktywnego REPL, a **`ELECTRON_RUN_AS_NODE`** ponownie włącza to wszystko w plikach binarnych Electron.

{{#ref}}
macos-nodejs-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="net-applications-injection"></span>Wstrzykiwanie do aplikacji .NET

Kod można wstrzyknąć do aplikacji .NET za pośrednictwem **`DOTNET_STARTUP_HOOKS`** , przed `Main`, albo przez nadużycie funkcji debugowania .NET, jeśli spełnione są jej wymagania wstępne.


{{#ref}}
macos-.net-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="shell-injection"></span>Wstrzykiwanie poleceń powłoki

Nieinteraktywna powłoka Bash odczytuje **`BASH_ENV`**; interaktywne powłoki POSIX odczytują **`ENV`**; zsh odczytuje **`$ZDOTDIR/.zshenv`**; a fish odczytuje konfigurację z katalogów podrzędnych **`XDG_CONFIG_HOME`** lub **`XDG_DATA_DIRS`**. Każda z nich może wykonać kontrolowany plik startowy przed uruchomieniem zamierzonego polecenia. Bash uruchamia również podstawienie polecenia umieszczone w **`PS4`** za każdym razem, gdy włączone jest śledzenie xtrace (np. odziedziczono **`SHELLOPTS=xtrace`**):

{{#ref}}
macos-bash-applications-injection.md
{{#endref}}

Jeśli uprzywilejowana usługa wstawia ścieżkę zdarzenia systemu plików do polecenia powłoki, zobacz [ścieżki systemu plików przekazywane do powłoki roota](../macos-privilege-escalation.md#filesystem-paths-passed-to-a-root-shell). To odrębny problem od wstrzykiwania do plików startowych powłoki.

### <span class="translation-source-anchor" id="shell-stdin-command-smuggling"></span>Przemycanie poleceń powłoki przez standardowe wejście

Uruchomienie `/bin/zsh -s` powoduje, że powłoka odczytuje program ze standardowego wejścia. Dlatego program pobierający, który bez wcześniejszego parsowania kopiuje niezaufany dokument o ustrukturyzowanej postaci do standardowego wejścia procesu potomnego, zamienia cały dokument w kod źródłowy powłoki. W jednym zaobserwowanym przypadku moduł ładujący przekazywał publicznie dostępny plik iCalendar wiersz po wierszu przez potok anonimowy. Metadane kalendarza nie działały jako polecenia, ale zsh kontynuował działanie, aż dotarł do wykonywalnych wierszy umieszczonych za `DESCRIPTION:`. Te wiersze pobierały i uruchamiały kolejny pakiet aplikacji. Oczekiwany typ zawartości nośnika ani zaufany hosting nie czyniły tego bezpiecznym; niebezpieczną granicą było przekazanie jego bajtów interpreterowi.<sup>[[5]](#references)</sup>

Powiązane etapy opisano w artykułach [nakładki Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md), [Gatekeeper i kwarantanna](../macos-security-protections/macos-gatekeeper.md) oraz [lokalizacje automatycznego uruchamiania w macOS](../../macos-auto-start-locations.md).

### <span class="translation-source-anchor" id="php-injection"></span>Wstrzykiwanie kodu PHP

**`PHPRC`** lub **`PHP_INI_SCAN_DIR`** mogą załadować kontrolowaną konfigurację PHP, której dyrektywa **`auto_prepend_file`** wykonuje kod przed docelowym skryptem.

[Konfiguracja PHP i wstrzykiwanie kodu podczas uruchamiania za pomocą `auto_prepend_file`](macos-interpreter-startup-file-injection.md#php-startup-configuration).

### <span class="translation-source-anchor" id="lua-injection"></span>Wstrzykiwanie kodu Lua

Samodzielny interpreter Lua wykonuje kod lub plik wskazany przez `@file` z **`LUA_INIT`** (albo jego wariantu właściwego dla danej wersji) przed przetworzeniem docelowego skryptu.

[Wstrzykiwanie kodu podczas uruchamiania Lua za pomocą `LUA_INIT` (plik i kod osadzony)](macos-interpreter-startup-file-injection.md#lua-startup-code).

### <span class="translation-source-anchor" id="r-injection"></span>Wstrzykiwanie kodu R

**`R_PROFILE_USER`** i **`R_PROFILE`** przekierowują do profili startowych zawierających kod R. **`R_DEFAULT_PACKAGES`** / **`R_SCRIPT_DEFAULT_PACKAGES`** wraz ze ścieżką do biblioteki R mogą zamiast tego automatycznie załadować zainstalowany pakiet.

[Profile startowe R i ładowanie pakietów](macos-interpreter-startup-file-injection.md#r-startup-profiles-and-package-loading)

### <span class="translation-source-anchor" id="julia-injection"></span>Wstrzykiwanie kodu Julia

**`JULIA_DEPOT_PATH`** przekierowuje magazyn, którego `config/startup.jl` jest automatycznie wykonywany.

[Wstrzykiwanie kodu za pomocą Julia `JULIA_DEPOT_PATH` i `startup.jl`](macos-interpreter-startup-file-injection.md#julia-startup-depot).

### <span class="translation-source-anchor" id="erlang-and-elixir-injection"></span>Wstrzykiwanie kodu do Erlanga i Elixira

**`ERL_AFLAGS`**, **`ERL_FLAGS`** lub **`ERL_ZFLAGS`** mogą wstrzyknąć wyrażenie **`-eval`** maszyny wirtualnej Erlanga bez konieczności dostarczania pliku z ładunkiem ; obciążenia Elixira często uruchamiają tę samą maszynę wirtualną.

[Wstrzykiwanie flag maszyny wirtualnej Erlanga/Elixira](macos-interpreter-startup-file-injection.md#erlang-and-elixir-vm-flags)

### <span class="translation-source-anchor" id="gnu-octave-injection"></span>Wstrzykiwanie kodu do GNU Octave

**`OCTAVE_SITE_INITFILE`** i **`OCTAVE_VERSION_INITFILE`** przekierowują skrypty startowe Octave.

[Wstrzykiwanie kodu przez plik startowy GNU Octave](macos-interpreter-startup-file-injection.md#gnu-octave-startup-files).

### <span class="translation-source-anchor" id="powershell-injection"></span>Wstrzykiwanie kodu do PowerShella

`pwsh` to wieloplatformowa aplikacja .NET, dlatego kilka zmiennych środowiskowych umożliwia wykonanie kodu przed poleceniem: **`XDG_CONFIG_HOME`** przekierowuje skrypty profilu uruchamiane podczas startu, **`PSModulePath`** przechwytuje automatyczne ładowanie modułów (podłożony plik `.psm1` jest wykonywany podczas importu i może przesłonić wbudowane polecenia cmdlet), a zmienne .NET **`CORECLR_PROFILER`**/**`COR_PROFILER`** oraz **`DOTNET_STARTUP_HOOKS`** ładują kod atakującego do procesu przed `Main`.

{{#ref}}
macos-powershell-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="perl-injection"></span>Wstrzykiwanie kodu do Perla

Sprawdź różne sposoby na to, by skrypt Perla wykonywał dowolny kod:


{{#ref}}
macos-perl-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="ruby-injection"></span>Wstrzykiwanie kodu do Rubiego

Można również nadużyć zmiennych środowiskowych Ruby (**`RUBYOPT`**, **`RUBYLIB`**), aby dowolne skrypty wykonywały dowolny kod:


[Opcje ładowania Ruby `RUBYOPT`/`RUBYLIB`](macos-interpreter-startup-file-injection.md#ruby-loader-options)

### <span class="translation-source-anchor" id="python-injection"></span>Wstrzykiwanie kodu do Pythona

Standardowa biblioteka, wykorzystując łańcuch **`PYTHONWARNINGS`** i **`BROWSER`** , może wykonać polecenie podczas analizowania filtrów ostrzeżeń. Alternatywne podejście oparte na pliku polega na umieszczeniu `sitecustomize.py` w ścieżce **`PYTHONPATH`** , aby standardowa inicjalizacja `site` zaimportowała go przed skryptem docelowym. **`PYTHONBREAKPOINT`** uruchamia wskazaną funkcję lub moduł, gdy kod dochodzi do `breakpoint()`.

W CPythonie 3.13 i nowszych **`PYTHONINSPECT`** może również uruchomić plik **`PYTHONSTARTUP`** po wykonaniu skryptu, gdy PyREPL uruchamia się w terminalu.<sup>[[6]](#references)</sup>

Pamiętaj, że pliki wykonywalne skompilowane za pomocą **`pyinstaller`** nie korzystają z tych zmiennych środowiskowych, nawet jeśli działają z użyciem osadzonego Pythona.

{{#ref}}
macos-python-applications-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="vimneovim-injection"></span>Wstrzykiwanie kodu do Vima/Neovima

**`VIMINIT`** (i jego awaryjny wariant `EXINIT`) są wykonywane jako polecenia Ex podczas zwykłego uruchamiania, więc `:!cmd` / `:call system(...)` umożliwiają wykonanie kodu, gdy ofiara otworzy Vim/Neovim w kontrolowanym środowisku:

{{#ref}}
macos-vim-applications-injection.md
{{#endref}}

Homebrew często instaluje Pythona w katalogu `/opt/homebrew`, gdzie członkowie lokalnej grupy `admin` mogą mieć możliwość podmiany programu uruchamiającego. To przejęcie przez zapisywalny plik binarny, a nie wstrzyknięcie zmiennych środowiskowych; przed uznaniem tego za możliwy do wykorzystania problem sprawdź właściciela i listy ACL.


## <span class="translation-source-anchor" id="detection"></span>Wykrywanie

### <span class="translation-source-anchor" id="shield"></span>Osłona

[**Shield**](https://github.com/theevilbit/Shield) to aplikacja open source oparta na **EndpointSecurity**, która wykrywa i blokuje wstrzykiwanie do procesów. Stanowi dobry punkt odniesienia, jeśli chodzi o sygnały dostępne za pośrednictwem Endpoint Security, ponieważ generuje alerty dotyczące:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

- **Zmienne środowiskowe służące do wstrzykiwania** podczas uruchamiania procesu: `DYLD_INSERT_LIBRARIES`, `CFNETWORK_LIBRARY_PATH`, `RAWCAMERA_BUNDLE_PATH` i `ELECTRON_RUN_AS_NODE`.
- Wywołań **`task_for_pid`** — gdy jeden proces żąda portu zadania innego procesu, co jest warunkiem koniecznym do wstrzyknięcia do niego kodu.
- **Argumentów debugowania Electron** — `--inspect`, `--inspect-brk` i `--remote-debugging-port`, które uruchamiają aplikację Electron w trybie debugowania, umożliwiając każdemu dołączenie do niej i uruchamianie w niej kodu.<sup>[[3]](#references)</sup>
- **Tworzenia dowiązań symbolicznych/twardych między poziomami uprawnień** — klasyczna metoda polegająca na „utworzeniu dowiązania jako zwykły użytkownik i wskazaniu nim uprzywilejowanej lokalizacji”. Pamiętaj, że **można generować alerty dotyczące dowiązań symbolicznych, ale nie można ich blokować**: EndpointSecurity nie udostępnia miejsca docelowego dowiązania przed jego utworzeniem.

### <span class="translation-source-anchor" id="calls-made-by-other-processes"></span>Wywołania wykonywane przez inne procesy

W [**tym wpisie na blogu**](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html) można znaleźć informacje o tym, jak użyć funkcji **`task_name_for_pid`** , aby uzyskać informacje o innych **procesach wstrzykujących kod do procesu** , a następnie uzyskać informacje o tym innym procesie.<sup>[[4]](#references)</sup>

Pamiętaj, że aby wywołać tę funkcję, musisz mieć **ten sam identyfikator użytkownika (uid)** co proces albo być użytkownikiem **root** (funkcja zwraca informacje o procesie, a nie umożliwia wstrzyknięcia kodu).

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Shield — wykrywanie wstrzykiwania kodu do procesów w macOS — open source (GitHub)](https://github.com/theevilbit/Shield)
- [2] [Apple Developer — platforma EndpointSecurity](https://developer.apple.com/documentation/endpointsecurity)
- [3] [Metnew — Dlaczego aplikacje Electron nie mogą bezpiecznie przechowywać twoich sekretów: opcja --inspect](https://medium.com/@metnew/why-electron-apps-cant-store-your-secrets-confidentially-inspect-option-a49950d6d51f)
- [4] [Scott Knight — Wykrywanie modyfikacji zadań](https://knight.sc/reverse%20engineering/2019/04/15/detecting-task-modifications.html)
- [5] [Kaspersky Securelist — Nowa wersja złodzieja informacji MacSync na macOS atakuje entuzjastów kryptowalut i programistów](https://securelist.com/macsync-new-version/121383/)
- [6] [Wiersz poleceń i środowisko Pythona — `PYTHONINSPECT`](https://docs.python.org/3/using/cmdline.html#envvar-PYTHONINSPECT)
