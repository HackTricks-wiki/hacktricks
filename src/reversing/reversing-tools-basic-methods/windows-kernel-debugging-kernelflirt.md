# <span class="translation-source-anchor" id="windows-kernel-debugging-with-kernelflirt"></span>Debugowanie jądra Windows za pomocą KernelFlirt

{{#include ../../banners/hacktricks-training.md}}

KernelFlirt to debugger Windows x64 przeznaczony do kontrolowanych laboratoriów inżynierii wstecznej. Interfejs WPF po stronie hosta lub `KfConsole.exe` wysyła polecenia do `KfRelay.exe` w maszynie wirtualnej z testowo podpisanym systemem Windows. Przekaźnik tłumaczy je na żądania `DeviceIoControl` kierowane do `KernelFlirt.sys`, który udostępnia operacje na pamięci, rejestrach, punktach przerwania, sterowaniu wykonaniem i modułach jądra. Sterownik modyfikuje również ścieżkę debugowania jądra za pomocą wbudowanego haka `KdpStub`/`KdTrap`, dlatego używaj go wyłącznie w tymczasowej maszynie wirtualnej.<sup>[[1]](#references)</sup>

```text
Host UI / KfConsole
        |
        | TCP 31337 (CMD + debug-event channels)
        v
KfRelay.exe -- DeviceIoControl/IOCTL --> KernelFlirt.sys
        ^
        |
KfLoader.exe -- SCM load/unload/status
```

Przekaźnik stanowi uprzywilejowaną granicę debugowania, a nie zwykłą usługę zdalną. Udostępniaj TCP `31337` wyłącznie w odizolowanej sieci host-only i nigdy nie wystawiaj testowo podpisanego sterownika ani przekaźnika w niezaufanej sieci.<sup>[[1]](#references)</sup>

Wybierz zadanie związane z badaniem sterowników w [indeksie badań nad jądrem Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Powiązane techniki eksploatacji systemu Windows:

{{#ref}}
../../binary-exploitation/windows-exploiting-basic-guide-oscp-lvl.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="lab-setup-and-first-stop"></span>Konfiguracja laboratorium i pierwsze zatrzymanie

Do kompilacji wymagany jest system Windows 10/11 x64, Visual Studio 2022 z C++, WDK 10.0.26100.0 lub nowszy oraz .NET 9. Załaduj sterownik i przekaźnik w maszynie wirtualnej, a następnie połącz się z hosta. Interfejs może otworzyć zdalny plik EXE lub SYS, a widok **Moduły jądra** umożliwia ustawianie punktów przerwania w już załadowanych sterownikach.<sup>[[1]](#references)</sup>

```bat
:: VM
KfLoader.exe load
KfLoader.exe status
KfRelay.exe

:: Host
KernelFlirt.exe
:: Connect -> <VM-IP>
```

Po zakończeniu pracy w laboratorium użyj `KfLoader.exe unload`. Konsola obsługuje niepołączony REPL, bezpośredni dostęp do urządzenia lokalnego oraz dostęp przez przekaźnik; tylko tryb przekaźnika obsługuje opisany niżej deterministyczny przebieg `open`.<sup>[[2]](#references)</sup>

```bat
KfConsole.exe
KfConsole.exe local
KfConsole.exe 10.100.102.6
KfConsole.exe 10.100.102.6:31337
```

Minimalny przebieg pracy z konsolą:<sup>[[2]](#references)</sup>

```text
connect 10.100.102.6:31337
open C:\Temp\target.exe
bp ntdll!NtCreateFile if rcx != 0
g
u rip 8
dq rsp 8
r
detach
```

Adresy są wyrażeniami. Gołe liczby są interpretowane jako szesnastkowe, a wyrażenia mogą zawierać rejestry, działania arytmetyczne, dereferencje takie jak `[rsp]` oraz symbole takie jak `ntdll!NtCreateFile`. Punkty przerwania ustawiane na symbolach należy dodawać dopiero po wykonaniu `open` lub `attach`, gdy moduły zostaną wyliczone, a ich pliki PDB załadowane.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="deterministic-entry-point-trapping-with-eb-fe"></span>Deterministyczne przechwytywanie punktu wejścia za pomocą `EB FE`

Polecenie `open` po stronie przekaźnika tworzy zawieszony proces docelowy, zapisuje jego początkowe bajty punktu wejścia, wpisuje `EB FE`, wznawia wątek wejściowy i odpyta proces do chwili, gdy wskaźnik instrukcji osiągnie ten adres. `EB FE` to dwubajtowy krótki skok wstecz na samego siebie, dzięki czemu przechwytuje wykonanie bez polegania na dostarczeniu wyjątku debugowania w trybie użytkownika. Następnie przekaźnik przywraca oryginalne bajty i pozostawia proces docelowy zatrzymany w punkcie wejścia.<sup>[[2]](#references)</sup>

Ten wzorzec przydaje się również wtedy, gdy trzeba zaobserwować wczesną ścieżkę programu ładującego przed zakończeniem standardowej konfiguracji debuggera.<sup>[[2]](#references)</sup>

1. Utwórz proces w stanie zawieszenia i po zmapowaniu obrazu ustal jego rzeczywisty punkt wejścia.
2. Zapisz oryginalne bajty punktu wejścia i zastąp je dwubajtową pętlą skaczącą do samej siebie.
3. Wznów wątek wejściowy i odpytuj jego wskaźnik instrukcji, aż osiągnie zmodyfikowany adres.
4. Zawieś proces docelowy i przywróć dokładnie oryginalne bajty, zanim wznowisz analizę.

Ta technika jest celowo inwazyjna. Jeśli debugger lub przekaźnik zakończy działanie przed przywróceniem bajtów, proces docelowy może pozostać w pętli. Lokalny tryb KernelFlirt nie obsługuje modyfikowania punktu wejścia po stronie przekaźnika; uruchom proces ręcznie i użyj `attach <pid>` zamiast tego.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="choose-the-breakpoint-primitive"></span>Wybierz mechanizm punktu przerwania

KernelFlirt udostępnia kilka mechanizmów punktów przerwania, które wywołują różne skutki uboczne. Poniższe polecenia pozwalają analitykowi zmieniać mechanizmy, gdy spakowany kod sam się nadpisuje, strony wykonywalne są tylko do odczytu lub bajty programowych punktów przerwania są sprawdzane pod kątem integralności.<sup>[[1]](#references)[[2]](#references)</sup>

| Prymityw | Polecenie | Mechanizm i zastosowanie |
| --- | --- | --- |
| Programowe | `bp <expr>` | Oparte na MDL `INT3`; umożliwia instrumentację stron RX `.text` |
| Warunkowe programowe | `bp <expr> if <condition>` | Warunek jest sprawdzany przy każdym trafieniu; gdy jest fałszywy, wykonywanie jest wznawiane bez komunikatu |
| Sprzętowe wykonania | `ba e1 <expr>` | Wykorzystuje jeden z rejestrów DR0–DR3 bez zmiany bajtów kodu |
| Sprzętowe dane | `ba w4 <expr>` / `ba r8 <expr>` | Śledzi zapisy lub odczyty i zapisy 1, 2, 4 albo 8 bajtów |
| Strona ochronna | `bm <expr> [size]` | Wykorzystuje `PAGE_GUARD` jako punkt przerwania dla zakresu pamięci |
| Tymczasowe | `g <expr>`, `p` lub `o` | Pomocniczy punkt przerwania do wykonania do adresu, wykonania z pominięciem i wyjścia z funkcji |

Użyj `bl`, aby rozróżnić wpisy programowe, sprzętowe, pamięciowe i tymczasowe, a `bc <address|handle|all>`, aby je usunąć. Liczba slotów sprzętowych jest ograniczona; działają one przez stan rejestrów debugowania. Strony ochronne obejmują większy zakres, ale wyzwalają się także przy niezwiązanych dostępach do tej samej strony.

## <span class="translation-source-anchor" id="native-x64-versus-wow64-stepping"></span>Krokowanie natywne x64 a WoW64

W natywnym x64 wykonanie pojedynczego kroku ustawia flagę pułapki procesora za pomocą `IOCTL_KF_SINGLE_STEP`. Polecenie „Wykonaj z pominięciem” dekoduje bieżącą instrukcję i umieszcza tymczasowe punkty przerwania pod możliwymi adresami następnych instrukcji. Polecenie „Wyjdź z funkcji” odczytuje adres powrotu ze szczytu bieżącego stosu. W prologu funkcji to założenie dotyczące stosu może być błędne, dlatego lepiej użyć znanego wewnętrznego punktu przerwania.<sup>[[2]](#references)</sup>

Hook `KdTrap` nie przechwytuje wyjątków 32-bitowych w ten sam sposób. W przypadku celów WoW64 debugger dekoduje instrukcję za pomocą Iced, zapisuje `EB FE` pod obliczonym następnym adresem `EIP` i odpyta wskaźniki instrukcji wątków. W związku z tym `g <address>` nie jest dostępne w WoW64, a samo `g` blokuje konsolę do momentu osiągnięcia punktu przerwania. Najpierw ustaw osiągalny punkt przerwania i unikaj bezterminowego uruchomienia, ponieważ `Ctrl+C` kończy działanie konsoli, zamiast anulować oczekiwanie.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="memory-register-and-symbol-assisted-analysis"></span>Analiza pamięci, rejestrów i symboli

Konsola może łączyć zatrzymanie w miejscu wskazanym przez symbol z inspekcją pamięci i kontrolowaną modyfikacją. Wyszukiwanie obsługuje symbole wieloznaczne bajtów, ASCII lub UTF-16; jest ograniczone do 4 MB i zwraca maksymalnie 256 wyników. Polecenia alokacji i ochrony odpowiadają sterownikowym IOCTL-om allocate, free i protect.<sup>[[2]](#references)</sup>

```text
s 7ff700000000 100000 48 8b ?? c3
s 7ff700000000 100000 "MZ"
d rip 40
r rax
r rip=module!Function+5
e rip 90 90
.alloc 1000 rwx
.protect <addr> 1000 rx
.free <addr>
```

Wczytywanie PDB odczytuje katalog debugowania PE każdego zdalnego modułu, wyodrębnia jego identyfikator RSDS, wyszukuje pasujący plik PDB za pomocą DbgHelp/SymSrv i sprawdza, czy został on wczytany jako PDB. Umieść prywatne pliki PDB obok celu na maszynie przekaźnikowej albo dodaj ich katalog do `_NT_SYMBOL_PATH` na hoście.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="kernel-backed-anti-debug-state-changes"></span>Zmiany stanu przeciwdziałania debugowaniu obsługiwane przez jądro

Dostęp do jądra pozwala debugerowi usuwać wskaźniki, które debuger działający w trybie użytkownika nie potrafi niezawodnie ukryć. Wprowadzaj po jednej zmianie, sprawdzaj reakcję celu i przywróć odpowiedni przechwyt przed zakończeniem sesji.<sup>[[2]](#references)</sup>

```text
!peb
ad clr_debug_port
ad clr_thread_hide
ad ntqsi on
ad spoof on
stats
ad spoof off
ad ntqsi off
```

- `clr_debug_port` czyści `EPROCESS.DebugPort`.
- `clr_thread_hide` usuwa `HideFromDebugger` z wątków celu.
- `ntqsi on` fałszuje wynik klasy `0x23` (`SystemKernelDebuggerInformation`) funkcji `NtQuerySystemInformation`.
- `spoof on` sprawia, że odczyty `KUSER_SHARED_DATA.KdDebuggerEnabled` w trybie użytkownika zwracają wartość fałsz, zachowując stan jądra wymagany przez mechanizm pułapek.
- `stats` sprawdza liczniki przechwytów oraz zarejestrowany stan `KiDebugRoutine`, `KdpStub` i `KdTrap`.

Te operacje zmieniają stan procesu i jądra. Awaria, nieaktualny przechwyt inline, nieprawidłowy offset struktury lub nieukończone przywracanie modyfikacji mogą destabilizować maszynę wirtualną, dlatego migawki i odizolowane środowisko z testowym podpisywaniem są obowiązkowe.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Repozytorium KernelFlirt i główna dokumentacja](https://github.com/AkaTorich/KernelFlirt)
- [2] [Opis poleceń konsoli KernelFlirt](https://github.com/AkaTorich/KernelFlirt/blob/main/docs/cli.md)

{{#include ../../banners/hacktricks-training.md}}
