# <span class="translation-source-anchor" id="reversing-tools--basic-methods"></span>Narzędzia i podstawowe metody inżynierii wstecznej

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="imgui-based-reversing-tools"></span>Narzędzia do inżynierii wstecznej oparte na ImGui

Software:

- ReverseKit: [https://github.com/zer0condition/ReverseKit](https://github.com/zer0condition/ReverseKit)

## <span class="translation-source-anchor" id="windbg-user-mode-automation"></span>Automatyzacja WinDbg w trybie użytkownika

{{#ref}}
windbg-automation.md
{{#endref}}

## <span class="translation-source-anchor" id="office-document-macro-analysis"></span>Analiza makr w dokumentach Office

W przypadku podejrzanych dokumentów Office sprawdź [śmieciowy kod makr VBA i ukryte kontrolki UserForm](../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/office-file-analysis.md#vba-macro-analysis-junk-code-and-userforms).

## <span class="translation-source-anchor" id="windows-exception-driven-control-flow"></span>Sterowanie przepływem programu w systemie Windows z wykorzystaniem wyjątków

{{#ref}}
../windows-exception-driven-control-flow.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-kernel-debugging"></span>Debugowanie jądra systemu Windows

{{#ref}}
windows-kernel-debugging-kernelflirt.md
{{#endref}}

## <span class="translation-source-anchor" id="wasm-decompiler--wat-compiler"></span>Dekompilator Wasm / kompilator Wat

Online:

- Użyj [https://webassembly.github.io/wabt/demo/wasm2wat/index.html](https://webassembly.github.io/wabt/demo/wasm2wat/index.html), aby **dekompilować** kod z wasm (binarny) do wat (czytelny tekst)
- Użyj [https://webassembly.github.io/wabt/demo/wat2wasm/](https://webassembly.github.io/wabt/demo/wat2wasm/), aby **kompilować** kod z wat do wasm
- Do dekompilacji możesz też wypróbować [web-wasmdec](https://wwwg.github.io/web-wasmdec/).

Software:

- [https://www.pnfsoftware.com/jeb/demo](https://www.pnfsoftware.com/jeb/demo)
- [https://github.com/wwwg/wasmdec](https://github.com/wwwg/wasmdec)

## <span class="translation-source-anchor" id="nodejs--v8-cached-bytecode"></span>Buforowany kod bajtowy Node.js / V8

{{#ref}}
nodejs-v8-cached-bytecode.md
{{#endref}}

## <span class="translation-source-anchor" id="virtualized-payloads-and-custom-vms"></span>Zwirtualizowane ładunki i niestandardowe maszyny wirtualne

{{#ref}}
../../windows-hardening/virtualized-payload-execution.md
{{#endref}}

## <span class="translation-source-anchor" id="net-decompiler"></span>Dekompilator .NET

### [dotPeek](https://www.jetbrains.com/decompiler/)

dotPeek to dekompilator, który **dekompiluje i analizuje różne formaty**, w tym **biblioteki** (.dll), **pliki metadanych systemu Windows** (.winmd) oraz **pliki wykonywalne** (.exe). Po dekompilacji zestaw można zapisać jako projekt programu Visual Studio (.csproj).

Zaletą tego rozwiązania jest oszczędność czasu, gdy trzeba odtworzyć utracony kod źródłowy na podstawie starszego zestawu. Ponadto dotPeek zapewnia wygodne poruszanie się po zdekompilowanym kodzie, dzięki czemu jest jednym z idealnych narzędzi do **analizy algorytmów Xamarin.**

### [.NET Reflector](https://www.red-gate.com/products/reflector/)

Dzięki rozbudowanemu modelowi dodatków i interfejsowi API, który pozwala dostosować narzędzie do dokładnie Twoich potrzeb, .NET Reflector oszczędza czas i upraszcza tworzenie oprogramowania. Przyjrzyjmy się szerokiej gamie usług z zakresu inżynierii wstecznej oferowanych przez to narzędzie:

- Pozwala sprawdzić, jak dane przepływają przez bibliotekę lub komponent
- Pozwala poznać implementację i sposób użycia języków oraz platform .NET
- Wykrywa nieudokumentowane i nieujawnione funkcje, aby umożliwić pełniejsze wykorzystanie używanych interfejsów API i technologii.
- Wykrywa zależności i różne zestawy
- Śledzi dokładne położenie błędów w kodzie, komponentach innych firm i bibliotekach.
- Umożliwia debugowanie kodu źródłowego całego używanego kodu .NET.

### <span class="translation-source-anchor" id="ilspy--dnspy"></span>[ILSpy](https://github.com/icsharpcode/ILSpy) i [dnSpy](https://github.com/dnSpy/dnSpy/releases)

[Wtyczka ILSpy do Visual Studio Code](https://github.com/icsharpcode/ilspy-vscode): możesz z niej korzystać w dowolnym systemie operacyjnym (możesz zainstalować ją bezpośrednio z VSCode, nie trzeba pobierać repozytorium Git. Kliknij **Rozszerzenia** i **wyszukaj ILSpy**).\
Jeśli chcesz ponownie **zdekompilować**, **zmodyfikować** i **skompilować** kod, możesz użyć [**dnSpy**](https://github.com/dnSpy/dnSpy/releases) lub aktywnie rozwijanego forka, [**dnSpyEx**](https://github.com/dnSpyEx/dnSpy/releases). (**Kliknij prawym przyciskiem myszy -> Modify Method** , aby zmienić coś wewnątrz funkcji).

### <span class="translation-source-anchor" id="execution-free-managed-inspection-with-rea"></span>Inspekcja kodu zarządzanego bez jego wykonywania za pomocą REA

**REA** może analizować metadane PE/CLI i CIL bez ładowania zestawu. Zacznij od ustalenia tożsamości artefaktu, a następnie przeanalizuj składowe i zadeklarowane granice kodu natywnego; przydaje się to podczas sprawdzania podejrzanych wywołań, zanim użyjesz dekompilatora lub uruchomisz program.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
rea inspect-managed-artifact /absolute/path/Assembly.dll --json
rea inspect-managed-members /absolute/path/Assembly.dll --json
rea inspect-managed-native-boundaries /absolute/path/Assembly.dll --json
```

Do porównywania wersji funkcja `compare_managed_members` wykorzystuje surową tożsamość CIL/podpisów i odciski palców zdekodowanych instrukcji, zamiast traktować tokeny metadanych jako stałe między kompilacjami. Deklaracja P/Invoke nie dowodzi, że wykonano kod natywny; funkcja `verify_managed_native_boundaries` wymaga pasującego eksportu natywnego lub dowodu funkcji, aby zweryfikować tę granicę. Zachowaj skrót artefaktu, MVID i nierozwiązane mapowania wraz z wynikiem.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="dnspy-logging"></span>Rejestrowanie logów w DNSpy

Aby **DNSpy zapisywał niektóre informacje w pliku**, możesz użyć tego fragmentu kodu:

```cs
using System.IO;
path = "C:\\inetpub\\temp\\MyTest2.txt";
File.AppendAllText(path, "Password: " + password + "\n");
```

### <span class="translation-source-anchor" id="dnspy-debugging"></span>Debugowanie w DNSpy

Aby debugować kod za pomocą DNSpy, musisz:

Najpierw zmień **atrybuty zestawu** związane z **debugowaniem**:

![Rejestrowanie logów w DNSpy – debugowanie w DNSpy: Najpierw zmień atrybuty zestawu związane z debugowaniem](<../../images/image (973).png>)

From:

```aspnet
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints)]
```

To:

```
[assembly: Debuggable(DebuggableAttribute.DebuggingModes.Default |
DebuggableAttribute.DebuggingModes.DisableOptimizations |
DebuggableAttribute.DebuggingModes.IgnoreSymbolStoreSequencePoints |
DebuggableAttribute.DebuggingModes.EnableEditAndContinue)]
```

Następnie kliknij **Compile**:

![Rejestrowanie logów w DNSpy – debugowanie w DNSpy: Następnie kliknij Compile](<../../images/image (314) (1).png>)

Następnie zapisz nowy plik, wybierając _**File >> Save module...**_:

![Rejestrowanie logów w DNSpy – debugowanie w DNSpy: Następnie zapisz nowy plik, wybierając File Save module](<../../images/image (602).png>)

Jest to konieczne, ponieważ jeśli tego nie zrobisz, podczas **działania programu** zostanie zastosowanych kilka **optymalizacji** kodu i może się zdarzyć, że podczas debugowania **punkt przerwania nigdy nie zostanie osiągnięty** albo niektóre **zmienne nie będą istnieć**.

Następnie, jeśli aplikacja .NET jest **uruchamiana** przez **IIS** , możesz ją **zrestartować** poleceniem:

```
iisreset /noforce
```

Następnie, aby rozpocząć debugowanie, zamknij wszystkie otwarte pliki i na karcie **Debug** wybierz **Attach to Process...**:

![Rejestrowanie w DNSpy — debugowanie w DNSpy: Następnie, aby rozpocząć debugowanie, zamknij wszystkie otwarte pliki, a na karcie Debug wybierz opcję Attach to Process](<../../images/image (318).png>)

Następnie wybierz **w3wp.exe** , aby dołączyć do **serwera IIS** , i kliknij **Attach**:

![Rejestrowanie w DNSpy — debugowanie w DNSpy: Następnie wybierz w3wp.exe, aby dołączyć do serwera IIS, i kliknij Attach](<../../images/image (113).png>)

Teraz, gdy debugujemy proces, pora go zatrzymać i załadować wszystkie moduły. Najpierw kliknij _Debug >> Break All_ , a następnie kliknij _**Debug >> Windows >> Modules**_:

![Rejestrowanie w DNSpy — debugowanie w DNSpy: Teraz, gdy debugujemy proces, pora go zatrzymać i załadować wszystkie moduły. Najpierw kliknij Debug Break All, a następnie kliknij Debug Windows Modules](<../../images/image (132).png>)

![Rejestrowanie w DNSpy — debugowanie w DNSpy: Teraz, gdy debugujemy proces, pora go zatrzymać i załadować wszystkie moduły. Najpierw kliknij Debug Break All, a następnie kliknij Debug Windows Modules](<../../images/image (834).png>)

Kliknij dowolny moduł w sekcji **Modules** i wybierz **Open All Modules**:

![Rejestrowanie w DNSpy — debugowanie w DNSpy: Kliknij dowolny moduł w sekcji Modules i wybierz Open All Modules](<../../images/image (922).png>)

Kliknij prawym przyciskiem myszy dowolny moduł w **Assembly Explorer** i kliknij **Sort Assemblies**:

![Rejestrowanie w DNSpy — debugowanie w DNSpy: Kliknij prawym przyciskiem myszy dowolny moduł w Assembly Explorer i kliknij Sort Assemblies](<../../images/image (339).png>)

## <span class="translation-source-anchor" id="java-decompiler"></span>Dekompilator Javy

[https://github.com/skylot/jadx](https://github.com/skylot/jadx)\
[https://github.com/java-decompiler/jd-gui/releases](https://github.com/java-decompiler/jd-gui/releases)

## <span class="translation-source-anchor" id="debugging-dlls"></span>Debugowanie bibliotek DLL

### <span class="translation-source-anchor" id="using-ida"></span>Korzystanie z IDA

- **Załaduj rundll32** (64-bitowy w C:\Windows\System32\rundll32.exe i 32-bitowy w C:\Windows\SysWOW64\rundll32.exe)
- Wybierz debugger **Windbg**
- Wybierz „**Suspend on library load/unload**”

![Debugowanie bibliotek DLL — korzystanie z IDA: Wybierz „Suspend on library load/unload”](<../../images/image (868).png>)

- Skonfiguruj **parametry** uruchomienia, podając **ścieżkę do biblioteki DLL** i funkcję, którą chcesz wywołać:

![Debugowanie bibliotek DLL — korzystanie z IDA: Skonfiguruj parametry uruchomienia, podając ścieżkę do biblioteki DLL i funkcję, którą chcesz wywołać](<../../images/image (704).png>)

Następnie po rozpoczęciu debugowania **wykonywanie zostanie zatrzymane przy ładowaniu każdej biblioteki DLL**; gdy rundll32 załaduje Twoją bibliotekę DLL, wykonywanie zostanie zatrzymane.

Ta metoda zatrzymuje wykonywanie przy zdarzeniach ładowania modułu, ale dotarcie do punktu wejścia załadowanej biblioteki DLL jest mniej bezpośrednie niż w opisanym poniżej sposobie z użyciem x64dbg.

### <span class="translation-source-anchor" id="using-x64dbgx32dbg"></span>Korzystanie z x64dbg/x32dbg

- **Załaduj rundll32** (64-bitowy w C:\Windows\System32\rundll32.exe i 32-bitowy w C:\Windows\SysWOW64\rundll32.exe)
- **Zmień wiersz poleceń** ( _File --> Change Command Line_ ) i ustaw ścieżkę do biblioteki DLL oraz funkcję, którą chcesz wywołać, na przykład: „C:\Windows\SysWOW64\rundll32.exe” „Z:\shared\Cybercamp\rev2\\\14.ridii_2.dll”,DLLMain
- Zmień _Options --> Settings_ i wybierz „**DLL Entry**”.
- Następnie **rozpocznij wykonywanie**; debugger zatrzyma się przy każdym dll main, a w pewnym momencie **zatrzymasz się w punkcie wejścia DLL swojej biblioteki**. Stamtąd po prostu wyszukaj miejsca, w których chcesz ustawić punkt przerwania.

Zauważ, że gdy wykonywanie zostanie z dowolnego powodu zatrzymane w win64dbg, możesz sprawdzić, **w jakim kodzie się znajdujesz** , patrząc na **górną część okna win64dbg**:

![Korzystanie z IDA - Korzystanie z x64dbg/x32dbg: Zauważ, że gdy wykonywanie zostanie z dowolnego powodu zatrzymane w win64dbg, możesz sprawdzić, w jakim kodzie się znajdujesz, patrząc na górną część okna win64dbg](<../../images/image (842).png>)

Ten wskaźnik potwierdza, że wykonywanie zostało zatrzymane wewnątrz biblioteki DLL, którą chcesz debugować.

## <span class="translation-source-anchor" id="gui-apps--videogames"></span>Aplikacje GUI / gry wideo

[**Cheat Engine**](https://www.cheatengine.org/downloads.php) to przydatny program do wyszukiwania miejsc, w których ważne wartości są zapisywane w pamięci uruchomionej gry, i zmieniania ich. Więcej informacji:


{{#ref}}
cheat-engine.md
{{#endref}}

[**PiNCE**](https://github.com/korcankaraokcu/PINCE) to narzędzie typu front-end do GNU Project Debugger (GDB) i inżynierii wstecznej, skoncentrowane na grach. Można go jednak używać do wszelkich zadań związanych z inżynierią wsteczną.

[**Decompiler Explorer**](https://dogbolt.org/) to internetowy interfejs do wielu dekompilatorów. Ta usługa internetowa umożliwia porównywanie wyników różnych dekompilatorów dla małych plików wykonywalnych.

### <span class="translation-source-anchor" id="godot-pck-decryption-and-project-recovery"></span>Odszyfrowywanie plików PCK Godota i odzyskiwanie projektów

W przypadku dystrybuowanej gry Godot znajdź jej plik PCK jako samodzielny plik `.pck`, dołączony lub osadzony pakiet wykonywalny albo w katalogu `assets` pliku APK. Narzędzie [gore](https://github.com/figurophobia/gore) może sprawdzić i wyodrębnić pakiet, natomiast pełne odtworzenie skryptów i zasobów wymaga GDRE Tools (instaluje je `gore setup` albo można użyć `--gdre`). Narzędzie obsługuje w tym przepływie pracy formaty PCK Godot 4.x w wersjach v2–v4; rozpoznaje nagłówki v1, ale w przypadku v1 wymaga podania klucza.<sup>[[25]](#references)</sup>

Automatyczne odzyskiwanie klucza wymaga zaszyfrowanej tablicy plików; jeśli zaszyfrowana jest tylko zawartość plików, podaj znany klucz. Niepowodzenie odzyskiwania nie dowodzi, że pakiet nie jest zaszyfrowany.<sup>[[28]](#references)</sup>

Wyszukiwanie klucza **nie** jest atakiem na przestrzeń kluczy AES-256. Zaszyfrowana tablica plików ujawnia skrót MD5 jej tekstu jawnego, długość tekstu jawnego, IV i szyfrogram AES-256-CFB.<sup>[[27]](#references)</sup> Narzędzie `gore` sprawdza 32-bajtowe fragmenty pliku wykonywalnego gry lub sąsiednich plików jako potencjalne klucze. Odrzuca klucze, które nie dają wiarygodnej długości i prefiksu odszyfrowanej ścieżki, a trafienia ze skanowania binarnego potwierdza przez odszyfrowanie całej tablicy i sprawdzenie jej skrótu MD5.<sup>[[26]](#references)[[28]](#references)</sup> Najpierw przeszukuje zainicjalizowane sekcje danych PE/ELF, a w razie potrzeby skanuje cały plik; `--scan` dodaje inne pliki jako kandydatów.<sup>[[28]](#references)</sup>

Jeśli nie zostanie znaleziony osadzony klucz, narzędzie wypróbowuje krótką wbudowaną listę haseł; `--wordlist` pozwala podać inne kandydaty. Każde hasło jest sprawdzane jako reprezentacja klucza wyprowadzona z hasła przez silnik, literał dopełniony zerami lub klucz zapisany jako 64 znaki szesnastkowe. W przeciwieństwie do trafień ze skanowania binarnego, trafienia z listy haseł w tej implementacji przechodzą jedynie kontrolę struktury ścieżek. Potwierdź je, otwierając pakiet i sprawdzając wyodrębnione zasoby.<sup>[[26]](#references)[[28]](#references)</sup>

Gdy plik gry jest dostępny lokalnie, wybierz etap potrzebny do analizy. `recover` uruchamia GDRE, aby odtworzyć projekt, który można otworzyć, natomiast `extract` jedynie rozpakowuje surowe pliki. `key` wyświetla potencjalny klucz do użycia w innym narzędziu.<sup>[[25]](#references)[[28]](#references)</sup>

```bash
gore info game.exe
gore key game.pck --scan game.exe
gore extract game.pck -o ./raw
gore setup
gore recover game.exe -o ./game_project
```

## <span class="translation-source-anchor" id="evidence-backed-native-investigation-with-rea"></span>Oparte na dowodach natywne badanie z REA

**REA** udostępnia analizę Hopper, Ghidra i IDA przez CLI i MCP. Wymaga Node.js 22.x (co najmniej 22.19), 24.x (co najmniej 24.11) lub 26+, a także npm. Najpierw skonfiguruj istniejącego natywnego dostawcę; sprawdź `rea providers --json` i jawnie wybierz dostawcę, jeśli więcej niż jeden obsługuje dany cel. Poniżej zamiast `0x1000` użyj zaobserwowanej nazwy funkcji lub adresu z wykazu.<sup>[[16]](#references)[[18]](#references)</sup>

```bash
npm install --global rea-agents
rea providers --json
rea inspect /absolute/path/to/program --provider ghidra --json
rea search /absolute/path/to/program "search" --provider ghidra --json
rea trace /absolute/path/to/program "search" --provider ghidra --json
rea xrefs /absolute/path/to/program 0x1000 --provider ghidra --json
rea function /absolute/path/to/program 0x1000 --provider ghidra --json
```

Zacznij od ciągu wskazującego funkcję lub symbolu, prześledź odwołania i funkcje wywołujące, a następnie sprawdź dossier wybranej funkcji i pseudokod za pomocą `rea decompile`. REA wiąże sesję z wybranym dostawcą, zamiast po cichu zastępować go po błędzie. W przypadku powtarzalnych zapytań `--snapshot PATH` ponownie wykorzystuje wyłącznie zgodne bajty artefaktu, dostawcę, ustawienia, operację i parametry; migawka to lokalna pamięć podręczna, a nie zapisana baza danych dostawcy. Zachowaj zwrócone dowody i jawnie wskazane niewiadome, zamiast traktować wywnioskowane ścieżki lub tekst dekompilatora jako oryginalny kod źródłowy.<sup>[[16]](#references)[[18]](#references)</sup>

Informacje o punktach wejścia JavaScript/Electron prowadzących do natywnych dodatków znajdziesz w sekcji [Aplikacje desktopowe Electron](../../desktop-application-security/electron-desktop-apps/#static-asar-to-native-boundary-tracing-with-rea).

## <span class="translation-source-anchor" id="scripted-ida-and-ghidra-analysis-with-a-local-tcp-bridge"></span>Skryptowa analiza w IDA i Ghidra z lokalnym mostem TCP

[IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge) działa w **już otwartej** bazie danych IDA lub programie CodeBrowser Ghidra i pozwala osobnemu skryptowi odpytywać tę bazę analityczną oraz ją modyfikować. Uruchom `ID_Server.py` z poziomu CLI Pythona w IDA (`import ID_Server`) albo `Ghidra_Server.py` z poziomu Menedżera skryptów Ghidra. IDA nasłuchuje pod adresem `127.0.0.1`, zaczynając od portu `5073`, i sprawdza kolejne, wyższe porty. Bieżący skrypt Ghidra zaczyna od portu `5093` i próbuje dziesięciu portów aż do `5102`; jego gniazdo Java nasłuchuje na adresie wieloznacznym, a nie wyłącznie na interfejsie lokalnym. Przed nawiązaniem połączenia sprawdź port wyświetlony przez daną instancję. W przeciwieństwie do analizatora bez interfejsu graficznego ten most działa na programie aktualnie otwartym w tej instancji GUI.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Wysyłaj **jedno polecenie zakończone znakiem nowej linii na połączenie** i odczytuj odpowiedź zakończoną znakiem nowej linii. Wynik jest zazwyczaj w formacie JSON. Na przykład po znalezieniu zaimportowanego API istotnego dla ścieżki wejściowej polecenie `IMPORTXREF` znajduje miejsca jego wywołań; następnie `DECOMP_XREF` dekompiluje wsadowo funkcje wywołujące wskazany adres. Polecenie `FUNC` sprawdza funkcję, natomiast `PCODE` zwraca pośrednią reprezentację dekompilatora. Używaj adresu z aktywnej bazy danych, a nie adresu skopiowanego z binarnego pliku z inną bazą relokacji. Poniższy przykład używa domyślnego portu IDA; w przypadku Ghidra użyj portu wyświetlonego przez jej skrypt.<sup>[[21]](#references)[[22]](#references)[[23]](#references)</sup>

```python
import socket

with socket.create_connection(("127.0.0.1", 5073)) as sock:
    sock.sendall(b"IMPORTXREF memcpy\n")
    print(sock.makefile("r", encoding="utf-8").readline())
```

Ten sam kanał może **modyfikować bazę analityczną**: polecenia `RENAME_FUNC`, `RETYPE`, `SETCONV`, `DEFSTRUCT`/`SETFIELD`, `MAKEFUNC` i `PATCH` zmieniają nazwy, typy, definicje struktur, granice funkcji lub zapisane bajty. `PATCH` modyfikuje bazę danych; **nie** stanowi dowodu na modyfikację działającego procesu. Żaden z listenerów nie dokumentuje uwierzytelniania. IDA nasłuchuje wyłącznie na interfejsie lokalnym, ale Ghidra może być osiągalna przez interfejsy sieciowe; podczas korzystania z niej ogranicz dostęp do jej listenera. Polecenie `QUIT` zatrzymuje oba listenery, a IDA udostępnia również `ida_bridge_stop()`.<sup>[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

## <span class="translation-source-anchor" id="arm--mips"></span>ARM i MIPS


{{#ref}}
https://github.com/nongiach/arm_now
{{#endref}}

## <span class="translation-source-anchor" id="shellcodes"></span>Shellcode’y

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-blobrunner"></span>Debugowanie shellcode’u za pomocą blobrunner

[**BlobRunner**](https://github.com/OALabs/BlobRunner) alokuje **shellcode**, wyświetla jego **adres w pamięci** i wstrzymuje wykonywanie.\
Dołącz debugger, taki jak IDA lub x64dbg, ustaw punkt przerwania pod wyświetlonym adresem i wznów wykonywanie, aby debugować shellcode.

Na stronie wydań w serwisie GitHub znajdują się archiwa ZIP ze skompilowanymi wersjami: [https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5](https://github.com/OALabs/BlobRunner/releases/tag/v0.0.5)\
Nieco zmodyfikowaną wersję Blobrunnera znajdziesz pod poniższym linkiem. Aby go skompilować, po prostu **utwórz projekt C/C++ w Visual Studio Code, skopiuj i wklej kod, a następnie go zbuduj**.


{{#ref}}
blobrunner.md
{{#endref}}

### <span class="translation-source-anchor" id="debugging-a-shellcode-with-jmp2it"></span>Debugowanie shellcode’u za pomocą jmp2it

[**jmp2it**](https://github.com/adamkramer/jmp2it/releases/tag/v1.4) działa podobnie do BlobRunnera. Alokuje shellcode i wchodzi w nieskończoną pętlę. Dołącz debugger, wznów wykonywanie na **2–5 sekund**, wstrzymaj je wewnątrz tej pętli i przejdź do następnego wywołania, które przekazuje sterowanie do zaalokowanego shellcode’u.

![Debugger wstrzymany w nieskończonej pętli jmp2it, tuż przed wywołaniem zaalokowanego shellcode’u](<../../images/image (509).png>)

Skompilowaną wersję [jmp2it możesz pobrać ze strony wydań](https://github.com/adamkramer/jmp2it/releases/).

### <span class="translation-source-anchor" id="debugging-shellcode-using-cutter"></span>Debugowanie shellcode’u za pomocą Cuttera

[**Cutter**](https://github.com/rizinorg/cutter/releases/tag/v1.12.0) to graficzny interfejs radare. Za pomocą Cuttera możesz emulować shellcode i analizować go dynamicznie.

Pamiętaj, że Cutter umożliwia wybranie opcji „Open File” lub „Open Shellcode”. W moim przypadku po otwarciu shellcode’u jako pliku został on poprawnie zdekompilowany, ale po otwarciu go jako shellcode’u — nie:

![Cutter wyświetlający różne wyniki analizy tych samych bajtów otwartych jako plik lub shellcode](<../../images/image (562).png>)

Aby rozpocząć emulację w wybranym miejscu, ustaw tam punkt przerwania; wygląda na to, że Cutter automatycznie rozpocznie emulację od tego miejsca:

![Ustawianie punktu przerwania przy wybranym punkcie wejścia shellcode’u przed rozpoczęciem emulacji w Cutterze](<../../images/image (589).png>)

![Emulator Cuttera wstrzymany w wybranym punkcie przerwania shellcode’u](<../../images/image (387).png>)

Na przykład stos możesz zobaczyć w zrzucie szesnastkowym:

![Podgląd stosu emulowanego shellcode’u w zrzucie szesnastkowym Cuttera](<../../images/image (186).png>)

### <span class="translation-source-anchor" id="deobfuscating-shellcode-and-getting-executed-functions"></span>Deobfuskacja shellcode’u i identyfikowanie wywoływanych funkcji

Warto wypróbować [**scdbg**](http://sandsprite.com/blogs/index.php?uid=7&pid=152).\
Pokaże między innymi, **jakich funkcji** używa shellcode oraz czy **dekoduje** się w pamięci.

```bash
scdbg.exe -f shellcode # Get info
scdbg.exe -f shellcode -r #show analysis report at end of run
scdbg.exe -f shellcode -i -r #enable interactive hooks (file and network) and show analysis report at end of run
scdbg.exe -f shellcode -d #Dump decoded shellcode
scdbg.exe -f shellcode /findsc #Find offset where starts
scdbg.exe -f shellcode /foff 0x0000004D #Start the executing in that offset
```

scDbg oferuje również graficzny program uruchamiający, w którym można wybrać żądane opcje i wykonać shellcode

![Graficzny program uruchamiający scDbg do wybierania opcji emulacji i śledzenia shellcode](<../../images/image (258).png>)

Opcja **Create Dump** zapisze końcowy shellcode, jeśli jego zawartość zostanie zmieniona dynamicznie w pamięci (przydatne do pobrania zdekodowanego shellcode). Opcja **start offset** może się przydać do uruchomienia shellcode od określonego przesunięcia. Opcja **Debug Shell** przydaje się do debugowania shellcode'a za pomocą terminala scDbg (choć moim zdaniem lepiej sprawdzą się dowolne z wcześniej omówionych opcji, ponieważ można wtedy użyć Ida lub x64dbg).

### <span class="translation-source-anchor" id="disassembling-using-cyberchef"></span>Dezasemblacja za pomocą CyberChef

Prześlij plik shellcode jako dane wejściowe i użyj następującego przepisu, aby go zdekompilować: [https://gchq.github.io/CyberChef/#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)](<https://gchq.github.io/CyberChef/index.html#recipe=To_Hex('Space',0)Disassemble_x86('32','Full%20x86%20architecture',16,0,true,true)>)

## <span class="translation-source-anchor" id="mba-obfuscation-deobfuscation"></span>Usuwanie obfuskacji MBA

Obfuskacja **Mixed Boolean-Arithmetic (MBA)** ukrywa proste wyrażenia, takie jak `x + y`, za formułami łączącymi operacje arytmetyczne (`+`, `-`, `*`) i bitowe (`&`, `|`, `^`, `~`, przesunięcia). Ważne jest to, że te tożsamości są zwykle poprawne tylko w ramach **arytmetyki modularnej o stałej szerokości**, dlatego znaczenie mają przeniesienia i przepełnienia:

```c
(x ^ y) + 2 * (x & y) == x + y
```

Upraszczając tego rodzaju wyrażenie za pomocą ogólnych narzędzi algebry, można łatwo uzyskać błędny wynik, ponieważ pominięto semantykę szerokości bitowej.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="practical-workflow"></span>Praktyczny przebieg pracy

1. **Zachowaj oryginalną szerokość bitową** z podniesionego kodu/IR/wyniku dekompilatora (`8/16/32/64` bitów).
2. **Sklasyfikuj wyrażenie** przed próbą jego uproszczenia:
   - **Liniowe**: ważone sumy atomów bitowych
   - **Semiliniowe**: wyrażenie liniowe z maskami stałych, takimi jak `x & 0xFF`
   - **Wielomianowe**: występują iloczyny
   - **Mieszane**: iloczyny i logika bitowa są przeplatane, często z powtarzającymi się podwyrażeniami
3. **Zweryfikuj każdą proponowaną transformację** za pomocą testów losowych lub dowodu SMT. Jeśli nie da się udowodnić równoważności, zachowaj oryginalne wyrażenie zamiast zgadywać.

### <span class="translation-source-anchor" id="bypass-flattened-control-flow-with-a-narrow-execution-slice"></span>Omiń spłaszczony przepływ sterowania za pomocą wąskiego wycinka wykonania

Odtworzenie pełnego grafu przepływu sterowania często nie jest konieczne. W przypadku spłaszczania przepływu sterowania, nieprzezroczystych predykatów, rozbudowanych dyspozytorów lub kodu intensywnie wykorzystującego MBA podążaj za odwołaniami od zaszyfrowanych bloków danych i buforów wyjściowych do najmniejszej procedury, która je przekształca. Następnie odtwórz tylko ten wycinek przepływu danych lub wykonaj go niezależnie; dyspozytor nie jest częścią wymaganego rozwiązania, jeśli odpowiedni stan można zainicjować bezpośrednio.<sup>[[7]](#references)</sup>

Praktyczny przepływ pracy wygląda następująco:<sup>[[7]](#references)</sup>

1. zinwentaryzuj sekcje kodu wykonywalnego i danych, relokacje oraz odwołania krzyżowe. Zrzuć potencjalne tablice z `.rodata`, zachowując kolejność bajtów i szerokość elementów.
2. Zidentyfikuj ostatnią procedurę zapisującą tekst jawny lub bufor wyjściowy. Zapisz jej dane wejściowe, odwołania do tablic, wywołania importowane i wymagany stan globalny.
3. Przenieś do modelu w Pythonie o stałej szerokości tylko te operacje. Jeśli ten fragment nadal zależy od zbyt wielu elementów stanu, wywołaj procedurę za pomocą Unicorn, QEMU lub debugera i przechwytuj nieistotne importy zamiast emulować cały program.
4. Sprawdź, czy ekstraktor rzeczywiście wyprowadza wynik z dostarczonego pliku binarnego: usuń ciche mechanizmy awaryjne, wyszukaj w nim osadzone odpowiedzi i uruchom go na nieznanych kompilacjach ze zmienionymi ciągami znaków, kluczami, identyfikatorami, układami i ziarnami obfuskacji.

Przydatne polecenia na początek:<sup>[[7]](#references)</sup>

```bash
readelf -SW target
objdump -s -j .rodata target > rodata.txt
objdump -d target | rg 'adrp|add|ldr|str'
```

#### <span class="translation-source-anchor" id="detect-mba-expressions-that-are-disguised-constants"></span>Wykrywaj wyrażenia MBA będące zamaskowanymi stałymi

Wyrażenie bajtowe, które pozornie zależy od danych wejściowych, może całkowicie eliminować ich wpływ. Po wyodrębnieniu tablic oblicz wyrażenie dla całej 8-bitowej dziedziny; jednoelementowy zbiór wyników dowodzi, że ten bajt jest stały, bez konieczności odzyskiwania otaczającej maszyny stanów.<sup>[[7]](#references)</sup>

```python
def mba(a, b, c, d, e, x):
    return ((((a | (~x & 0xff)) & c) +
             ((x | b) & d)) ^ e) & 0xff

decoded = bytearray()
for row in zip(A, B, C, D, E):
    outputs = {mba(*row, x) for x in range(256)}
    if len(outputs) != 1:
        raise ValueError("expression depends on x")
    decoded.append(outputs.pop())
print(decoded)
```

Zachowaj końcową maskę, ponieważ pierwotne dodawanie zawija się przy szerokości bajtu. Dla szerszej dziedziny zapytaj solver SMT, czy `f(x1) != f(x2)` jest spełnialne dla dwóch symbolicznych danych wejściowych o tej samej szerokości: `unsat` dowodzi niezmienności, a `sat` dostarcza kontrprzykład i oznacza, że nie można pominąć danych wejściowych.<sup>[[7]](#references)</sup>

#### <span class="translation-source-anchor" id="recognize-environment-bound-decoding"></span>Rozpoznawaj dekodowanie zależne od środowiska

Kontrole antyanalityczne nie muszą powodować skoku ani awarii. Dekoder może włączyć wynik odczytu czujnika do bitu klucza, stałej predykatu nieprzezroczystego lub stanu spłaszczonego dyspozytora, działać dalej normalnie i wygenerować wiarygodny, lecz fałszywy tekst jawny w emulatorze. Dlatego samo poprawianie widocznych ścieżek błędu nie wystarczy; prześledź zależności danych od sond środowiskowych do stanu dekodera, porównaj ten sam fragment na autentycznym urządzeniu i emulatorze, a także sprawdź, jak wymuszenie każdego wyniku odczytu czujnika zmienia końcowy bufor.<sup>[[7]](#references)</sup>

### CoBRA

[**CoBRA**](https://github.com/trailofbits/CoBRA) to praktyczne narzędzie upraszczające MBA na potrzeby analizy złośliwego oprogramowania i inżynierii wstecznej chronionych plików binarnych. Klasyfikuje wyrażenie i kieruje je do wyspecjalizowanych potoków przetwarzania, zamiast stosować do wszystkiego jeden uniwersalny przebieg przekształceń.<sup>[[2]](#references)</sup>

Szybki sposób użycia:

```bash
# Recover arithmetic from a logic-heavy MBA
cobra-cli --mba "(x&y)+(x|y)"
# x + y

# Preserve fixed-width wraparound semantics
cobra-cli --mba "(x&0xFF)+(x&0xFF00)" --bitwidth 16
# x

# Ask CoBRA to prove the rewrite with Z3
cobra-cli --mba "(a^b)+(a&b)+(a&b)" --verify
```

Przydatne przypadki:

- **Liniowe MBA**: CoBRA oblicza wyrażenie dla wartości logicznych, wyprowadza sygnaturę i równolegle stosuje kilka metod odzyskiwania, takich jak dopasowywanie wzorców, konwersja do postaci ANF i interpolacja współczynników.
- **Semiliniowe MBA**: atomy z maskami stałymi są odtwarzane metodą rekonstrukcji z podziałem na fragmenty bitowe, dzięki czemu maskowane obszary pozostają poprawne.
- **Wielomianowe/mieszane MBA**: iloczyny są rozkładane na rdzenie, a powtarzane podwyrażenia można wyodrębnić do zmiennych tymczasowych przed uproszczeniem relacji zewnętrznej.

Przykład mieszanej tożsamości, którą często warto spróbować odzyskać:

```c
(x & y) * (x | y) + (x & ~y) * (~x & y)
```

Można to uprościć do:

```c
x * y
```

### <span class="translation-source-anchor" id="reversing-notes"></span>Uwagi dotyczące inżynierii wstecznej

- Uruchamiaj CoBRA na **wyrażeniach podniesionych do IR** lub wyniku dekompilacji, gdy wyodrębnisz już dokładne obliczenie.
- Użyj jawnie `--bitwidth`, gdy wyrażenie pochodzi z arytmetyki maskowanej lub rejestrów o małej szerokości.
- Jeśli potrzebujesz mocniejszego kroku dowodowego, zajrzyj do lokalnych notatek o Z3:


{{#ref}}
satisfiability-modulo-theories-smt-z3.md
{{#endref}}

- CoBRA jest również dostępna jako **wtyczka LLVM pass** (`libCobraPass.so`), przydatna, gdy chcesz znormalizować IR LLVM zawierające dużo MBA przed późniejszymi przebiegami analizy.
- Nieobsługiwane reszty mieszanych dziedzin wrażliwe na przeniesienie należy traktować jako sygnał, by zachować oryginalne wyrażenie i ręcznie przeanalizować ścieżkę przeniesienia.

## <span class="translation-source-anchor" id="recovering-xor-state-control-flow-flattening"></span>Odtwarzanie spłaszczania przepływu sterowania ze stanem XOR

Spłaszczacz w stylu OLLVM może przechowywać stan bieżącego bloku podstawowego w dwóch 64-bitowych rejestrach i odtwarzać go za pomocą XOR w dyspozytorze. Każdy oryginalny blok zapisuje parę reprezentującą następny stan i skacze z powrotem do dyspozytora. Blok warunkowy może używać `CMOVcc`, aby zastąpić jedną połowę pary zgodnie z flagami procesora, więc śledzenie wyłącznie widocznych instrukcji skoku nie uwzględnia obu następców. W przeciwieństwie do dyspozytora ze skokiem pośrednim, ta postać może używać bezpośrednich krawędzi powrotnych w całym kodzie.<sup>[[19]](#references)[[20]](#references)</sup>

Aby odtworzyć graf, zidentyfikuj drzewo porównań dyspozytora i dwa rejestry stanu, przypisz każdy porównywany stan XOR do bloku docelowego, a następnie prześledź zapisy do pary rejestrów docierające do każdego oryginalnego bloku. W przypadku zapisów warunkowych uwzględnij instrukcję ustawiającą flagi oraz oba wyniki `CMOVcc`. Zastąp wyjście każdego bloku do dyspozytora ustalonym bezpośrednim następnikiem lub skokiem warunkowym; dyspozytor stanie się wtedy nieosiągalny bez modyfikowania pliku binarnego. To podejście obejmujące cały CFG; jeśli liczy się tylko jeden dekoder, szybszy może być opisany wyżej [proces wąskiego wycinka wykonania](#bypass-flattened-control-flow-with-a-narrow-execution-slice).<sup>[[19]](#references)[[20]](#references)</sup>

[DispatchThis](https://github.com/YungBinary/DispatchThis) automatyzuje tę metodę w Binary Ninja. Skopiuj `plugins/DispatchThis` do katalogu wtyczek użytkownika Binary Ninja i uruchom program ponownie. W przypadku funkcji, której dotyczy problem, otwórz **Function Settings** i wybierz `OLLVM_XOR_64`; jeśli analiza się nie rozpocznie, użyj **Analysis → Reanalyze All Functions**. Ten tryb przepisuje krawędzie przepływu sterowania MLIL, a nie bajty pliku, i nie wymaga Z3 ani rozpoznawania skoków pośrednich. Przetestowano go w Binary Ninja 5.3.9757+; nie usuwa martwych zapisów stanu w poszczególnych blokach, więc nie myl ich z nadal aktywnymi przejściami.<sup>[[19]](#references)</sup>

## [Movfuscator](https://github.com/xoreaxeaxeax/movfuscator)

Ten obfuskator zastępuje operacje programu sekwencjami instrukcji opartymi na `mov` i wykorzystuje obsługę sygnałów/wyjątków do zmiany przepływu sterowania. Szczegóły:

- [https://www.youtube.com/watch?v=2VF_wPkiBJY](https://www.youtube.com/watch?v=2VF_wPkiBJY)
- [https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf](https://github.com/xoreaxeaxeax/movfuscator/blob/master/slides/domas_2015_the_movfuscator.pdf)

W przypadku obsługiwanych plików binarnych narzędzie [demovfuscator](https://github.com/kirschju/demovfuscator) może usunąć obfuskację. Ma kilka zależności.

```
apt-get install libcapstone-dev
apt-get install libz3-dev
```

Oraz [zainstaluj keystone](https://github.com/keystone-engine/keystone/blob/master/docs/COMPILE-NIX.md) (`apt-get install cmake; mkdir build; cd build; ../make-share.sh; make install`)

Jeśli bierzesz udział w **CTF-ie, to obejście pomagające znaleźć flagę** może być bardzo przydatne: [https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html](https://dustri.org/b/defeating-the-recons-movfuscator-crackme.html)

## Rust

Aby znaleźć **punkt wejścia** , wyszukaj funkcje według `::main`, jak na przykładzie:

![Znajdowanie punktu wejścia programu Rust w Ghidrze przez wyszukiwanie nazw funkcji zawierających podwójny dwukropek i main](<../../images/image (1080).png>)

W tym przypadku plik binarny nosił nazwę authenticator, więc dość oczywiste jest, że to właśnie ta funkcja main jest interesująca.\
Znając **nazwę** wywoływanych **funkcji** , wyszukaj je w **Internecie** , aby dowiedzieć się więcej o ich **danych wejściowych** i **wynikach**.

### <span class="translation-source-anchor" id="recovering-rust-strings-from-elf-firmware"></span>Odzyskiwanie napisów Rust z firmware’u ELF

W plikach binarnych **ELF skompilowanych w Rust** wiele napisów statycznych nie jest wskazywanych przez wskaźniki zakończone znakiem NUL, jak w języku C. Częsty układ danych generowany przez `rustc` to **krotka wskaźnik/długość** w sekcji **`.data.rel.ro`** , wskazująca na właściwy blok danych tekstowych przechowywany w sekcji **`.rodata`**:

```text
[8-byte little-endian pointer][8-byte little-endian length]
```

Oznacza to, że `strings` lub domyślna analiza Ghidry mogą łączyć sąsiadujące napisy albo całkowicie pomijać odwołania.<sup>[[3]](#references)</sup>

Szybki przebieg pracy:

```bash
readelf -S <bin>
objdump -h <bin>
```

1. Pobierz adres wirtualny i rozmiar sekcji **`.rodata`**.
2. Przejdź przez sekcję **`.data.rel.ro`** , odczytując po jednym słowie.
3. Potraktuj każdą wartość mieszczącą się w zakresie adresów `.rodata` jako potencjalny wskaźnik na napis.
4. Potraktuj następne słowo jako potencjalną długość.
5. Zastosuj filtry kontrolne (na przykład pozostaw długości od **4** do **100** bajtów).
6. Odczytaj dokładnie `length` bajtów z sekcji `.rodata`, zamiast skanować dane aż do `0x00`.

Minimalna logika ekstraktora:

```python
for off in range(0, len(data_rel_ro), 8):
    ptr = u64(data_rel_ro[off:off+8])
    length = u64(data_rel_ro[off+8:off+16])
    if rodata_start <= ptr < rodata_end and 4 <= length <= 100:
        start = ptr - rodata_start
        print(rodata[start:start+length])
```

Jest to szczególnie przydatne przy analizie wstecznej firmware’u, ponieważ odzyskane napisy Rust często ujawniają **trasy HTTP, nazwy RPC, komunikaty dziennika, asercje, nazwy plików, klucze konfiguracji, procedury obsługi poleceń oraz logikę związaną z uwierzytelnianiem**.

Jeśli Ghidra nie wykrywa tych napisów, uruchom własny skrypt lub wtyczkę, która stosuje tę samą heurystykę i tworzy dane typu string pod wskazanymi przesunięciami w sekcji `.rodata`. Opublikowane przez Pen Test Partners narzędzia `rust-strings` i `RustStrings.py` stanowią dobre źródła informacji przy dostosowywaniu tego pomysłu do innych **rozmiarów słowa, kolejności bajtów i układów sekcji**.<sup>[[4]](#references)</sup><sup>[[5]](#references)</sup>

## **Delphi**

W przypadku plików binarnych skompilowanych w Delphi możesz użyć [https://github.com/crypto2011/IDR](https://github.com/crypto2011/IDR)

Jeśli musisz przeprowadzić analizę wsteczną pliku binarnego Delphi, sugeruję użyć wtyczki do IDA [https://github.com/Coldzer0/IDA-For-Delphi](https://github.com/Coldzer0/IDA-For-Delphi)

Naciśnij **Alt+F7** w IDA, aby załadować wtyczkę Python, a następnie wybierz plik wtyczki.

Ta wtyczka uruchomi plik binarny i dynamicznie rozpozna nazwy funkcji na początku debugowania. Po rozpoczęciu debugowania ponownie naciśnij przycisk Start (zielony lub F9), a punkt przerwania zostanie osiągnięty na początku właściwego kodu.

Jeśli naciśniesz przycisk w aplikacji graficznej, debugger może zatrzymać się w funkcji wywoływanej przez ten przycisk.

## Golang

W przypadku zwykłych plików binarnych Go [IDAGolangHelper](https://github.com/sibears/IDAGolangHelper) może odzyskać struktury środowiska uruchomieniowego i ulepszyć nazwy funkcji w IDA. Załaduj jego wtyczkę w języku Python, naciskając **Alt+F7**.

Jeśli musisz poddać inżynierii wstecznej plik binarny Golang, polecam użyć wtyczki IDA [https://github.com/sibears/IDAGolangHelper](https://github.com/sibears/IDAGolangHelper)

Naciśnij **Alt+F7** w IDA, aby załadować wtyczkę w języku Python, a następnie wybierz plik wtyczki.

Spowoduje to odzyskanie nazw funkcji.

### <span class="translation-source-anchor" id="recover-metadata-without-the-symbol-table"></span>Odzyskiwanie metadanych bez tablicy symboli

Nawet pozbawiony symboli plik wykonywalny Go nadal potrzebuje metadanych środowiska uruchomieniowego, aby mapować liczniki programu na funkcje. [GoReSym](https://github.com/mandiant/GoReSym) lokalizuje i analizuje struktury takie jak `pclntab` i `moduledata`, wykorzystując kod wywodzący się ze środowiska uruchomieniowego Go. Pozwala to odzyskać granice funkcji, nazwy, ścieżki źródłowe, typy i szczegóły kompilacji bez polegania na konwencjonalnej tablicy symboli.<sup>[[9]](#references)[[13]](#references)</sup>

```bash
GoReSym.exe -t -d -p /path/to/sample.exe > goresym.json
```

Obfuskator może pozostawić te struktury w stanie używalnym, zastępując jednocześnie odzyskane nazwy. Na przykład Garble haszuje identyfikatory i ścieżki pakietów oraz usuwa informacje o kompilacji, modułach i debugowaniu.<sup>[[12]](#references)</sup> Token obfuskowanego pakietu musi pozostać taki sam we wszystkich funkcjach tego pakietu. Pogrupuj funkcje według powtarzającego się tokenu, wywnioskuj nazwę jednego pakietu na podstawie jego funkcji wywoływanych, ciągów znaków i interfejsów API, a następnie przypisz tę etykietę pakietu całej grupie.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recover-garble-names-with-goresolver"></span>Odzyskiwanie nazw Garble za pomocą GoResolver

[GoResolver](https://github.com/volexity/GoResolver) łączy wyodrębnianie symboli środowiska uruchomieniowego z generowaniem czystych plików referencyjnych i dopasowywaniem grafów przepływu sterowania (CFG). Zastosuj następującą sekwencję:<sup>[[10]](#references)[[13]](#references)</sup>

1. **Ustal wersję kompilatora.** Najpierw sprawdź `BuildInfo` i osadzone ciągi wersji. Jeśli obfuskator je usunął, porównaj fragmenty dołączonego środowiska uruchomieniowego Go z wersjonowanymi środowiskami referencyjnymi. W testach Volexity około `2%` środowiska uruchomieniowego wystarczyło do rozróżnienia głównych wersji Go. Traktuj to jako optymalizację opartą na doświadczeniu, a nie uniwersalny próg.<sup>[[13]](#references)</sup>
2. **Przygotuj pliki referencyjne do dopasowania.** Wygeneruj czyste pliki binarne dla ustalonej wersji Go, architektury docelowej i prawdopodobnych bibliotek. Zgodność łańcucha narzędzi ogranicza różnice w grafach przepływu sterowania generowanych przez kompilator.<sup>[[10]](#references)[[13]](#references)</sup>
3. **Porównaj funkcje.** GoGrapher dopasowuje grafy przepływu sterowania funkcji i generuje znormalizowane wyniki od `0.0` do `1.0`. Dopasowywanie podstawowych bloków opiera się na ważonym porównaniu podobnych instrukcji. Dopasowania o wysokim poziomie pewności przyporządkowują losowo nazwane funkcje do czystej implementacji. Słabsze dopasowania nadal mogą wskazać pakiet lub moduł.<sup>[[8]](#references)[[11]](#references)[[13]](#references)</sup>
4. **Zweryfikuj i zaimportuj.** Potwierdź proponowane nazwy na podstawie relacji wywołań, stałych, ciągów znaków i efektów ubocznych, a następnie zaimportuj raport JSON za pomocą wtyczki GoResolver dla IDA lub Ghidry.<sup>[[10]](#references)[[13]](#references)</sup>

Zainstaluj łańcuch narzędzi i uruchom połączony ekstraktor oraz dopasowywanie grafów:<sup>[[10]](#references)</sup>

```bash
python3 -m venv goresolver-env
source goresolver-env/bin/activate
pip install goresolver

# Automatic Go-version detection and reference selection
goresolver resolve -o report.json /path/to/sample.exe

# Override the version/libraries and confidence threshold when known
goresolver resolve -v go1.23.4 -l os/exec net/http \
  -t 0.9 -o report.json /path/to/sample.exe
```

Domyślny próg istotnego dopasowania wynosi `0.9`. Przełączniki `--extract` i `--graph` pozwalają uruchomić osobno każdy z etapów, natomiast domyślnie wykonywane są oba, ponieważ odzyskane metadane środowiska uruchomieniowego i dane CFG wzajemnie się uzupełniają.<sup>[[10]](#references)</sup> Oceny CFG są heurystyczne: inlining, flagi kompilacji, architektura i różnice między wersjami bibliotek mogą zmieniać kształt grafu, dlatego nierozpoznane funkcje należy zachować zamiast przypisywać im nazwy przy niskim poziomie pewności.<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-the-go-string-table"></span>Odzyskiwanie tabeli ciągów znaków Go

Pliki binarne Go umieszczają bajty ciągów znaków ze wszystkich dołączonych pakietów w jednej ciągłej tabeli. Wpisy nie są zakończone znakiem NUL, a struktury środowiska uruchomieniowego nie udostępniają podstawy ani rozmiaru tabeli. Kompilator porządkuje jednak wpisy najpierw według długości, a następnie alfabetycznie — niezależnie od systemu operacyjnego i architektury. Po znalezieniu jednego wpisu analityk może więc przejrzeć sąsiednie wpisy i wykorzystać odwołania do danych, aby powiązać ciągi znaków z kodem.<sup>[[15]](#references)</sup>

[GoStringExtractor](https://github.com/volexity/GoStringExtractor) automatyzuje ten proces w IDA Pro i Ghidrze. Najpierw poczekaj na zakończenie automatycznej analizy, ponieważ wtyczka korzysta z odwołań do segmentu danych. Domyślnym ciągiem kotwiczącym jest ciąg środowiska uruchomieniowego `entersyscall`. Następnie narzędzie może skanować w obu kierunkach, zdefiniować odzyskane ciągi w bazie danych i wyeksportować mapowanie ciągów na odwołujące się do nich funkcje w formacie JSON.<sup>[[14]](#references)</sup>

Filtruj raport według pakietu funkcji odwołującej się do ciągu, aby oddzielić kod aplikacji lub złośliwego oprogramowania od szumu pochodzącego z dołączonych bibliotek. Ta technika nie pozwala odzyskać literałów zniszczonych przez zaciemnianie, takie jak transformacja `-literals` narzędzia Garble. Może jednak uporządkować ciągi środowiska uruchomieniowego, które nie zostały zaciemnione.<sup>[[14]](#references)[[15]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-go-runtime-types"></span>Odzyskiwanie typów środowiska uruchomieniowego Go

Go osadza informacje o typach środowiska uruchomieniowego, wykorzystywane między innymi przez funkcje takie jak odśmiecanie pamięci. Gdy informacje o kompilacji zostaną usunięte lub dezasembler nie przeanalizuje tych metadanych, instrukcje mogą wyglądać tak, jakby ładowały dowolne adresy danych, a docelowy obszar pozostaje nieotagowany. Odzyskanie metadanych zamienia te adresy w czytelne odwołania do typów i ułatwia zrozumienie możliwości pakietów.<sup>[[15]](#references)</sup>

[GoResolver](https://github.com/volexity/GoResolver) może wyodrębniać symbole i analizować typy środowiska uruchomieniowego, tworząc raport JSON. Aktualny interfejs wiersza poleceń korzysta z podpolecenia `resolve`:<sup>[[10]](#references)</sup>

```bash
pip install goresolver
goresolver resolve -x -y -o report.json sample_bin.exe
```

Opcja `-y`/`--types` włącza analizę typów. Zaimportuj raport za pomocą wtyczki GoResolver do IDA Pro lub Ghidry, aby zdefiniować odzyskane typy i zastosować ich odwołania w bazie danych analizy. W formacie raportu wprowadzonym wraz z tą funkcją pominięcie opcji `-y` powoduje, że pola adresu RTTI i odzyskanych typów mają wartość null.<sup>[[10]](#references)[[15]](#references)</sup>

GoResolver obsługuje próbki PE, ELF i Mach-O dla architektur x86, AMD64, ARM i ARM64, dzięki czemu ten sam proces można zastosować do plików binarnych Go z systemów Windows, Linux i macOS.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="compiled-python"></span>Skompilowany Python

Na tej stronie można znaleźć informacje o tym, jak uzyskać kod Pythona ze skompilowanego pliku binarnego ELF/EXE:


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/.pyc.md
{{#endref}}

## <span class="translation-source-anchor" id="gba---game-boy-advance"></span>GBA — Game Boy Advance

Jeśli zdobędziesz **plik binarny** gry na GBA, możesz użyć różnych narzędzi, aby ją **emulować** i **debugować** :

- [**no$gba**](https://problemkaputt.de/gba.htm) (_Pobierz wersję debugującą_) — zawiera debugger z interfejsem
- [**mgba** ](https://mgba.io)— zawiera debugger CLI
- [**gba-ghidra-loader**](https://github.com/pudii/gba-ghidra-loader) — wtyczka do Ghidry
- [**GhidraGBA**](https://github.com/SiD3W4y/GhidraGBA) — wtyczka do Ghidry

W [**no$gba**](https://problemkaputt.de/gba.htm), w _**Options --> Emulation Setup --> Controls**_ , możesz sprawdzić, jak naciskać **przyciski** Game Boy Advance

![Konfiguracja sterowania w no$gba pokazująca mapowanie przycisków Game Boy Advance](<../../images/image (581).png>)

Po naciśnięciu każdy **klawisz ma wartość** , która go identyfikuje:

```
A = 1
B = 2
SELECT = 4
START = 8
RIGHT = 16
LEFT = 32
UP = 64
DOWN = 128
R = 256
L = 256
```

W tego rodzaju programie interesujące jest więc **to, jak program obsługuje dane wejściowe użytkownika**. Pod adresem **0x4000130** znajdziesz powszechnie spotykaną funkcję: **KEYINPUT**.

![Widok Ghidry pliku binarnego GBA z odwołaniem do KEYINPUT pod adresem 0x4000130](<../../images/image (447).png>)

Na poprzednim obrazie widać, że funkcja jest wywoływana z **FUN_080015a8** (adresy: _0x080015fa_ i _0x080017ac_).

W tej funkcji, po kilku operacjach inicjalizacyjnych (bez znaczenia):

```c
void FUN_080015a8(void)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  ushort uVar4;
  int iVar5;
  ushort *puVar6;
  undefined *local_2c;

  DISPCNT = 0x1140;
  FUN_08000a74();
  FUN_08000ce4(1);
  DISPCNT = 0x404;
  FUN_08000dd0(&DAT_02009584,0x6000000,&DAT_030000dc);
  FUN_08000354(&DAT_030000dc,0x3c);
  uVar4 = DAT_030004d8;
```

Znaleziono ten kod:

```c
  do {
    DAT_030004da = uVar4; //This is the last key pressed
    DAT_030004d8 = KEYINPUT | 0xfc00;
    puVar6 = &DAT_0200b03c;
    uVar4 = DAT_030004d8;
    do {
      uVar2 = DAT_030004dc;
      uVar1 = *puVar6;
      if ((uVar1 & DAT_030004da & ~uVar4) != 0) {
```

Ostatni warunek if sprawdza, czy **`uVar4`** znajduje się w **poprzednim zestawie klawiszy** i nie jest bieżącym klawiszem; oznacza to również puszczenie przycisku (bieżący klawisz jest przechowywany w **`uVar1`**).

```c
        if (uVar1 == 4) {
          DAT_030000d4 = 0;
          uVar3 = FUN_08001c24(DAT_030004dc);
          FUN_08001868(uVar2,0,uVar3);
          DAT_05000000 = 0x1483;
          FUN_08001844(&DAT_0200ba18);
          FUN_08001844(&DAT_0200ba20,&DAT_0200ba40);
          DAT_030000d8 = 0;
          uVar4 = DAT_030004d8;
        }
        else {
          if (uVar1 == 8) {
            if (DAT_030000d8 == 0xf3) {
              DISPCNT = 0x404;
              FUN_08000dd0(&DAT_02008aac,0x6000000,&DAT_030000dc);
              FUN_08000354(&DAT_030000dc,0x3c);
              uVar4 = DAT_030004d8;
            }
          }
          else {
            if (DAT_030000d4 < 8) {
              DAT_030000d4 = DAT_030000d4 + 1;
              FUN_08000864();
              if (uVar1 == 0x10) {
                DAT_030000d8 = DAT_030000d8 + 0x3a;
```

W poprzednim kodzie widać, że porównujemy **uVar1** (miejsce, w którym znajduje się **wartość naciśniętego przycisku** ) z kilkoma wartościami:

- Najpierw jest porównywana z **wartością 4** (przycisk **SELECT** ): w tym wyzwaniu ten przycisk czyści ekran.
- Następnie wartość jest porównywana z **8** (przycisk **START** ); w tym wyzwaniu ta ścieżka sprawdza, czy wprowadzony kod jest prawidłowy.
  - W tym przypadku zmienna **`DAT_030000d8`** jest porównywana z 0xf3 i jeśli wartość jest taka sama, wykonywany jest określony kod.
- W każdym innym przypadku sprawdzany i zwiększany jest licznik (`DAT_030000d4`).\
 Jeśli licznik jest mniejszy niż 8, wartości naciśniętych klawiszy są sumowane w `DAT_030000d8`.

W tym wyzwaniu, znając wartości przycisków, należało więc **nacisnąć kombinację krótszą niż 8 przycisków, której suma wynosi 0xf3.**

**Źródło do tego samouczka:** [zarchiwizowany opis rozwiązania wyzwania Nostalgia](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/).<sup>[[6]](#references)</sup>

## Game Boy


{{#ref}}
https://www.youtube.com/watch?v=VVbRe7wr3G4
{{#endref}}

## <span class="translation-source-anchor" id="courses"></span>Kursy

- [https://github.com/0xZ0F/Z0FCourse_ReverseEngineering](https://github.com/0xZ0F/Z0FCourse_ReverseEngineering)
- [https://github.com/malrev/ABD](https://github.com/malrev/ABD) (Odszyfrowywanie binarne)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Upraszczanie obfuskacji MBA za pomocą CoBRA](https://blog.trailofbits.com/2026/04/03/simplifying-mba-obfuscation-with-cobra/)
- [2] [Repozytorium CoBRA Trail of Bits](https://github.com/trailofbits/CoBRA)
- [3] [Dekodowanie ciągów Rust — Pen Test Partners](https://www.pentestpartners.com/security-blog/decoding-rust-strings/)
- [4] [pentestpartners/reverse-engineering — ciągi Rust](https://github.com/pentestpartners/reverse-engineering/blob/main/rust-strings)
- [5] [pentestpartners/reverse-engineering — RustStrings.py](https://github.com/pentestpartners/reverse-engineering/blob/main/RustStrings.py)
- [6] [Nostalgia — samouczek inżynierii wstecznej GBA (archiwum)](https://web.archive.org/web/20220328215728/https://exp.codes/Nostalgia/)
- [7] [Jak pokonać inżynierię wsteczną wspomaganą przez AI — a przynajmniej spróbować](http://blog.quarkslab.com/defeating-ai-assisted-reverse-engineering-or-at-least-trying-to.html)
- [8] [Podejście do porównywania grafów przepływu sterowania na podstawie dopasowywania bloków podstawowych](https://www.ijcse.com/docs/INDJCSE20-11-03-237.pdf)
- [9] [Mandiant GoReSym](https://github.com/mandiant/GoReSym)
- [10] [Repozytorium Volexity GoResolver](https://github.com/volexity/GoResolver)
- [11] [Volexity GoGrapher](https://github.com/volexity/GoGrapher)
- [12] [Mechanizm obfuskacji Garble](https://github.com/burrowers/garble#mechanism)
- [13] [GoResolver: automatyczne usuwanie obfuskacji z plików binarnych Golang z użyciem podobieństwa grafów przepływu sterowania](https://volexity.com/blog/2025/04/01/goresolver-using-control-flow-graph-similarity-to-deobfuscate-golang-binaries-automatically)
- [14] [Repozytorium Volexity GoStringExtractor](https://github.com/volexity/GoStringExtractor)
- [15] [Go Get 'Em: aktualizacje narzędzi Golang firmy Volexity](https://www.volexity.com/blog/2025/08/11/go-get-em-updates-to-volexity-golang-tooling/)
- [16] [REA: inżynieria wsteczna wszystkiego](https://github.com/morluto/rea)
- [17] [Analiza kodu zarządzanego w REA](https://github.com/morluto/rea/blob/main/docs/managed-code-analysis.md)
- [18] [Przewodnik po REA CLI i dowodach](https://github.com/morluto/rea/blob/main/docs/cli.md)
- [19] [DispatchThis: przepływ pracy spłaszczania przepływu sterowania w Binary Ninja](https://github.com/YungBinary/DispatchThis)
- [20] [eSentire: włamanie wykorzystujące lukę zero-day w PaperCut MF, moduł ładujący Java, powłoka internetowa i AdaptixC2](https://esentire.com/blog/papercut-mf-zero-day-intrusion-java-loader-web-shell-and-adaptixc2-via-cve-2026-82078-and-cve-2026-81578)
- [21] [Plik README projektu IDA-Ghidra-bridge](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge)
- [22] [Implementacja serwera mostu IDA](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/ID_Server.py)
- [23] [Implementacja serwera mostu Ghidra](https://github.com/oscarsantanaarias/IDA-Ghidra-bridge/blob/main/Ghidra_Server.py)
- [24] [Oracle — InetSocketAddress(int) wiąże z adresem wieloznacznym](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/net/InetSocketAddress.html)
- [25] [gore: zestaw narzędzi do inżynierii wstecznej Godot](https://github.com/figurophobia/gore)
- [26] [implementacja odzyskiwania kluczy gore](https://github.com/figurophobia/gore/blob/master/src/keyfind.rs)
- [27] [format zaszyfrowanego obiektu blob gore](https://github.com/figurophobia/gore/blob/master/src/crypto.rs)
- [28] [implementacja polecenia i odzyskiwania gore](https://github.com/figurophobia/gore/blob/master/src/main.rs)

{{#include ../../banners/hacktricks-training.md}}
