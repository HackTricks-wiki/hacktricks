# <span class="translation-source-anchor" id="admin-protection-bypasses-via-uiaccess"></span>Obejście ochrony administratora przez UIAccess

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Omówienie
- Windows AppInfo udostępnia wewnętrzną ścieżkę `RAiLaunchAdminProcess`, używaną do uruchamiania aplikacji UIAccess na potrzeby ułatwień dostępu. UIAccess umożliwia wybranym procesom interakcję ponad granicami izolacji uprawnień interfejsu użytkownika (UIPI); nie stanowi ogólnego obejścia wszystkich granic bezpieczeństwa procesów.<sup>[[1]](#references)[[3]](#references)</sup>
- Bezpośrednie włączenie UIAccess wymaga użycia `NtSetInformationToken(TokenUIAccess)` z uprawnieniem **SeTcbPrivilege**, dlatego wywołujący o niskich uprawnieniach korzystają z usługi. Przed ustawieniem UIAccess usługa sprawdza plik docelowy na trzy sposoby:
  - Osadzony manifest zawiera `uiAccess="true"`.
  - Plik jest podpisany dowolnym certyfikatem zaufanym przez magazyn główny komputera lokalnego (bez wymogu EKU ani certyfikatu Microsoft).
  - Plik znajduje się w ścieżce na dysku systemowym, do której dostęp ma tylko administrator (np. `C:\Windows`, `C:\Windows\System32`, `C:\Program Files`, z wyłączeniem określonych podścieżek z prawem zapisu).
- Podczas uruchamiania aplikacji UIAccess funkcja `RAiLaunchAdminProcess` nie wyświetla monitu o zgodę (w przeciwnym razie narzędzia ułatwień dostępu nie mogłyby go obsłużyć).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="token-shaping-and-integrity-levels"></span>Kształtowanie tokenu i poziomy integralności
- Jeśli kontrole zakończą się powodzeniem, AppInfo **kopiuje token wywołującego**, włącza UIAccess i podnosi poziom integralności (IL):
  - Użytkownik z ograniczonymi uprawnieniami administratora (należy do grupy Administratorzy, ale działa z przefiltrowanymi uprawnieniami) ➜ **wysoki IL**.
  - Użytkownik bez uprawnień administratora ➜ IL zwiększony o **16 poziomów** , maksymalnie do poziomu **wysokiego** (poziom systemowy IL nigdy nie jest przypisywany).
  - Jeśli token wywołującego ma już włączone UIAccess, poziom IL pozostaje bez zmian.
- Sztuczka „zapadki”: proces UIAccess może wyłączyć UIAccess dla siebie, uruchomić się ponownie przez `RAiLaunchAdminProcess` i zyskać kolejne 16 poziomów IL. Przejście ze średniego do wysokiego poziomu wymaga 255 ponownych uruchomień (jest to zauważalne, ale działa).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="why-uiaccess-enables-an-admin-protection-escape"></span>Dlaczego UIAccess umożliwia obejście ochrony administratora
- UIAccess pozwala procesowi o niższym IL wysyłać komunikaty okien do okien o wyższym IL (z pominięciem filtrów UIPI). Przy **równym IL** klasyczne mechanizmy interfejsu, takie jak `SetWindowsHookEx`, **umożliwiają wstrzykiwanie kodu i ładowanie bibliotek DLL** do dowolnego procesu posiadającego okno (w tym **okien tylko do komunikatów** używanych przez COM). 
- Funkcja Admin Protection po cichu uruchamia proces UIAccess z **tożsamością użytkownika z ograniczonymi uprawnieniami** , ale na **wysokim poziomie IL**. Gdy dowolny kod działa już wewnątrz tego procesu UIAccess o wysokim IL, atakujący może wstrzykiwać kod do innych procesów o wysokim IL na pulpicie (nawet należących do innych użytkowników), łamiąc zamierzoną separację.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hwnd-to-process-handle-primitive-getprocesshandlefromhwnd--ntusergetwindowprocesshandle"></span>Mechanizm uzyskiwania uchwytu procesu na podstawie HWND (`GetProcessHandleFromHwnd` / `NtUserGetWindowProcessHandle`)
- W systemie Windows 10 w wersji 1803 i nowszych API przeniesiono do Win32k (`NtUserGetWindowProcessHandle`); może ono otworzyć uchwyt procesu z użyciem wartości `DesiredAccess` podanej przez wywołującego. Ścieżka jądra korzysta z `ObOpenObjectByPointer(..., KernelMode, ...)`, co omija standardowe kontrole dostępu w trybie użytkownika.<sup>[[2]](#references)</sup>
- W praktyce wymagane jest, aby okno docelowe znajdowało się na tym samym pulpicie oraz aby kontrole UIPI zakończyły się powodzeniem. Historycznie wywołujący z UIAccess mógł ominąć niepowodzenie kontroli UIPI i mimo to uzyskać uchwyt w trybie jądra (naprawiono w ramach CVE-2023-41772).
- Historyczne skutki: uchwyt okna stawał się **możliwością dostępu** do procesu, obejmującą na przykład `PROCESS_DUP_HANDLE`, `PROCESS_VM_READ`, `PROCESS_VM_WRITE` lub `PROCESS_VM_OPERATION`, której wywołujący normalnie nie mógłby uzyskać. Przed udokumentowanymi poprawkami można było w ten sposób przekraczać granice piaskownicy i procesów chronionych, jeśli proces docelowy udostępniał okno, w tym okno tylko do komunikatów.<sup>[[2]](#references)</sup>
- Praktyczny przebieg ataku: wylicz lub znajdź uchwyty HWND (np. `EnumWindows`/`FindWindowEx`), ustal PID procesu będącego ich właścicielem (`GetWindowThreadProcessId`), wywołaj `GetProcessHandleFromHwnd`, a następnie użyj zwróconego uchwytu do odczytu/zapisu pamięci lub wykorzystania mechanizmów przejęcia wykonania kodu.
- Zachowanie po poprawce: UIAccess nie przyznaje już dostępu w trybie jądra, gdy UIPI odmawia dostępu, a dozwolone prawa dostępu ograniczono do starszego zestawu związanych z hakami; w Windows 11 24H2 dodano kontrole ochrony procesów i bezpieczniejsze ścieżki aktywowane flagą funkcji. Wyłączenie UIPI w całym systemie (`EnforceUIPI=0`) osłabia te zabezpieczenia.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="secure-directory-validation-weaknesses-appinfo-aichecksecureapplicationdirectory"></span>Słabości walidacji bezpiecznych katalogów (AppInfo `AiCheckSecureApplicationDirectory`)
AppInfo rozwiązuje podaną ścieżkę za pomocą `GetFinalPathNameByHandle`, a następnie przeprowadza **ciągi znaków sprawdza pod kątem dozwolonych i zabronionych wartości** w oparciu o zahardkodowane ścieżki główne i wykluczenia. Z uproszczonej walidacji wynika kilka klas obejść:
- **Nazwane strumienie katalogów**: wykluczone katalogi z prawem zapisu (np. `C:\Windows\tracing`) można obejść za pomocą nazwanego strumienia w samym katalogu, np. `C:\Windows\tracing:file.exe`. Sprawdzenia ciągów znaków widzą `C:\Windows\` i nie wykrywają wykluczonej podścieżki.
- **Zapisywalny plik/katalog w dozwolonej ścieżce głównej**: `CreateProcessAsUser` **nie wymaga rozszerzenia `.exe`**. Nadpisanie dowolnego zapisywalnego pliku w dozwolonej ścieżce głównej ładunkiem wykonywalnym zadziała; można też skopiować podpisany plik EXE z `uiAccess="true"` do dowolnego zapisywalnego podkatalogu (np. pozostałości po aktualizacji, takie jak `Tasks_Migrated`, jeśli występują), aby przeszedł kontrolę bezpiecznej ścieżki.
- **MSIX w `C:\Program Files\WindowsApps` (naprawiono)**: Użytkownicy bez uprawnień administratora mogli instalować podpisane pakiety MSIX, które trafiały do `WindowsApps`, katalogu, którego nie wykluczono. Umieszczenie pliku binarnego UIAccess w pakiecie MSIX, a następnie uruchomienie go za pomocą `RAiLaunchAdminProcess` skutkowało uruchomieniem **procesu UIAccess o wysokim poziomie integralności bez monitu**. Firma Microsoft ograniczyła to zagrożenie, wykluczając tę ścieżkę; samo ograniczone uprawnienie MSIX `uiAccess` i tak wymaga instalacji przez administratora.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="attack-workflow-high-il-without-a-prompt"></span>Przebieg ataku (wysoki poziom integralności bez monitu)
1. Uzyskaj lub zbuduj **podpisany plik binarny UIAccess** (manifest `uiAccess="true"`). Aby przeprowadzić realistyczną ocenę, testuj z materiałem zaufania i ścieżkami jawnie autoryzowanymi w laboratorium; nie dodawaj certyfikatu atakującego do magazynu głównego komputera lokalnego na maszynie produkcyjnej.
2. Umieść go w lokalizacji akceptowanej przez listę dozwolonych AppInfo (lub wykorzystaj opisany wyżej przypadek brzegowy walidacji ścieżki/zapisywalny plik).
3. Wywołaj `RAiLaunchAdminProcess`, aby uruchomić go **bezgłośnie** z UIAccess i podwyższonym poziomem integralności.
4. Korzystając z tego przyczółka o wysokim poziomie integralności, zaatakuj inny proces o wysokim poziomie integralności na pulpicie, używając **haków okiennych/wstrzykiwania bibliotek DLL** lub innych mechanizmów działających na tym samym poziomie integralności, aby w pełni przejąć kontekst administratora.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="enumerating-candidate-writable-paths"></span>Wyliczanie potencjalnych ścieżek z prawem zapisu
Uruchom skrypt pomocniczy PowerShell, aby znaleźć zapisywalne/nadpisywalne obiekty w pozornie bezpiecznych katalogach głównych z perspektywy wybranego tokenu:<sup>[[1]](#references)</sup>

```powershell
$paths = "C:\\Windows","C:\\Program Files","C:\\Program Files (x86)"
Get-AccessibleFile -Win32Path $paths -Access Execute,WriteData `
  -DirectoryAccess AddFile -Recurse -ProcessId <PID>
```

- Uruchom jako administrator, aby uzyskać szerszy wgląd; ustaw `-ProcessId` na proces o niskich uprawnieniach, aby odwzorować dostęp tego tokenu.
- Przed użyciem kandydatów z `RAiLaunchAdminProcess` ręcznie odfiltruj znane niedozwolone podkatalogi.

## <span class="translation-source-anchor" id="related"></span>Powiązane

LPE polegające na propagacji wpisów rejestru ułatwień dostępu na bezpieczny pulpit (RegPwn):

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Obejście ochrony administratora przez nadużycie UI Access](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [Szczegółowa analiza GetProcessHandleFromHwnd (GPHFH)](https://projectzero.google/2026/02/gphfh-deep-dive.html)
- [3] [Microsoft Learn — aplikacje UIAccess](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works#uiaccess-applications)

{{#include ../../banners/hacktricks-training.md}}
