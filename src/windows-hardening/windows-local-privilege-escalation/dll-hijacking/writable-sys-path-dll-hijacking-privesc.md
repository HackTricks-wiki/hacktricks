# <span class="translation-source-anchor" id="writable-system-path--dll-hijacking-privilege-escalation"></span>Eskalacja uprawnień przez zapisywalną systemową zmienną PATH i przejęcie DLL

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="introduction"></span>Wprowadzenie

Jeśli możesz **zapisywać w katalogu znajdującym się w systemowej, wspólnej dla całego systemu zmiennej `PATH`** (a nie tylko w swojej zmiennej użytkownika `PATH`), możesz być w stanie **eskalować uprawnienia** w systemie.

Można to wykorzystać przez **przejęcie DLL** , gdy usługa lub proces działający z wyższymi uprawnieniami próbuje załadować bibliotekę DLL, której nie ma we wcześniejszych lokalizacjach wyszukiwania, i ostatecznie przeszukuje zapisywalny katalog systemowej zmiennej `PATH`.

Zapisywalny wpis w zmiennej Machine `PATH` to jedynie **możliwość wykorzystania**, a nie dowód wykonania kodu. W przypadku aplikacji niepakowanej korzystającej ze standardowej kolejności wyszukiwania zmienna `PATH` jest sprawdzana po przekierowaniu, zestawach API, SxS, liście załadowanych modułów, KnownDLLs, katalogach aplikacji i Windows oraz bieżącym katalogu. Pełna ścieżka lub polityka `LOAD_LIBRARY_SEARCH_*` / `SetDefaultDllDirectories` może całkowicie wykluczyć zmienną `PATH`.<sup>[[4]](#references)</sup>

Więcej informacji o **przejmowaniu DLL** znajdziesz tutaj:

{{#ref}}
./
{{#endref}}

## <span class="translation-source-anchor" id="privesc-with-dll-hijacking"></span>Eskalacja uprawnień przez przejęcie DLL

### <span class="translation-source-anchor" id="finding-a-missing-dll"></span>Wyszukiwanie brakującej biblioteki DLL

Najpierw **zidentyfikuj proces** działający z **wyższymi uprawnieniami** , który próbuje **załadować bibliotekę DLL z zapisywalnego katalogu systemowej zmiennej `PATH`**.

Pamiętaj, że ta technika wymaga wpisu w zmiennej **Machine/System PATH** , a nie tylko w zmiennej **User PATH**. Dlatego przed poświęceniem czasu na Procmon warto wyliczyć wpisy **Machine PATH** i sprawdzić, które z nich są zapisywalne:<sup>[[1]](#references)</sup>

```powershell
$machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine") -split ';' | Where-Object { $_ }
$machinePath | ForEach-Object {
    $path = $_.Trim()
    if ($path) {
        Write-Host "`n[*] $path"
        icacls $path 2>$null
    }
}
```

Tekst ACL może być mylący, ponieważ na wynik wpływają członkostwo w grupach, wpisy ACE odmawiające dostępu i uprawnienia dziedziczone. W autoryzowanym teście próba utworzenia i usunięcia pliku sprawdza **efektywny dostęp bieżącego tokenu** (jest inwazyjna i może generować alerty):<sup>[[1]](#references)</sup>

```powershell
$dirs = [Environment]::GetEnvironmentVariable('Path','Machine') -split ';' |
    ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Trim().Trim('"')) } |
    Where-Object { $_ } | Sort-Object -Unique
foreach ($dir in $dirs) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { continue }
    $probe = Join-Path $dir ('.ht-write-' + [guid]::NewGuid().ToString('N') + '.tmp')
    try { [IO.File]::WriteAllBytes($probe, [byte[]]@()); Remove-Item -LiteralPath $probe -Force; "[WRITABLE] $dir" }
    catch { }
}
```

### <span class="translation-source-anchor" id="confirm-the-targets-effective-path"></span>Potwierdź efektywną zmienną `PATH` procesu docelowego

Odczytana z rejestru zmienna Machine `PATH` to dane konfiguracyjne; moduł ładujący korzysta z bloku środowiska **procesu docelowego**. Każdy proces ma własny blok środowiska, a proces potomny zwykle dziedziczy kopię środowiska procesu nadrzędnego. Dlatego długo działająca usługa może zachować starszą wartość, a usługa uruchomiona z niestandardowym środowiskiem może mieć inną wartość niż ta widoczna w powłoce. Za miarodajny uznaj zaobserwowany w Procmon test dostępu procesu docelowego o konkretnym PID do dokładnego katalogu; po zmianie zmiennej `PATH` w środowisku laboratoryjnym uruchom ponownie odpowiednie drzewo procesów lub zrestartuj system, zanim uznasz, że wyszukiwanie nie zachodzi.<sup>[[5]](#references)</sup>

Problem w takich przypadkach polega na tym, że te procesy prawdopodobnie już działają. Aby zidentyfikować biblioteki DLL, których załadowanie usługi próbują, ale im się nie udaje, uruchom Procmon jak najwcześniej (zanim wystartują procesy), a następnie:

> [!WARNING]
> Dodanie katalogu zapisywalnego przez użytkownika do zmiennej Machine `PATH` **tworzy podatne warunki**. Rób to wyłącznie na odizolowanej maszynie wirtualnej do badań, aby wykryć, które uprzywilejowane procesy przeszukują zmienną `PATH`; na ocenianym hoście monitoruj istniejący zapisywalny wpis, nie zmieniając konfiguracji systemu.<sup>[[1]](#references)</sup>

- **Utwórz** folder `C:\privesc_hijacking` i dodaj ścieżkę `C:\privesc_hijacking` do **systemowej zmiennej środowiskowej Path**. Możesz zrobić to **ręcznie** lub za pomocą **PS**:

```bash
# Set the folder path to create and check events for
$folderPath = "C:\privesc_hijacking"

# Create the folder if it does not exist
if (!(Test-Path $folderPath -PathType Container)) {
    New-Item -ItemType Directory -Path $folderPath | Out-Null
}

# Set the folder path in the System environment variable PATH
$envPath = [Environment]::GetEnvironmentVariable("PATH", "Machine")
if ($envPath -notlike "*$folderPath*") {
    $newPath = "$envPath;$folderPath"
    [Environment]::SetEnvironmentVariable("PATH", $newPath, "Machine")
}
```

- Uruchom **`procmon`** , przejdź do **`Options`** --> **`Enable boot logging`** i naciśnij **`OK`** w oknie z monitem.
- Następnie **uruchom ponownie komputer**. Po ponownym uruchomieniu komputera **`procmon`** zacznie jak najszybciej **rejestrować** zdarzenia.
- Gdy system **Windows** zostanie **uruchomiony, ponownie uruchom `procmon`** . Program poinformuje, że był już uruchomiony, i **zapyta, czy chcesz zapisać** zdarzenia w pliku. Odpowiedz **tak** i **zapisz zdarzenia w pliku**.
- **Po** **wygenerowaniu** **pliku** **zamknij** otwarte okno **`procmon`** i **otwórz plik ze zdarzeniami**.
- Dodaj te **filtry** , aby znaleźć wszystkie biblioteki DLL, które **proces próbował załadować** z zapisywalnego folderu ścieżki System Path:

<figure><img src="../../../images/image (945).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> **Rejestrowanie rozruchu jest potrzebne tylko w przypadku usług uruchamiających się zbyt wcześnie** , aby można je było zaobserwować w inny sposób. Jeśli możesz **wywołać usługę lub program na żądanie** (na przykład za pomocą interfejsu COM, ponownie uruchamiając usługę lub uruchamiając ponownie zaplanowane zadanie), zwykle szybciej jest prowadzić standardowe przechwytywanie w Procmon z filtrami takimi jak **`Path contains .dll`**, **`Result is NAME NOT FOUND`** i **`Path begins with <writable_machine_path>`**.

### <span class="translation-source-anchor" id="missed-dlls"></span>Pominięte biblioteki DLL

Uruchamiając to na bezpłatnej **wirtualnej maszynie (VMware) z systemem Windows 11** , uzyskałem następujące wyniki:

<figure><img src="../../../images/image (607).png" alt=""><figcaption></figcaption></figure>

W tym przypadku zignoruj wyniki `.exe`. Próby załadowania brakujących bibliotek DLL pochodziły z:

| Usługa                         | Biblioteka DLL                | Wiersz poleceń                                                             |
| ------------------------------- | ------------------ | -------------------------------------------------------------------- |
| Harmonogram zadań (Schedule)       | WptsExtensions.dll | `C:\Windows\system32\svchost.exe -k netsvcs -p -s Schedule`          |
| Usługa zasad diagnostycznych (DPS) | Unknown.DLL        | `C:\Windows\System32\svchost.exe -k LocalServiceNoNetwork -p -s DPS` |
| ???                             | SharedRes.dll      | `C:\Windows\system32\svchost.exe -k UnistackSvcGroup`                |

Poniższy przykład wykorzystuje technikę opisaną w tym artykule o [**nadużywaniu biblioteki `WptsExtensions.dll` w celu eskalacji uprawnień**](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="other-candidates-worth-triaging"></span>Inne potencjalne cele warte wstępnej analizy

`WptsExtensions.dll` to dobry przykład, ale nie jedyna powracająca **widmowa biblioteka DLL** , która pojawia się w usługach uprzywilejowanych. Współczesne reguły wykrywania i publiczne katalogi przejęć nadal uwzględniają takie nazwy jak:<sup>[[2]](#references)</sup>

| Usługa / scenariusz | Brakująca biblioteka DLL | Uwagi |
| --- | --- | --- |
| Harmonogram zadań (`Schedule`) | `WptsExtensions.dll` | Klasyczny kandydat na **SYSTEM** w systemach klienckich. Dobry wybór, gdy zapisywalny katalog znajduje się w **ścieżce PATH komputera** , a usługa sprawdza obecność biblioteki DLL podczas uruchamiania. |
| NetMan w systemie Windows Server | `wlanhlp.dll` / `wlanapi.dll` | Interesujące w przypadku **wersji serwerowych** , ponieważ usługa działa jako **SYSTEM** i w niektórych kompilacjach może zostać **uruchomiona na żądanie przez zwykłego użytkownika** , co czyni ją lepszą opcją niż przypadki wymagające ponownego uruchomienia systemu. |
| Usługa platformy podłączonych urządzeń (`CDPSvc`) | `cdpsgshims.dll` | Zwykle najpierw zwraca **`NT AUTHORITY\LOCAL SERVICE`** . Często to nadal wystarcza, ponieważ token ma uprawnienie **`SeImpersonatePrivilege`**, więc można połączyć to z [RoguePotato / PrintSpoofer](../roguepotato-and-printspoofer.md). |

Traktuj te nazwy jako **wskazówki do wstępnej analizy**, a nie gwarancję powodzenia: zależą one **od wersji SKU i kompilacji**, a Microsoft może zmieniać ich działanie między wydaniami. Najważniejszy wniosek: szukaj **brakujących bibliotek DLL w usługach o podwyższonych uprawnieniach, które przeszukują systemową zmienną PATH**, zwłaszcza gdy usługę można **ponownie uruchomić bez restartowania systemu**.

### <span class="translation-source-anchor" id="validate-a-candidate-before-weaponizing-it"></span>Zweryfikuj potencjalną lukę, zanim ją wykorzystasz

Samo zdarzenie `NAME NOT FOUND` nie wystarczy. Przed umieszczeniem ładunku sprawdź cały łańcuch:<sup>[[1]](#references)[[4]](#references)</sup>

1. Zdarzenie dotyczy oczekiwanego **identyfikatora PID, wiersza poleceń, konta usługi i poziomu integralności**, a brakująca ścieżka to dokładnie zapisywalny katalog w systemowej zmiennej `PATH`.
2. W przypadku tej samej nazwy bazowej biblioteki DLL żaden wcześniejszy katalog nie zwraca `SUCCESS`, a moduł nie jest już dostępny na liście załadowanych modułów, w KnownDLLs, przez przekierowanie ani manifest SxS.
3. Test powtarza się, gdy użytkownik z niskimi uprawnieniami wywołuje przewidziany mechanizm uruchomienia. Wyszukiwanie zachodzące wyłącznie podczas rozruchu można wykorzystać, ale jest ono operacyjnie znacznie mniej korzystne niż wyszukiwanie wywoływane na żądanie.
4. Architektura ładunku jest zgodna z procesem. Jeśli aplikacja później rozwiązuje symbole eksportowane, użyj jako proxy legalnej biblioteki DLL albo eksportuj oczekiwane symbole; zobacz [Tworzenie i kompilowanie bibliotek DLL](README.md#creating-and-compiling-dlls).
5. Najpierw użyj nieszkodliwej testowej biblioteki DLL, która zapisuje identyfikator PID, tożsamość i znacznik czasu. W Procmon wymagaj udanego zdarzenia **`Load Image`** ze spreparowanej ścieżki, zamiast zakładać, że wcześniejsze sprawdzenie pliku spowodowało wykonanie.

### <span class="translation-source-anchor" id="exploitation"></span>Wykorzystanie podatności

Aby **eskalować uprawnienia**, przejmij **`WptsExtensions.dll`**. Gdy znasz już **ścieżkę** i **nazwę** , utwórz złośliwą bibliotekę DLL.

Możesz [**spróbować użyć dowolnego z tych przykładów**](README.md#creating-and-compiling-dlls). Możesz uruchomić takie ładunki jak: uzyskać powłokę zwrotną, dodać użytkownika, uruchomić beacon...

> [!WARNING]
> Pamiętaj, że **nie wszystkie usługi działają** jako **`NT AUTHORITY\SYSTEM`**. Niektóre działają jako **`NT AUTHORITY\LOCAL SERVICE`**, które ma **mniej uprawnień**, więc wykorzystanie jednej z tych usług może nie pozwolić na utworzenie nowego użytkownika.\
> To konto ma jednak prawo użytkownika **`SeImpersonatePrivilege`** , więc można użyć [**zestawu narzędzi Potato do eskalacji uprawnień**](../roguepotato-and-printspoofer.md). W tym przypadku powłoka zwrotna jest lepszym rozwiązaniem niż próba utworzenia użytkownika.

Usługa **Harmonogram zadań** zwykle działa jako **`NT AUTHORITY\SYSTEM`**, ale zweryfikuj faktyczną konfigurację i nie wyciągaj wniosków o tożsamości, pod którą wykonywany jest kod, wyłącznie na podstawie nazwy usługi:<sup>[[3]](#references)</sup>

```powershell
Get-CimInstance Win32_Service -Filter "Name='Schedule'" | Select-Object Name, StartName, State, PathName
```

Po **wygenerowaniu złośliwej biblioteki DLL** (_w moim przypadku użyłem 64-bitowej powłoki zwrotnej i uzyskałem dostęp do powłoki, ale Defender ją zablokował, bo pochodziła z msfvenom_), zapisz ją w zapisywalnej systemowej ścieżce Path pod nazwą **WptsExtensions.dll** i **uruchom ponownie** komputer (albo uruchom ponownie usługę lub zrób cokolwiek, co pozwoli ponownie uruchomić zmienioną usługę lub program).

Po ponownym uruchomieniu usługi **biblioteka DLL powinna zostać załadowana i uruchomiona** (możesz **ponownie użyć** metody z **Procmon** , aby sprawdzić, czy **biblioteka została załadowana zgodnie z oczekiwaniami**).

> [!NOTE]
> Zaplanowanie czyszczenia przed uruchomieniem. Usługa może utrzymywać mapowanie biblioteki DLL i blokować plik do momentu zatrzymania; w przypadku `WptsExtensions.dll` zatrzymanie Harmonogramu zadań wymaga podwyższonych uprawnień. Po uzyskaniu odpowiedniego kontekstu bezpiecznie zatrzymaj proces docelowy, usuń ładunek i przywróć wszelkie zmiany `PATH` wprowadzone wyłącznie na potrzeby laboratorium.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="remediation--detection"></span>Działania naprawcze / wykrywanie

Usuń słabe uprawnienia do zapisu ze wszystkich katalogów Machine `PATH` i usuń nieaktualne wpisy. Programiści powinni ładować zaufane biblioteki, podając pełną ścieżkę, albo ograniczać wyszukiwanie za pomocą flag `SetDefaultDllDirectories` / `LoadLibraryEx`. Obrońcy mogą korelować zmiany w Machine `PATH` z procesami o podwyższonych uprawnieniach ładującymi biblioteki DLL z katalogów innych niż systemowe, do których użytkownicy mają prawo zapisu.<sup>[[2]](#references)[[4]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Przejrzyste (miejmy nadzieję) wyjaśnienie przejmowania bibliotek DLL w systemie Windows](https://itm4n.github.io/windows-dll-hijacking-clarified/)
- [2] [Załadowano podejrzaną bibliotekę DLL w celu utrwalenia obecności lub eskalacji uprawnień](https://www.elastic.co/guide/en/security/current/suspicious-dll-loaded-for-persistence-or-privilege-escalation.html)
- [3] [Przejmowanie bibliotek DLL – eskalacja uprawnień w systemie Windows](https://juggernaut-sec.com/dll-hijacking/#Windows_10_Phantom_DLL_Hijacking_-_WptsExtensionsdll)
- [4] [Kolejność wyszukiwania bibliotek DLL](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [5] [Zmienne środowiskowe](https://learn.microsoft.com/en-us/windows/win32/procthread/environment-variables)
{{#include ../../../banners/hacktricks-training.md}}
