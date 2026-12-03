# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>Wykorzystywanie warunków wyścigu w jądrze przez wolne ścieżki Menedżera obiektów

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>Dlaczego wydłużenie okna wyścigu ma znaczenie

Wiele podatności LPE w jądrze Windowsa opiera się na klasycznym schemacie `check_state(); NtOpenX("name"); privileged_action();`. Na nowoczesnym sprzęcie zimne wywołanie `NtOpenEvent`/`NtOpenSection` rozwiązuje krótką nazwę w około 2 µs, pozostawiając niemal zero czasu na zmianę sprawdzanego stanu przed wykonaniem chronionej operacji. Celowo wymuszając, by wyszukiwanie w przestrzeni nazw Menedżera obiektów (OMNS) w kroku 2 trwało dziesiątki mikrosekund, atakujący zyskuje dość czasu, by niezawodnie wygrywać wyścigi, które w innym przypadku byłyby nieprzewidywalne, bez konieczności podejmowania tysięcy prób.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>W skrócie: wewnętrzne działanie wyszukiwania Menedżera obiektów

* **Struktura OMNS** – Nazwy takie jak `\BaseNamedObjects\Foo` są rozwiązywane katalog po katalogu. Dla każdego składnika jądro odnajduje/otwiera *katalog obiektów* i porównuje ciągi Unicode. Po drodze mogą być przeglądane dowiązania symboliczne (np. litery dysków).
* **Limit UNICODE_STRING** – Ścieżki OM są przechowywane w strukturze `UNICODE_STRING`, której pole `Length` ma 16 bitów. Bezwzględny limit wynosi 65 535 bajtów (32 767 punktów kodowych UTF-16). Przy prefiksach takich jak `\BaseNamedObjects\` atakujący nadal może kontrolować około 32 000 znaków.
* **Wymagania wstępne po stronie atakującego** – Każdy użytkownik może tworzyć obiekty w zapisywalnych katalogach, takich jak `\BaseNamedObjects`. Gdy podatny kod używa nazwy znajdującej się w takim katalogu albo podąża za dowiązaniem symbolicznym prowadzącym do niego, atakujący może wpływać na czas wyszukiwania bez żadnych specjalnych uprawnień.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>Metoda spowalniania nr 1 – pojedynczy maksymalnie długi składnik

Koszt rozwiązywania składnika jest w przybliżeniu proporcjonalny do jego długości, ponieważ jądro musi porównać ciąg Unicode z każdym wpisem w katalogu nadrzędnym. Utworzenie zdarzenia o nazwie długości 32 kB natychmiast wydłuża czas wywołania `NtOpenEvent` z około 2 µs do około 35 µs w systemie Windows 11 24H2 (platforma testowa Snapdragon X Elite).

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*Uwagi praktyczne*

- Limit długości można osiągnąć, używając dowolnego nazwanego obiektu jądra (zdarzenia, sekcje, semafory…).
- Dowiązania symboliczne lub punkty ponownej analizy mogą przekierować krótką nazwę „ofiary” do tego olbrzymiego składnika, dzięki czemu spowolnienie jest stosowane w sposób przezroczysty.
- Ponieważ wszystko znajduje się w przestrzeniach nazw zapisywalnych przez użytkownika, ładunek działa przy standardowym poziomie integralności użytkownika.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>Metoda spowalniania nr 2 – głęboko zagnieżdżone katalogi rekurencyjne

Bardziej agresywny wariant tworzy łańcuch tysięcy katalogów (`\BaseNamedObjects\A\A\...\X`). Każdy przeskok uruchamia logikę rozwiązywania katalogów (sprawdzanie ACL, wyszukiwanie w tablicach mieszających, zliczanie odwołań), więc opóźnienie na poziom jest większe niż przy pojedynczym porównaniu ciągów. Przy około 16 000 poziomów (ograniczeniem jest ten sam rozmiar `UNICODE_STRING`) zmierzone czasy przekraczają barierę 35 µs osiąganą przez długie pojedyncze składniki.

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* Zmieniaj znak na każdym poziomie (`A/B/C/...`), jeśli katalog nadrzędny zacznie odrzucać duplikaty.
* Zachowaj tablicę uchwytów, aby po wykorzystaniu podatności móc czysto usunąć łańcuch i uniknąć zaśmiecania przestrzeni nazw.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>Metoda spowalniania nr 3 – katalogi cieni, kolizje skrótów i ponowne analizy dowiązań symbolicznych (minuty zamiast mikrosekund)

Katalogi obiektów obsługują **katalogi cieni** (wyszukiwanie awaryjne) oraz tablice mieszające z podziałem na kubełki dla wpisów. Wykorzystaj oba mechanizmy oraz limit ponownej analizy dowiązań symbolicznych wynoszący 64 składniki, aby zwielokrotnić spowolnienie bez przekraczania długości `UNICODE_STRING`:

1. Utwórz dwa katalogi w `\BaseNamedObjects`, np. `A` (cień) i `A\A` (cel). Utwórz drugi, używając pierwszego jako katalogu cienia (`NtCreateDirectoryObjectEx`), aby nieudane wyszukiwania w `A` przechodziły do `A\A`.
2. Wypełnij każdy katalog tysiącami **kolizyjnych nazw** , które trafiają do tego samego koszyka skrótów (np. zmieniając końcowe cyfry, ale zachowując tę samą wartość `RtlHashUnicodeString`). Wyszukiwanie spada teraz do liniowego przeszukiwania O(n) w obrębie pojedynczego katalogu.
3. Zbuduj łańcuch około 63 **łączy symbolicznych Menedżera obiektów** , które wielokrotnie przekierowują do długiego sufiksu `A\A\…`, wyczerpując limit ponownych analiz. Każda ponowna analiza rozpoczyna parsowanie od początku, zwielokrotniając koszt kolizji.
4. Wyszukanie ostatniego składnika (`...\\0`) trwa teraz **minuty** w systemie Windows 11, gdy w każdym katalogu występuje 16 000 kolizji, co zapewnia praktycznie gwarantowaną wygraną w wyścigu w przypadku jednorazowych LPE w jądrze.

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*Dlaczego to ważne*: spowolnienie trwające minuty zmienia jednorazowe LPE oparte na wyścigu w deterministyczne exploity.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>Notatki z ponownego testu w 2025 r. i gotowe narzędzia

- James Forshaw ponownie opublikował tę technikę wraz ze zaktualizowanymi pomiarami czasu dla Windows 11 24H2 (ARM64). Bazowe operacje otwarcia nadal trwają około 2 µs; składnik o rozmiarze 32 kB wydłuża ten czas do około 35 µs, a łańcuch katalogu cienia, kolizji i 63 ponownych analiz nadal osiąga około 3 minuty, potwierdzając, że te prymitywy działają również w obecnych kompilacjach. Kod źródłowy i narzędzie do pomiarów wydajności znajdują się w odświeżonym wpisie Project Zero.<sup>[[1]](#references)</sup>
- Konfigurację można zautomatyzować za pomocą publicznego pakietu `symboliclink-testing-tools`: użyj `CreateObjectDirectory.exe`, aby utworzyć parę katalogu cienia i katalogu docelowego, oraz `NativeSymlink.exe` w pętli, aby wygenerować łańcuch 63 przekierowań. Dzięki temu nie trzeba ręcznie tworzyć opakowań dla `NtCreate*`, a listy ACL pozostają spójne.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>Pomiar okna wyścigu

Umieść w exploicie prosty mechanizm pomiarowy, aby sprawdzić, jak duże staje się okno na sprzęcie ofiary. Poniższy fragment otwiera obiekt docelowy `iterations` razy i zwraca średni koszt pojedynczego otwarcia, korzystając z `QueryPerformanceCounter`.<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

Wyniki bezpośrednio wpływają na strategię koordynacji wyścigu (np. liczbę potrzebnych wątków roboczych, odstępy między uśpieniami oraz to, jak wcześnie trzeba zmienić współdzielony stan).

## <span class="translation-source-anchor" id="exploitation-workflow"></span>Przebieg eksploatacji

1. **Znajdź podatne otwarcie** – prześledź ścieżkę w jądrze (korzystając z symboli, ETW, śledzenia przez hipernadzorcę lub inżynierii wstecznej), aż znajdziesz wywołanie `NtOpen*`/`ObOpenObjectByName`, które przetwarza nazwę kontrolowaną przez atakującego lub łącze symboliczne w katalogu z możliwością zapisu przez użytkownika.
2. **Zastąp tę nazwę powolną ścieżką**
   - Utwórz długi składnik lub łańcuch katalogów w `\BaseNamedObjects` (lub innym zapisywalnym katalogu głównym Menedżera obiektów).
   - Utwórz łącze symboliczne, aby nazwa oczekiwana przez jądro wskazywała teraz powolną ścieżkę. Możesz skierować wyszukiwanie katalogu przez podatny sterownik do swojej struktury, nie zmieniając pierwotnego celu.
3. **Wywołaj wyścig**
   - Wątek A (ofiara) wykonuje podatny kod i blokuje się podczas powolnego wyszukiwania.
   - Wątek B (atakujący) zmienia chroniony stan (np. podmienia uchwyt pliku, modyfikuje łącze symboliczne lub przełącza zabezpieczenia obiektu), gdy Wątek A jest zajęty.
   - Gdy Wątek A wznowi działanie i wykona uprzywilejowaną operację, odczyta nieaktualny stan i przeprowadzi operację kontrolowaną przez atakującego.
4. **Posprzątaj** – usuń łańcuch katalogów i łącza symboliczne, aby nie pozostawić podejrzanych śladów ani nie zakłócać działania legalnych użytkowników IPC.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>Zastosowany łańcuch: zmienne symbole zastępcze Cloud Files + przełączanie ścieżek Menedżera obiektów

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), opublikowany jako obejście zabezpieczeń RoguePlanet (CVE-2026-50656), pokazuje szerszy schemat wykorzystywania luk: sprawić, by uprzywilejowany skaner sklasyfikował jedną reprezentację pliku logicznego, a następnie zmienić zarówno jego bajty, jak i rozpoznawanie nazw w przestrzeni nazw, zanim mechanizm naprawczy go użyje. Proof of Concept łączy atak TOCTOU podczas hydracji Cloud Files, mechanizm awaryjny katalogu-cienia Object Managera, przechwycenie nazwy wygenerowanej przez CLFS oraz lokalne łącze do udziału administracyjnego, aby zamienić czyszczenie przez Defendera w zapis chronionej biblioteki DLL.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Podmiana zawartości podczas hydracji Cloud Files

Zarejestruj zapisywalny przez atakującego katalog jako główny katalog synchronizacji Cloud Files, podłącz wywołanie zwrotne `CF_CALLBACK_TYPE_FETCH_DATA` i utwórz symbol zastępczy, którego deklarowany rozmiar odpowiada deterministycznemu wyzwalaczowi wykrywania, na przykład archiwum ZIP EICAR. Pierwsze pobranie zwraca wyzwalacz i zmienia stan wywołania zwrotnego; kolejne pobrania zwracają ładunek. Po sklasyfikowaniu przez skaner pierwszej reprezentacji uzyskaj klucz transferu i uruchom hydrację ponownie z metadanymi o rozmiarze ładunku, a następnie wymuś hydrację aż do końca pliku.<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

Granica bezpieczeństwa zawodzi, jeśli skanowanie, werdykt i naprawa odnoszą się wyłącznie do ścieżki lub tożsamości symbolu zastępczego: żadne z nich nie gwarantuje, że późniejsza hydracja zwróci bajty, które zostały sprawdzone.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. Zmiana niezmiennej ścieżki przez mechanizm awaryjny katalogu-cienia

Utwórz docelowy katalog Object Managera oraz drugi katalog za pomocą `NtCreateDirectoryObjectEx`, przekazując uchwyt celu jako jego katalog cienia/zapasowy. Umieść wpis `WD_SCAN` o tej samej nazwie w obu warstwach rozpoznawania: widoczny wpis wskazuje zwykły katalog roboczy, a wpis awaryjny wskazuje na `\CLFS\??\<working-directory>`. Podaj Defenderowi tylko poniższą niezmienną ścieżkę; usunięcie widocznego łącza podczas trwania operacji sprawia, że ten sam ciąg znaków prowadzi do wpisu obsługiwanego przez CLFS.<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

Różni się to od wykorzystywania katalogów-cieni wyłącznie do spowalniania wyszukiwania: atakujący zmienia **znaczenie** wcześniej zaakceptowanej ścieżki, nie modyfikując jej ciągu znaków.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. Przechwycenie wygenerowanej nazwy i utworzenie łącza dla konkretnego pliku

Monitoruj katalog roboczy za pomocą `ReadDirectoryChangesW`. Po pierwszym `FILE_ACTION_ADDED` usuń widoczne łącze `WD_SCAN`, aby uaktywnić wyszukiwanie awaryjne. Przechwyć drugą wygenerowaną nazwę pliku, otwórz plik powiązany z CLFS i zablokuj zakres `0..MAXLONGLONG` za pomocą `LockFileEx`. Gdy uprzywilejowana operacja jest wstrzymana, zastąp `WD_SCAN` w widocznym katalogu rzeczywistym katalogiem Object Managera i utwórz podrzędne łącze symboliczne o nazwie utworzonej na podstawie zaobserwowanej nazwy pliku (PoC usuwa jej ostatnie cztery znaki). Wskaż chroniony cel przez lokalny SMB:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

Proces nieuprzywilejowany nie może sam zapisywać w tym miejscu, ale kontekst SYSTEM procesu Defender może uzyskać dostęp przez lokalne połączenie zwrotne do udziału administracyjnego. Połączenie obserwacji wygenerowanej nazwy z łączem Object Managera specyficznym dla pliku pozwala uniknąć konieczności wcześniejszego przewidywania artefaktu naprawy.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. Ustabilizowanie wyścigu podczas czyszczenia i uruchomienie uprzywilejowanego modułu ładującego

Przed skanowaniem PoC zapisuje prawidłowy plik PE (`ntdll.dll`) w alternatywnym strumieniu danych NTFS `:stream` symbolu zastępczego. Po utworzeniu przez przekierowanie chronionego pliku bazowego otwiera `phoneinfo.dll:stream` z uprawnieniami do wykonywania i utrzymuje aktywne mapowanie `PAGE_EXECUTE_READ | SEC_IMAGE` podczas wznawiania czyszczenia; istniejące obiekty pliku i sekcji ograniczają możliwość usunięcia lub zastąpienia pliku podczas końcowego wyścigu. Ponownie uruchomiona hydracja zwraca teraz bibliotekę DLL z ładunkiem zamiast EICAR, więc chroniony plik bazowy zawiera kod kontrolowany przez atakującego.<sup>[[4]](#references)</sup>

Zapis chroniony zostaje następnie przekształcony w wykonanie z uprawnieniami SYSTEM przez umieszczenie spreparowanego pliku `Report.wer` w lokalizacji `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` i wywołanie zadania `\Microsoft\Windows\Windows Error Reporting\QueueReporting` za pośrednictwem interfejsu COM Harmonogramu zadań. W tym łańcuchu uprzywilejowany proces WER ładuje podłożony plik `C:\Windows\System32\phoneinfo.dll`; połączenie z nazwanym potokiem służy jako sygnał wykonania ładunku.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>Punkty korelacji dla wykrywania

Przydatne korelacje są bardziej szczegółowe niż dowolna pojedyncza tymczasowa nazwa pliku i obejmują wszystkie przejścia między przestrzeniami nazw w łańcuchu:<sup>[[4]](#references)</sup>

- Nowo zarejestrowany dostawca Cloud Files, po którym następuje wykrycie EICAR i operacja `CF_OPERATION_TYPE_RESTART_HYDRATION` na tym samym obiekcie zastępczym.
- Ścieżki Object Manager zawierające `WD_TARGET_*`, `WD_SHADOW_*` lub `WD_SCAN`, zwłaszcza ścieżka skanowania poniżej `\\.\globalroot\BaseNamedObjects\Restricted\`.
- Utworzenie pliku CLFS, po którym następuje wyłączna blokada całego pliku i dostęp przez pętlę zwrotną do `\\127.0.0.1\C$\Windows\System32\*.dll` z uprzywilejowanego procesu zabezpieczeń.
- Utworzenie biblioteki DLL w katalogu System32 wraz z alternatywnym strumieniem danych NTFS (ADS), a następnie mapowanie strumienia z użyciem `SEC_IMAGE`.
- Wpis kolejki WER utworzony przez atakującego, po którym następuje nietypowe ręczne uruchomienie zadania `\Microsoft\Windows\Windows Error Reporting\QueueReporting` i załadowanie obrazu podłożonej biblioteki DLL.

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>Zastosowany łańcuch: przełączanie punktu montowania sterowane oplockiem podczas uprzywilejowanego procesu naprawczego

Powtarzalny wzorzec LPE pojawia się, gdy uprzywilejowany skaner sprawdza plik kontrolowany przez atakującego, a następnie naprawia go, ponownie otwierając **ścieżkę** , zamiast kontynuować operację za pomocą zweryfikowanych uchwytów. FalconFlank to publicznie dostępny przykład wymierzony w przepływ pracy CrowdStrike Falcon służący do usuwania makr z dokumentów Office; repozytorium deklaruje testy w systemach Windows 11 25H2 i Windows Server 2025 przy włączonej odpowiedniej zasadzie, ale nie podaje numeru CVE, zakresu podatnych kompilacji, ostrzeżenia producenta ani statusu poprawek, dlatego deklarację dotyczącą konkretnego produktu należy traktować jako niezweryfikowaną i zależną od kompilacji.<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>Przebieg wyścigu

1. Utwórz zapisywalne drzewo katalogów, którego końcowa ścieżka względna będzie przydatna w docelowej lokalizacji. W przykładzie użyto ścieżki `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll`, ale początkowo zapisuje się pod nazwą `bcrypt.dll` dokument makr OLE — nie bibliotekę DLL w formacie PE. Wykrywanie oparte na zawartości uruchamia naprawę, a kontrolowana przez atakującego nazwa bazowa zostaje zachowana na potrzeby późniejszego ładowania bocznego.<sup>[[5]](#references)</sup>
2. Otwórz katalogi z szerokim udostępnianiem i flagą `FILE_OPEN_REPARSE_POINT`, a następnie zażądaj asynchronicznego oplocka RH na pliku wyzwalającym, używając `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` i `REQUEST_OPLOCK_INPUT_FLAG_REQUEST`. Poczekaj na zdarzenie operacji nakładanej i użyj jej zakończenia jako sygnału do zmiany ścieżki. Powiadomienie o przerwaniu oplocka RH ma charakter informacyjny, a nie dowodzi, że każda kolidująca operacja jest blokowana, więc możliwość wykorzystania podatności nadal zależy od dokładnej sekwencji otwierania i naprawy stosowanej przez proces docelowy.<sup>[[5]](#references)[[7]](#references)</sup>
3. Po przerwaniu usuń katalog liścia za pomocą `FileDispositionInformationEx` (klasa informacji 64), używając flag usuwania i semantyki POSIX, zamknij jego uchwyt, a następnie ustaw `IO_REPARSE_TAG_MOUNT_POINT` na pustym już katalogu nadrzędnym za pomocą `FSCTL_SET_REPARSE_POINT_EX`. Punkt montowania przekierowuje niezmieniony sufiks do chronionego drzewa, takiego jak `\\SystemRoot\\System32\\WindowsPowerShell`; ustawienie punktu ponownej analizy nie powiedzie się, jeśli katalog nie jest pusty, co wyjaśnia poprzedzający je krok usuwania.<sup>[[5]](#references)[[8]](#references)</sup>
4. Wznów uprzywilejowany przepływ pracy. Jeśli ponownie rozwiąże ciąg znaków bez potwierdzenia, że łańcuch katalogów i obiekt końcowy są tymi samymi, które wcześniej sprawdzono, ta sama logiczna ścieżka prowadzi teraz do katalogu chronionego, wybranego przez atakującego. W przykładzie powodzenie sprawdza się, ponownie otwierając plik `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` z prawem odczytu i zapisu z pierwotnego procesu; pozwala to odróżnić prymityw zapisu z wykorzystaniem zaufanego pełnomocnika od późniejszego etapu wykonania kodu.<sup>[[5]](#references)</sup>
5. Zastąp wynikowy plik prawdziwą biblioteką DLL i uruchom uprzywilejowany program ładujący. PoC używa `CreateTransaction` + `CreateFileTransacted`, obcina plik, mapuje zamiennik o rozmiarze biblioteki DLL, kopiuje plik PE i zatwierdza transakcję; TxF wiąże uchwyt pliku i kolejne operacje oparte na uchwycie z transakcją, ale jest to mechanizm podmiany stosowany po wyścigu, a nie źródło naruszenia granicy uprawnień.<sup>[[5]](#references)[[9]](#references)</sup>
6. Na koniec uruchom istniejące uprzywilejowane zadanie harmonogramu, którego plik wykonywalny sprawdza sąsiednią, podstawioną nazwę pliku. FalconFlank wywołuje `\\Microsoft\\Windows\\Application Experience\\MareBackup`, czeka, aż biblioteka DLL połączy się z `\\??\\pipe\\FALCONFLANK`, a następnie usuwa podstawiony plik. Nie zakładaj, że nazwa zadania sama w sobie przesądza o uzyskanym tokenie — sprawdź uruchomiony proces, ścieżkę modułu, poziom integralności i token w testowanej kompilacji.<sup>[[5]](#references)</sup>

Kluczowe pytanie podczas audytu nie brzmi więc: „czy usługa weryfikuje pierwotną ścieżkę wejściową?”, lecz: „czy każda uprzywilejowana modyfikacja nadal jest powiązana z tymi samymi otwartymi obiektami pliku i katalogu, które zostały zweryfikowane?”. Zachowanie uchwytów między sprawdzeniem a użyciem, otwieranie obiektów podrzędnych względem zaufanego uchwytu katalogu, odrzucanie nieoczekiwanych znaczników reparse i ponowna weryfikacja tożsamości pliku przed modyfikacją zapobiegają tej klasie błędów polegających na podmianie ścieżki.<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>Wykrywanie i analiza PoC

Wykrywanie o wysokiej skuteczności koreluje zmianę przestrzeni nazw z uprzywilejowanym procesem korzystającym z tej przestrzeni: nagłówek OLE pod nazwą biblioteki DLL w tymczasowym drzewie katalogów o nazwie GUID, przerwanie oplocka, usunięcie katalogu liścia w stylu POSIX, utworzenie punktu montowania wskazującego chroniony katalog systemu Windows oraz utworzenie lub modyfikacja pliku o tej samej nazwie poniżej tego katalogu docelowego. W przypadku publicznego przykładu dodaj `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, ręczne uruchomienie `MareBackup` i nazwany potok `FALCONFLANK` jako bardziej szczegółowe punkty odniesienia; żaden z nich sam w sobie nie wystarczy.<sup>[[5]](#references)</sup>

Odtwarzając PoC, uwzględnij trzy błędy obniżające niezawodność w opublikowanym kodzie źródłowym: wywołuje on `FlushFileBuffers` z osadzonym wskaźnikiem tablicy bajtów zamiast z uchwytem pliku, sprawdza nieaktualny `HRESULT` po wywołaniu `GetFolder`, `GetTask` i `Run`, a także stosuje nieograniczone pętle ponawiania prób i oczekiwania przy usuwaniu katalogu, tworzeniu reparse, zdarzeniu oplocka i połączeniu z potokiem.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>Zagadnienia operacyjne

- **Łączenie prymitywów** – Możesz użyć długiej nazwy *na każdym poziomie* łańcucha katalogów, aby jeszcze bardziej zwiększyć opóźnienie, aż do wyczerpania limitu rozmiaru `UNICODE_STRING`.
- **Błędy jednorazowe** – Poszerzone okno czasowe (od dziesiątek mikrosekund do minut) sprawia, że błędy typu „pojedyncze wyzwolenie” stają się realne, jeśli połączy się je z przypięciem do procesora lub wywłaszczaniem wspomaganym przez hipernadzorcę.
- **Skutki uboczne** – Spowolnienie dotyczy wyłącznie złośliwej ścieżki, więc ogólna wydajność systemu pozostaje bez zmian; obrońcy rzadko je zauważą, chyba że monitorują rozrost przestrzeni nazw.
- **Czyszczenie** – Zachowaj uchwyty do każdego utworzonego katalogu/obiektu, aby móc później wywołać `NtMakeTemporaryObject`/`NtClose`. W przeciwnym razie nieograniczone łańcuchy katalogów mogą przetrwać ponowne uruchomienie systemu.
- **Wyścigi systemu plików** – Jeśli podatna ścieżka ostatecznie prowadzi przez NTFS, podczas spowalniania OM możesz założyć oplock (np. za pomocą `SetOpLock.exe` z tego samego zestawu narzędzi) na pliku zaplecza, wstrzymując działanie procesu korzystającego z pliku na dodatkowe milisekundy bez zmiany grafu OM.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>Uwagi dotyczące zabezpieczeń

- Kod jądra korzystający z nazwanych obiektów powinien ponownie zweryfikować stan istotny z punktu widzenia bezpieczeństwa *po* otwarciu obiektu albo pobrać referencję przed sprawdzeniem (eliminując lukę TOCTOU).
- Przed dereferencją nazw kontrolowanych przez użytkownika należy wymusić górne limity głębokości/długości ścieżek OM. Odrzucanie zbyt długich nazw zmusza atakujących do powrotu do okna czasowego liczonego w mikrosekundach.
- Instrumentuj rozrost przestrzeni nazw menedżera obiektów (ETW `Microsoft-Windows-Kernel-Object`), aby wykrywać podejrzane łańcuchy składające się z tysięcy komponentów pod `\BaseNamedObjects`.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Project Zero – techniki eksploatacji systemu Windows: wygrywanie wyścigów warunków przy wyszukiwaniu ścieżek](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (zatwierdzenie be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (zatwierdzenie 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn — FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn — FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn — jak korzystać z systemu plików NTFS z obsługą transakcji](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
