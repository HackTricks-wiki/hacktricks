# Mythic

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="what-is-mythic"></span>Czym jest Mythic?

Mythic to modularny, współpracujący framework typu open source do dowodzenia i kontroli (C2), zaprojektowany z myślą o testach penetracyjnych zespołów red team. Umożliwia operatorom zarządzanie agentami (payloadami) i wdrażanie ich w różnych systemach operacyjnych, w tym Windows, Linux i macOS. Mythic udostępnia interfejs przeglądarkowy do przydzielania zadań wielu operatorom, obsługi plików, zarządzania SOCKS/rpfwd i generowania payloadów.

W przeciwieństwie do monolitycznych frameworków samo repozytorium Mythic **nie** zawiera typów payloadów ani profili C2. Agenty, opakowania i profile C2 są zazwyczaj instalowane jako komponenty zewnętrzne i mogą być aktualizowane niezależnie od głównej części Mythic.

### <span class="translation-source-anchor" id="installation"></span>Instalacja

Aby zainstalować Mythic, postępuj zgodnie z instrukcjami w oficjalnym **[repozytorium Mythic](https://github.com/its-a-feature/Mythic)**. Typowy proces inicjalizacji z katalogu Mythic wygląda następująco:

```bash
sudo make
sudo ./mythic-cli start
```

Jeśli Mythic już działa, zwykle możesz dodać nowego agenta lub profil za pomocą `./mythic-cli install github ...`, a następnie ponownie uruchomić Mythic albo po prostu uruchomić nowy komponent bezpośrednio.

### <span class="translation-source-anchor" id="agents"></span>Agenty

Mythic obsługuje wiele agentów, czyli **payloadów wykonujących zadania w przejętych systemach**. Każdego agenta można dostosować do konkretnych potrzeb i uruchamiać w różnych systemach operacyjnych.

Domyślnie Mythic nie ma zainstalowanych żadnych agentów. Agenty społeczności open source są dostępne w [**https://github.com/MythicAgents**](https://github.com/MythicAgents), a [**tabela funkcji społeczności**](https://mythicmeta.github.io/overview/agent_matrix.html) ułatwia szybkie sprawdzenie obsługiwanych systemów operacyjnych, formatów payloadów, opakowań i profili C2.<sup>[[1]](#references)</sup>

Aby zainstalować agenta z tej organizacji, możesz uruchomić:

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/<agent-name>
sudo ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
sudo -E ./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

Wariant `sudo -E` jest przydatny podczas instalowania z konta innego niż root. Możesz dodawać nowych agentów poprzednim poleceniem, nawet jeśli Mythic już działa.

### <span class="translation-source-anchor" id="c2-profiles"></span>Profile C2

Profile C2 w Mythic określają **sposób komunikacji agentów z serwerem Mythic**. Definiują protokół komunikacyjny, metody szyfrowania i inne ustawienia. Profile C2 można tworzyć i zarządzać nimi za pośrednictwem interfejsu webowego Mythic.

Domyślnie Mythic jest instalowany bez profili, można jednak pobrać profile z repozytorium [**https://github.com/MythicC2Profiles**](https://github.com/MythicC2Profiles), uruchamiając:

```bash
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/<c2-profile>
sudo ./mythic-cli install github https://github.com/MythicC2Profiles/http
```

Aktualne profile istotne dla operatorów, o których warto pamiętać:

- [`http`](https://github.com/MythicC2Profiles/http): podstawowy asynchroniczny ruch GET/POST.
- [`httpx`](https://github.com/MythicC2Profiles/httpx): bardziej elastyczny ruch HTTP z wieloma domenami do połączeń zwrotnych, przełączaniem awaryjnym i rotacją round-robin, niestandardowymi nagłówkami i parametrami zapytania oraz transformacjami wiadomości (`base64`, `base64url`, `xor`, `netbios`, `prepend`, `append`) umieszczanymi w plikach cookie, nagłówkach, parametrach zapytania lub treści.
- [`dynamichttp`](https://github.com/MythicC2Profiles/dynamichttp): kształtowanie wiadomości HTTP sterowane przez JSON/TOML, gdy statyczny profil `http` jest zbyt łatwo rozpoznawalny.

### <span class="translation-source-anchor" id="current-platform-notes"></span>Aktualne uwagi dotyczące platform

- Wiele publicznych agentów i profili jest teraz instalowanych z gotowymi zdalnymi obrazami kontenerów.
  Jeśli rozwidlisz komponent lub wprowadzisz w nim lokalne poprawki, a Mythic nadal będzie używać starego
  zachowania, sprawdź wygenerowane wpisy `.env` dotyczące `*_REMOTE_IMAGE`,
  `*_USE_BUILD_CONTEXT` i `*_USE_VOLUME`; włączenie
  `*_USE_BUILD_CONTEXT="true"` zwykle powoduje, że Mythic przebudowuje obraz na podstawie lokalnego
  kontekstu Docker zamiast po cichu ponownie używać zdalnego obrazu.
- Skrypty przeglądarkowe to jedna z najbardziej przydatnych funkcji Mythica
  dla operatorów: mogą przekształcać surowe wyniki poleceń w tabele, przeglądarki
  zrzutów ekranu, linki do pobierania i wyszukiwania oraz przyciski uruchamiające kolejne
  zadania bezpośrednio z interfejsu. Obecne kompilacje Mythica pozwalają każdemu operatorowi zachować
  własne skrypty, włączać je lub wyłączać globalnie albo dla poszczególnych zadań, a najlepsze wyniki uzyskuje się
  gdy agenci zwracają ustrukturyzowany JSON zamiast zwykłego tekstu. Jest to szczególnie
  przydatne w powtarzalnych procesach związanych z `ls`, `ps`, analizą i przeglądarką plików.<sup>[[4]](#references)[[6]](#references)</sup>
- Nowsze kompilacje Mythica obsługują również interaktywne zadania i wzorce Push C2
  , które ograniczają potrzebę odpytywania za pomocą `sleep 0` podczas operacji intensywnie wykorzystujących PTY/SOCKS/rpfwd
  . Jeśli agent/profil obsługuje tę funkcję, zwykle wiąże się ona z mniejszym obciążeniem
  niż nieustanne odpytywanie serwera tylko po to, by utrzymać działający interaktywny
  kanał.<sup>[[3]](#references)</sup>
- Kompilatory Mythica z obecnej serii 3.4 lepiej uwzględniają kontekst, niż sugerują starsze opracowania
  : parametry kompilacji można teraz grupować lub ukrywać zależnie od wybranego systemu operacyjnego
  lub innych opcji kompilacji, a typy payloadów mogą deklarować, czy obsługują
  wiele profili C2 lub wiele instancji tego samego C2 w jednej kompilacji, a
  odstępstwa dotyczące parametrów C2 pozwalają agentowi ukrywać pola, których faktycznie nie
  obsługuje. Ma to znaczenie, gdy przełączasz się między `http`, `httpx`, `smb`,
  `tcp` i `websocket`, ponieważ bezpieczny i prawidłowy zakres opcji kompilacji nie jest już
  jednym statycznym formularzem.<sup>[[5]](#references)</sup>
- Jeśli tworzysz własną parę agent/profil i nie chcesz używać formatu wiadomości JSON Mythica
  ani domyślnego szyfrowania w przesyłanych danych, użyj
  `translation_container`: Mythic usuwa UUID, przekazuje zaszyfrowany blok danych oraz
  materiał kluczowy do translatora przez gRPC i oczekuje w zamian bajtów w natywnym formacie agenta
  . To właściwy sposób obsługi protokołów binarnych, własnego ramkowania lub
  szyfrowania po stronie agenta bez przepisywania całego serwera.
- Pamiętaj, że połączenia zwrotne powiązane/P2P nie służą wyłącznie do przekazywania zadań. Przepływ
  `get_tasking` w Mythicu może przenosić również odpowiedzi oraz dane `delegates`, `socks`,
  `rpfwd` i `interactive`. W praktyce jedno połączenie zwrotne wychodzące może obsługiwać
  wewnętrzne połączenia zwrotne i kanały przeskoku w tej samej pętli odpytywania; jeśli agenty
  potomne wykonują własne okresowe połączenia zwrotne, `get_delegate_tasks=false` zapobiega
  przypadkowemu pobieraniu przez agenta nadrzędnego zadań oczekujących w kolejce wewnętrznego połączenia zwrotnego.

### <span class="translation-source-anchor" id="wrapper-payloads"></span>Payloady opakowujące

Payloady opakowujące pozwalają zachować tę samą logikę agenta, zmieniając jednocześnie reprezentację na dysku, która jest dostarczana lub utrwalana.

- `service_wrapper`: przekształca inny payload w plik wykonywalny usługi Windows, co przydaje się, gdy ścieżka wykonania wymaga prawidłowego pliku binarnego usługi.
- `scarecrow_wrapper`: opakowuje zgodny kod powłoki loaderem ScareCrow, tworząc pliki wyjściowe uruchamiane przez loader, takie jak EXE/DLL/CPL.

## <span class="translation-source-anchor" id="apollo-agent"></span>[Agent Apollo](https://github.com/MythicAgents/Apollo)

Apollo to agent systemu Windows napisany w C# z użyciem .NET Framework 4.0, przeznaczony do wykorzystania w ofertach szkoleniowych SpecterOps.<sup>[[2]](#references)</sup>

Zainstaluj go za pomocą:

```bash
./mythic-cli install github https://github.com/MythicAgents/Apollo.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes"></span>Informacje o bieżącej kompilacji i profilu

- Apollo może obecnie generować payloady `WinExe`, `Shellcode`, `Service` i `Source`.
- Najczęściej używane profile Apollo to `http`, `httpx`, `smb`, `tcp` i `websocket`.
- `httpx` jest zwykle bardziej elastycznym wyborem, gdy potrzebujesz rotacji domen, obsługi proxy, niestandardowego umieszczania wiadomości i ich przekształcania zamiast starszego, statycznego profilu `http`.
- Apollo to jeden z bardziej rozbudowanych funkcjonalnie agentów społecznościowych; obecnie udostępnia integracje po stronie Mythic, takie jak skrypty przeglądarki, widoki przeglądarki plików i procesów, zrzuty ekranu, rejestrowanie klawiszy, SOCKS, rpfwd, Push C2 i routing P2P.
- Apollo obsługuje payloady opakowujące, takie jak `service_wrapper` i `scarecrow_wrapper`.
- Apollo obsługuje dynamiczne ładowanie poleceń, dzięki czemu możesz ograniczyć początkowy payload do niezbędnego minimum, a później załadować dodatkowe polecenia lub moduły Forge, zamiast kompilować wszystkie funkcje potrzebne po eksploatacji już w pierwszej kompilacji.
- Podczas generowania wyjścia w postaci shellcode'u bieżący builder Apollo udostępnia również wybór formatu Donut (`Binary`, `Base64`, `C`, `Ruby`, `Python`, `Powershell`, `C#`, `Hex`) oraz zachowanie Donut w przypadku obejścia zabezpieczeń (`None`, `Abort on fail`, `Continue on fail`). Przydaje się to, gdy celem jest ponowne opakowanie shellcode'u za pomocą `service_wrapper`, `scarecrow_wrapper` lub własnego loadera.
- `register_file` i `register_assembly` to prymitywy stagingowe dla `execute_assembly`, `execute_pe`, `inline_assembly`, `execute_coff`, `powershell_import` i `powerpick`. W aktualnych kompilacjach Apollo te przygotowane artefakty są buforowane po stronie klienta jako chronione przez DPAPI obiekty AES256.
- Wyniki `ls` i `ps` szczególnie dobrze integrują się ze skryptami przeglądarki Mythic oraz przeglądarką plików i procesów, co znacznie przyspiesza analizę operatora podczas współpracy zespołowej.
- Zadania fork-and-run Apollo dziedziczą ustawienia procesu ofiarnego z
  `spawnto_x86` / `spawnto_x64`, wybór procesu nadrzędnego z `ppid`, a
  następnie używają aktualnie wybranego prymitywu wstrzykiwania. W praktyce oznacza to, że
  dostrajanie OPSEC dla jednego polecenia często wpływa jednocześnie na `execute_assembly`,
  `powerpick`, `mimikatz`, `pth`, `dcsync`, `execute_pe` i `spawn`.
- Obecnie udokumentowane backendy wstrzykiwania Apollo obejmują `CreateRemoteThread`,
  `QueueUserAPC` (w stylu early-bird) oraz `NtCreateThreadEx` za pośrednictwem wywołań systemowych. Przed głośnymi działaniami po eksploatacji użyj
  `get_injection_techniques`, a
  `set_injection_technique`, jeśli chcesz zmienić prymityw, który
  koliduje z celem lub poleceniem, które chcesz uruchomić.
- `blockdlls` wpływa wyłącznie na procesy ofiarne tworzone dla zadań
  po eksploatacji. W połączeniu z mniej podejrzanym celem `spawnto_x64` niż domyślny
  goły `rundll32.exe` jest to jedna z najprostszych zmian po stronie Apollo, które można wprowadzić
  przed uruchomieniem zadań intensywnie wykorzystujących assembly lub PowerShell.

### <span class="translation-source-anchor" id="detection-aware-net-agent-build-pipeline"></span>Świadomy wykrywania potok kompilacji agenta .NET

Fork Apollo uwzględniający wykrywanie należy traktować jako **problem całego systemu kompilacji**, a nie jako końcowy etap `obfuscate.exe`. To studium przypadku uzupełnia ogólne zagadnienia [metodologii omijania AV](av-bypass.md) oraz [narzędzi do inspekcji .NET](../reversing/reversing-tools-basic-methods/README.md): zmiany identyfikatorów przesyłanych przewodem, metadanych IL i pakowania zależności, refleksja oraz zadania kompilowane dynamicznie wyznaczają wspólną granicę zgodności.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="yara-aware-protocol-mutation"></span>Modyfikacja protokołu z uwzględnieniem reguł YARA

Przed zmianą kodu przeanalizuj publiczne reguły dotyczące plików i pamięci. Na przykład reguła Elastic `Multi_Trojan_Mythic_4beb7e17` dopasowuje się, gdy występuje dowolnych **7 z 11** ciągów JSON/akcji Mythic, w tym `task_id`, `post_response`, `c2_profile`, `get_tasking` i `get_delegate_tasks`. Zmiana nazw wystarczającej liczby pól może obejść ten próg, ale są to wartości protokołu, a nie kosmetyczne symbole: agent oraz odpowiadająca mu implementacja serwera/profilu muszą zostać zmienione razem.<sup>[[7]](#references)[[8]](#references)</sup>

Usuwa to tylko jeden zestaw statycznych cech. Częstotliwość meldunków, kształt wiadomości, przepływ zadań i odpowiedzi oraz odtwarzanie ciągów znaków w czasie działania mogą nadal stanowić wskaźniki behawioralne lub pamięciowe; dlatego należy zweryfikować zarówno skompilowany artefakt, jak i przeprowadzony callback, zamiast uznawać czysty wynik skanowania ciągów za sukces.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="merge-before-applying-global-transforms"></span>Scal przed zastosowaniem transformacji globalnych

Osadzanie zasobów za pomocą narzędzi takich jak Costura pozostawia powiązane zestawy jako skompresowane zasoby. Zaciemniacz analizujący wyłącznie moduł zewnętrzny nie uwzględni więc nazw typów ani metadanych tych zestawów; niezależne zaciemnianie każdej biblioteki DLL może natomiast przypisać niezgodne nazwy kontraktom między zestawami. Najpierw scal wyniki kompilacji na poziomie IL (na przykład za pomocą [ILRepack](https://github.com/gluck/il-repack)), a następnie zastosuj jedną mapę zmian nazw do wynikowego modułu.<sup>[[8]](#references)</sup>

```text
agent.exe + dependency DLLs
          -> ILRepack -> merged.exe
          -> dnlib IL/metadata transforms
          -> AsmResolver PE/resource patching
          -> final payload
```

Własny etap może wykorzystywać [dnlib](https://github.com/0xd4d/dnlib) do transformacji zarządzanego kodu IL i metadanych oraz [AsmResolver](https://github.com/Washi1337/AsmResolver) do modyfikowania plików PE i zasobów po zapisie. W analizowanym przypadku wybrane instrukcje `ldstr` zastąpiono wywołaniami deszyfratora z tokenem liczbowym, opartymi na nowym 16-bajtowym kluczu XOR z przesuwaniem, a symbole i przestrzenie nazw zmieniono na wiarygodnie brzmiące nazwy w stylu korporacyjnym zamiast krótkich, kolejnych identyfikatorów. Inne etapy usuwały wybrane atrybuty kompilatora i debuggera, czyściły odwołania do scalania i osadzania, zmieniały nazwy zasobów oraz modyfikowały informacje o wersji. Przy każdej niezależnej kompilacji generuj nowe nazwy, martwy kod i materiał kluczowy: zmiana szyfrogramu usuwa powtarzalne bajty, ale niezmienny deszyfrator lub rozpoznawalny wzorzec transformacji sam w sobie stanowi sygnaturę.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="keep-dynamic-tasks-synchronized-with-the-payload"></span>Synchronizuj zadania dynamiczne z ładunkiem

Apollo może kompilować kod źródłowy zadania po stronie serwera, wysyłać bajty biblioteki DLL i ładować ją za pomocą `Assembly.Load()`. Po zmianie nazw typów publicznych agenta bazowego późniejsze zadania skompilowane z użyciem pierwotnego API nie będą już poprawnie rozwiązywać odwołań. Traktuj wyeksportowaną mapę zmian nazw jako artefakt ABI specyficzny dla ładunku:<sup>[[8]](#references)</sup>

1. Powiąż mapę i kontekst typów z dokładnym identyfikatorem ładunku/kompilacji.
2. Przy każdej kompilacji zadania pobierz tę mapę i przepisz tymczasowe drzewo źródłowe.
3. Przepisuj wyłącznie rozpoznane odwołania do przestrzeni nazw, typów, typów zagnieżdżonych i generycznych, pól oraz właściwości, a następnie kompiluj z użyciem scalonego, zaciemnionego zestawu.
4. Odrzucaj brakujące lub niezgodne mapy przed dostarczeniem zadania i po kompilacji wykonuj test inicjalizacji.

Naiwne globalne zastępowanie jest niebezpieczne, ponieważ identyfikator może występować również w ciągu znaków, deklaracji lokalnej, dostępie do składowej, typie platformy lub niezwiązanej przestrzeni nazw. Jeśli pozostawiasz narzędzie przepisujące tekst lub wyrażenia regularne, jawnie zabezpiecz te konteksty i testuj regresyjnie za każdym razem, gdy zmieni się schemat mapy lub etap zmiany nazw.<sup>[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="make-reflection-contracts-namespace-independent"></span>Uniezależnij kontrakty refleksji od przestrzeni nazw

Kod wyszukujący, który sprawdza `t.FullName.StartsWith("Tasks.")`, uzależnia działanie od przestrzeni nazw i przestaje działać po jej zmianie. Zamiast tego wyszukuj typy na podstawie stabilnej relacji, zachowując nazwy klas poleceń, jeśli mechanizm ich rozsyłania nadal używa `t.Name`:<sup>[[8]](#references)</sup>

```csharp
foreach (Type t in _tasksAsm.GetExportedTypes())
{
    if (t.IsSubclassOf(typeof(Tasking)) && !t.IsAbstract)
        _loadedTaskTypes[t.Name] = t;
}
```

Utrzymuj jawną listę dozwolonych nazw widocznych dla refleksji, pól serializatora, punktów wejścia i interfejsów API między zestawami, których nazw nie wolno zmieniać. Na koniec zdekompiluj wynik za pomocą ILSpy/dnSpy, przeskanuj reprezentacje plikowe i pamięciowe oraz przetestuj wszystkie ścieżki poleceń i ładowania w laboratorium EDR; kompilacja, która uruchamia się poprawnie, nadal może zawierać zadania zepsute przez zmianę nazw lub zachowanie wykrywane dopiero podczas działania.<sup>[[8]](#references)</sup>

Ten agent ma wiele poleceń, dzięki czemu przypomina Beacon z Cobalt Strike, z kilkoma dodatkowymi funkcjami. Obsługuje między innymi:

### <span class="translation-source-anchor" id="common-actions"></span>Typowe działania

- `cat`: wyświetla zawartość pliku
- `cd`: zmienia bieżący katalog roboczy
- `cp`: Skopiuj plik z jednej lokalizacji do innej
- `ls`: Wyświetlanie plików i katalogów w bieżącym katalogu lub określonej ścieżce
- `ifconfig`: Pobieranie informacji o kartach i interfejsach sieciowych
- `netstat`: Pobieranie informacji o połączeniach TCP i UDP
- `pwd`: Wyświetlanie bieżącego katalogu roboczego
- `ps`: Wyświetlanie uruchomionych procesów w systemie docelowym (z dodatkowymi informacjami)
- `jobs`: Wyświetlanie wszystkich uruchomionych zadań związanych z długotrwałym wykonywaniem zadań
- `download`: Pobierz plik z systemu docelowego na komputer lokalny
- `upload`: Wysyłanie pliku z komputera lokalnego do systemu docelowego
- `reg_query`: Odczytywanie kluczy i wartości rejestru w systemie docelowym
- `reg_write_value`: Zapisywanie nowej wartości w określonym kluczu rejestru
- `sleep`: Zmiana interwału uśpienia agenta, który określa, jak często agent łączy się z serwerem Mythic
- I wiele innych — użyj polecenia `help`, aby zobaczyć pełną listę dostępnych poleceń.

### <span class="translation-source-anchor" id="privilege-escalation"></span>Eskalacja uprawnień

- `getprivs`: Włączanie jak największej liczby uprawnień w tokenie bieżącego wątku
- `getsystem`: Otwieranie uchwytu do procesu winlogon i duplikowanie tokenu, co skutecznie podnosi uprawnienia do poziomu SYSTEM
- `make_token`: Tworzenie nowej sesji logowania i przypisywanie jej agentowi, co umożliwia podszywanie się pod innego użytkownika
- `steal_token`: Kradzież tokenu podstawowego z innego procesu, co umożliwia agentowi podszywanie się pod użytkownika tego procesu
- `pth`: Atak Pass-the-Hash umożliwiający agentowi uwierzytelnienie się jako użytkownik przy użyciu jego skrótu NTLM, bez konieczności podawania hasła w postaci jawnej
- `mimikatz`: Uruchamianie poleceń Mimikatz w celu wyodrębniania poświadczeń, skrótów i innych poufnych informacji z pamięci lub bazy danych SAM
- `rev2self`: Przywracanie tokenu agenta do tokenu podstawowego, co skutecznie obniża uprawnienia do pierwotnego poziomu
- `ppid`: Zmiana procesu nadrzędnego dla zadań po eksploatacji poprzez podanie nowego identyfikatora procesu nadrzędnego, co pozwala lepiej kontrolować kontekst wykonywania zadań
- `printspoofer`: Wykonywanie poleceń PrintSpoofer w celu obejścia zabezpieczeń bufora wydruku, co umożliwia eskalację uprawnień lub wykonanie kodu
- `dcsync`: Synchronizuje klucze Kerberos użytkownika z komputerem lokalnym, umożliwiając łamanie haseł offline lub przeprowadzanie dalszych ataków
- `ticket_cache_add`: Dodaje bilet Kerberos do bieżącej sesji logowania lub wskazanej sesji, umożliwiając ponowne użycie biletu lub podszywanie się pod użytkownika

### <span class="translation-source-anchor" id="process-execution"></span>Wykonywanie procesów

- `assembly_inject`: Umożliwia wstrzyknięcie programu ładującego zestaw .NET do zdalnego procesu
- `blockdlls`: Blokuje ładowanie bibliotek DLL niepodpisanych przez Microsoft do zadań po uzyskaniu dostępu
- `execute_assembly`: Wykonuje zestaw .NET w kontekście agenta
- `execute_coff`: Wykonuje plik COFF w pamięci, umożliwiając uruchamianie skompilowanego kodu bezpośrednio w pamięci
- `execute_pe`: Wykonuje niezarządzany plik wykonywalny (PE)
- `keylog_inject`: Wstrzykuje keylogger do innego procesu i przesyła naciśnięcia klawiszy do widoku rejestru klawiszy Mythic
- `screenshot` / `screenshot_inject`: Przechwytuje bieżący pulpit bezpośrednio lub
  przez wstrzyknięcie zestawu do wykonywania zrzutów ekranu do docelowego procesu/sesji
- `get_injection_techniques`: Wyświetla dostępne techniki wstrzykiwania oraz aktualnie wybraną technikę
- `inline_assembly`: Wykonuje zestaw .NET w tymczasowej domenie AppDomain, umożliwiając tymczasowe uruchomienie kodu bez wpływu na główny proces agenta
- `register_assembly`: Rejestruje zestaw .NET do późniejszego wykonania
- `register_file`: Rejestruje plik w pamięci podręcznej agenta do późniejszego użycia z zadaniami `execute_*` lub PowerShell
- `run`: Wykonuje plik binarny w systemie docelowym, używając zmiennej PATH systemu do znalezienia pliku wykonywalnego
- `set_injection_technique`: Zmienia mechanizm wstrzykiwania używany przez zadania po uzyskaniu dostępu
- `shinject`: Wstrzykuje kod powłoki do zdalnego procesu, umożliwiając uruchamianie dowolnego kodu bezpośrednio w pamięci
- `inject`: Wstrzykuje kod powłoki agenta do zdalnego procesu, umożliwiając uruchamianie kodu agenta bezpośrednio w pamięci
- `spawn`: Uruchamia nową sesję agenta w określonym pliku wykonywalnym, umożliwiając wykonanie kodu powłoki w nowym procesie
- `spawnto_x64` i `spawnto_x86`: Zmienia domyślny plik binarny używany w zadaniach po uzyskaniu dostępu na wskazaną ścieżkę zamiast używania `rundll32.exe` bez parametrów, co jest bardzo łatwe do wykrycia.

### <span class="translation-source-anchor" id="mythic-forge"></span>Mityczna Kuźnia

Umożliwia **ładowanie plików COFF/BOF** z Mythic Forge, repozytorium wstępnie skompilowanych ładunków i narzędzi, które można uruchamiać w systemie docelowym. Dzięki wszystkim możliwym do załadowania poleceniom można wykonywać typowe działania w bieżącym procesie agenta jako BOF-y (zwykle z lepszym OPSEC niż przy uruchamianiu osobnego procesu).

Rozpocznij instalację za pomocą:

```bash
./mythic-cli install github https://github.com/MythicAgents/forge.git
```

Następnie użyj `forge_collections`, aby wyświetlić moduły COFF/BOF z Mythic Forge i móc wybrać je oraz załadować do pamięci agenta w celu wykonania. Domyślnie w Apollo dodawane są następujące 2 kolekcje:

- `forge_collections {"collectionName":"SharpCollection"}`
- `forge_collections {"collectionName":"SliverArmory"}`

Po załadowaniu modułu pojawi się on na liście jako kolejne polecenie, na przykład `forge_bof_sa-whoami` lub `forge_bof_sa-netuser`.

W przypadku BOF pamiętaj, że Forge **nie** przekazuje do Apollo jednego ciągu argumentów
 . Mapuje parametry BOF na format typowanej tablicy Mythic, a następnie
 przekazuje je do procedury `execute_coff` w Apollo. Jeśli BOF załadowany przez Forge zachowuje się
 dziwnie, sprawdź oczekiwane typy argumentów BOF i punkt wejścia, zamiast skupiać się wyłącznie na
 wpisanym wierszu polecenia. Pamiętaj też, że nowszy moduł ładujący BOF w Apollo zmienił
 obsługę argumentów w porównaniu ze znacznie starszymi kompilacjami z epoki 2.3.1, więc nieaktualne BOF-y lub
 stare kolekcje mogą zawodzić wyłącznie z powodu zmiany oczekiwań dotyczących serializacji.

### <span class="translation-source-anchor" id="powershell--scripting-execution"></span>Wykonywanie skryptów PowerShell i skryptów

- `powershell_import`: Importuje nowy skrypt PowerShell (.ps1) do pamięci podręcznej agenta, aby można go było później wykonać
- `powershell`: Wykonuje polecenie PowerShell w kontekście agenta, umożliwiając zaawansowane skryptowanie i automatyzację
- `powerpick`: Wstrzykuje zestaw załadowczy PowerShell do procesu ofiarnego i wykonuje polecenie PowerShell (bez rejestrowania PowerShell).
- `psinject`: Wykonuje PowerShell w określonym procesie, umożliwiając uruchamianie skryptów w kontekście innego procesu
- `shell`: Wykonuje polecenie powłoki w kontekście agenta, podobnie jak uruchomienie polecenia w cmd.exe

### <span class="translation-source-anchor" id="lateral-movement"></span>Ruch boczny

- `jump_psexec`: Używa techniki PsExec do przeniesienia się na nowy host, najpierw kopiując plik wykonywalny agenta Apollo (apollo.exe), a następnie go uruchamiając.
- `jump_wmi`: Używa techniki WMI do przeniesienia się na nowy host, najpierw kopiując plik wykonywalny agenta Apollo (apollo.exe), a następnie go uruchamiając.
- `link` i `unlink`: Tworzą i zrywają połączenia P2P (na przykład przez SMB/TCP) między wywołaniami zwrotnymi.
- `wmiexecute`: Wykonuje polecenie w systemie lokalnym lub wskazanym systemie zdalnym za pomocą WMI, z opcjonalnymi danymi uwierzytelniającymi do podszywania się pod użytkownika.
- `net_dclist`: Pobiera listę kontrolerów domeny dla wskazanej domeny, co ułatwia identyfikowanie potencjalnych celów ruchu bocznego.
- `net_localgroup`: Wyświetla grupy lokalne na wskazanym komputerze; jeśli nie podano komputera, używa localhost.
- `net_localgroup_member`: Pobiera informacje o członkostwie w lokalnej grupie na komputerze lokalnym lub zdalnym, umożliwiając enumerację użytkowników należących do określonych grup.
- `net_shares`: Wyświetla udziały zdalne i informacje o możliwości uzyskania do nich dostępu na wskazanym komputerze, co ułatwia identyfikowanie potencjalnych celów ruchu bocznego.
- `socks`: Włącza w sieci docelowej zgodne z SOCKS 5 proxy, umożliwiające tunelowanie ruchu przez przejęty host. Jest zgodne z narzędziami takimi jak proxychains.
- `rpfwd`: Rozpoczyna nasłuchiwanie na wskazanym porcie hosta docelowego i przekazuje ruch przez Mythic do zdalnego adresu IP i portu, umożliwiając zdalny dostęp do usług w sieci docelowej.
- `listpipes`: Wyświetla wszystkie nazwane potoki w systemie lokalnym, które mogą być przydatne do ruchu bocznego lub eskalacji uprawnień poprzez interakcję z mechanizmami IPC.

Informacje o niskopoziomowych mechanizmach wykonywania WMI używanych przez `jump_wmi` lub `wmiexecute` znajdziesz w sekcji [WmiExec](lateral-movement/wmiexec.md). Więcej informacji o metodach pivotingu znajdziesz w sekcji [Tunelowanie i przekierowywanie portów](../generic-hacking/tunneling-and-port-forwarding.md).

### <span class="translation-source-anchor" id="miscellaneous-commands"></span>Różne polecenia
- `help`: wyświetla szczegółowe informacje o konkretnych poleceniach lub ogólne informacje o wszystkich poleceniach dostępnych w agencie.
- `clear`: oznacza zadania jako „wyczyszczone”, aby agenci nie mogli ich pobrać. Możesz podać `all`, aby wyczyścić wszystkie zadania, lub `task Num`, aby wyczyścić konkretne zadanie.  


## <span class="translation-source-anchor" id="poseidon-agent"></span>[Agent Poseidon](https://github.com/MythicAgents/poseidon)

Poseidon to agent napisany w języku Go, kompilowany do plików wykonywalnych dla **systemów Linux i macOS** .

```bash
./mythic-cli install github https://github.com/MythicAgents/poseidon.git
```

### <span class="translation-source-anchor" id="current-buildprofile-notes-1"></span>Informacje o bieżącej kompilacji i profilu

- Bieżące kompilacje Poseidona są przeznaczone dla systemów Linux i macOS oraz architektur `x86_64` i `arm64`.
- Obsługiwane formaty wyjściowe obejmują natywne pliki wykonywalne oraz biblioteki współdzielone, takie jak `dylib` i `so`.
- Poseidon obsługuje `http`, `websocket`, `tcp` i `dynamichttp`, a bieżące konfiguratory udostępniają ustawienia wielu kanałów wyjściowych, takie jak `egress_order`, oraz progi przełączania awaryjnego.
- Metadane bieżących możliwości Poseidona obejmują także skrypty przeglądarkowe, integrację z przeglądarką plików i procesów, interaktywne zarządzanie zadaniami, rejestrowanie naciśnięć klawiszy, zrzuty ekranu, Push C2, SOCKS, rpfwd i P2P, dzięki czemu może on pełnić funkcję rzeczywistego węzła pivotującego w systemach Linux/macOS, a nie tylko prostego zdalnego powłoki.
- Warto sprawdzić opcje kompilacji, takie jak `proxy_bypass` i `garble`, gdy potrzebujesz lepszego zachowania w sieci lub dodatkowego zaciemniania pliku binarnego Go.
- `pty` to jedno z najbardziej przydatnych nowszych poleceń ułatwiających pracę w systemach Linux/macOS
  : otwiera interaktywny PTY i może udostępnić port po stronie Mythica
  , zapewniając pełniejszą obsługę terminala bez konieczności korzystania ze starszego rozwiązania `sleep 0`
  + opartego na obejściu SOCKS.
- Bieżąca dokumentacja Poseidona jest szczególnie interesująca w kontekście działań na macOS: `jxa` wykonuje w pamięci JavaScript for Automation,
  `screencapture` przechwytuje pulpit zalogowanego użytkownika, a `clipboard_monitor` przesyła strumieniowozmiany w schowku, `execute_library` ładuje lokalną bibliotekę dylib i wywołuje z niej
  funkcję, a `libinject` wymusza załadowanie przez zdalny proces biblioteki dylib z dysku
  .
- W przypadku długotrwałych zadań pamiętaj, że Poseidon wykonuje działania po uzyskaniu dostępu
  w gorutynach/wątkach działających współbieżnie, których nie można bezwzględnie zakończyć. Dokumentacja
  wyraźnie zaznacza również, że agent nie ma obecnie wbudowanego
  mechanizmu zaciemniania, dlatego techniki związane z kompilacją i profilem mają większe znaczenie niż w przypadku silnie
  zaciemnionych komercyjnych implantów.

Informacje o działaniach zespołów red team na macOS z użyciem Mythica, nadużywaniu JAMF lub wykorzystaniu MDM jako C2 znajdziesz w sekcji [Testy red team na macOS](../macos-hardening/macos-red-teaming/README.md).

W systemach Linux i macOS dostępnych jest kilka interesujących poleceń:

### <span class="translation-source-anchor" id="common-actions-1"></span>Typowe działania

- `cat`: wyświetla zawartość pliku
- `cd`: zmienia bieżący katalog roboczy
- `chmod`: zmienia uprawnienia pliku
- `config`: Wyświetl bieżącą konfigurację i informacje o hoście
- `cp`: Skopiuj plik z jednej lokalizacji do innej
- `curl`: Wykonaj pojedyncze żądanie internetowe z opcjonalnymi nagłówkami i metodą
- `upload`: Prześlij plik do celu
- `download`: Pobierz plik z systemu docelowego na komputer lokalny
- I wiele więcej

### <span class="translation-source-anchor" id="search-sensitive-information"></span>Wyszukiwanie informacji wrażliwych

- `triagedirectory`: Znajdź interesujące pliki w katalogu na hoście, takie jak pliki zawierające dane wrażliwe lub poświadczenia.
- `getenv`: Pobierz wszystkie bieżące zmienne środowiskowe.

### <span class="translation-source-anchor" id="macos-specific-tradecraft"></span>Techniki charakterystyczne dla macOS

- `jxa`: Wykonuj JavaScript for Automation w pamięci za pomocą `OSAScript`, co jest
  przydatne podczas natywnego posteksploatacyjnego działania w macOS bez zapisywania oddzielnych plików
  skryptów.
- `clipboard_monitor`: Monitoruj schowek i zgłaszaj zmiany do Mythic,
  co przydaje się w scenariuszach kradzieży poświadczeń lub tokenów opartych na kopiowaniu i wklejaniu.
- `screencapture`: Przechwyć pulpit użytkownika w systemie macOS.
- `execute_library`: Załaduj bibliotekę dylib z dysku i wywołaj określoną wyeksportowaną funkcję.
- `libinject`: Wstrzyknij kod powłoki, który wymusza załadowanie biblioteki dylib z dysku przez inny proces macOS.
- `persist_launchd`: Utwórz mechanizm trwałości LaunchAgent / LaunchDaemon bezpośrednio z agenta.

### <span class="translation-source-anchor" id="move-laterally"></span>Przemieszczanie się w sieci

- `ssh`: Połącz się przez SSH z hostem przy użyciu wskazanych poświadczeń i otwórz PTY bez uruchamiania ssh.
- `sshauth`: Połącz się przez SSH z określonymi hostami przy użyciu wskazanych poświadczeń. Możesz też użyć tego polecenia, aby wykonać określone polecenie na zdalnych hostach przez SSH lub skopiować pliki za pomocą SCP.
- `link_tcp`: Połącz się z innym agentem przez TCP, umożliwiając bezpośrednią komunikację między agentami.
- `link_webshell`: Połącz się z agentem za pomocą profilu P2P webshell, aby uzyskać zdalny dostęp do jego interfejsu internetowego.
- `rpfwd`: Uruchom lub zatrzymaj przekierowanie portów wstecznych, aby uzyskać zdalny dostęp do usług w sieci docelowej.
- `socks`: Uruchom lub zatrzymaj serwer proxy SOCKS5 w sieci docelowej, aby tunelować ruch przez przejęty host. Zgodne z narzędziami takimi jak proxychains.
- `portscan`: Skanuj hosty w poszukiwaniu otwartych portów, aby znaleźć potencjalne cele dalszego przemieszczania się w sieci lub kolejnych ataków.

### <span class="translation-source-anchor" id="process-execution-1"></span>Wykonywanie procesów

- `shell`: Wykonuje pojedyncze polecenie powłoki za pośrednictwem /bin/sh, umożliwiając bezpośrednie wykonywanie poleceń w systemie docelowym.
- `run`: Uruchamia polecenie z pliku na dysku wraz z argumentami, umożliwiając wykonywanie plików binarnych lub skryptów w systemie docelowym.
- `pty`: Otwiera interaktywny PTY, umożliwiając bezpośrednią interakcję z powłoką w systemie docelowym.

## <span class="translation-source-anchor" id="sage-supervised-tasking-through-mythic"></span>Sage: nadzorowane zlecanie zadań przez Mythic

[Sage](https://github.com/MythicAgents/sage) to kontener czatu Mythic, a nie implant ani narzędzie do uzyskiwania początkowego dostępu. Wymaga Mythic w wersji 4.0.15 lub nowszej oraz danych uwierzytelniających dostawcy modelu albo punktu końcowego zgodnego z OpenAI. Działania na celach wymagają również aktywnego połączenia zwrotnego ładunku. Zainstaluj Sage z katalogu Mythic, utwórz kanał czatu z modelem `Sage` i skonfiguruj model oraz dane uwierzytelniające. Zacznij w trybie tylko do odczytu `conversation`; przejdź do trybu `supervised` dopiero wtedy, gdy będziesz gotowy zatwierdzać zadania.<sup>[[9]](#references)[[10]](#references)</sup>

```bash
sudo ./mythic-cli install github https://github.com/MythicAgents/sage
```

W przypadku autoryzowanej operacji AD z jasno określonym celem zastosuj następujący przebieg pracy:<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

1. Potwierdź, że docelowe połączenie zwrotne jest aktywne. Połącz BloodHound, jeśli Sage ma wyszukiwać [ścieżki ataku](active-directory-methodology/bloodhound.md); nadzorowany czat może działać bez niego. Możliwość `collect-graph` zbiera dane katalogowe przez połączenie zwrotne i importuje je do BloodHound, ale automatyczne zbieranie wymaga obsługiwanego profilu ładunku. Udokumentowane profile to Apollo i Merlin; tylko Apollo został zweryfikowany pod kątem działania na żywo.
2. Ustaw kanał na `supervised` i użyj `/goal <scoped objective>`, aby zachować cel między żądaniami. W przypadku bezpośredniego zadania sprawdź połączenie zwrotne, polecenie i argumenty na karcie zatwierdzania Mythic. Karta możliwości może zatwierdzać kilka zadań Mythic, które składają się na daną możliwość, więc przed akceptacją sprawdź jej zakres. Odrzucenie pomija tę czynność; opcja Respond przekazuje wskazówki dotyczące nowej propozycji.
3. Sprawdzaj `/state` po każdym kroku. Sage oznacza możliwość jako zrealizowaną tylko wtedy, gdy weryfikator może powiązać ją z wynikami zadań Mythic, plikami, poświadczeniami lub rejestrami połączeń zwrotnych albo z danymi BloodHound zebranymi przez ładunek. Wiersz oczekujący na przetworzenie nie spełnia warunku wstępnego późniejszej możliwości. Jeśli zatwierdzone zadanie osiągnie termin oczekiwania bez potwierdzonego wyniku, przed zatwierdzeniem ponowienia sprawdź identyfikator zadania Mythic; wynik nadal jest nieznany.

Sage wykrywa zainstalowane agenty i ich schematy poleceń bezpośrednio w Mythic, zamiast wymagać określonego ładunku do zadań bezpośrednich. Sprawdza proponowane polecenie pod kątem poleceń załadowanych dla danego połączenia zwrotnego i schematu parametrów. Automatyczne możliwości nadal zależą od adapterów właściwych dla danego ładunku; wykrycie polecenia nie oznacza, że każda możliwość działa z danym agentem.<sup>[[9]](#references)[[10]](#references)</sup> Zmiana schematu lub powiązania zarejestrowanego pliku wstrzymuje bezpośrednie zadanie do czasu ponownego zatwierdzenia. Token kanału wymaga również odpowiedniego zakresu Mythic (`task.write`, na przykład do zadań), w przeciwnym razie chronione narzędzie zostanie wyłączone.<sup>[[9]](#references)[[11]](#references)</sup>

Warstwa możliwości Sage wybiera działania na podstawie obserwowanego stanu Mythic i BloodHound, a ich skutki rejestruje dopiero po weryfikacji. Możliwości `gpo-controlled-system-exec`, `adcs-esc-certificate-enroll` i `dcsync-account` nadal wymagają odpowiedniego dostępu; nie zastępują podstawowych wymagań dotyczących [nadużycia GPO](active-directory-methodology/acl-persistence-abuse/#sharpgpoabuse---abuse-gpo), [AD CS](active-directory-methodology/ad-certificates.md) ani [DCSync](active-directory-methodology/dcsync.md).<sup>[[9]](#references)[[11]](#references)</sup>

W przypadku działań korzystających z narzędzi umieść zatwierdzony plik binarny w katalogu Sage `Payload_Type/sage/tools/`. Polecenie `/tools staged` wyświetla dostępne pliki. W trybie nadzorowanym Sage może umieścić brakujący plik w magazynie plików operacji Mythic za pomocą `file.write`, bez osobnej karty zatwierdzenia; nie powoduje to przesłania pliku do połączenia zwrotnego ani jego uruchomienia na celu. Późniejsze zadanie połączenia zwrotnego wymaga zatwierdzenia.<sup>[[9]](#references)[[11]](#references)</sup>

Tryb `auto` eliminuje konieczność zatwierdzania poszczególnych działań i był testowany wyłącznie w laboratorium GOAD. Cel kanału w trybie `supervised` **nie** eliminuje konieczności zatwierdzania.<sup>[[9]](#references)[[10]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Macierz funkcji agentów społeczności Mythic](https://mythicmeta.github.io/overview/agent_matrix.html)
- [2] [Plik README Apollo](https://github.com/MythicAgents/Apollo/blob/master/README.md)
- [3] [Najważniejsze nowości w Mythic v3.2: interaktywne zadania, Push C2 i dynamiczna przeglądarka plików](https://posts.specterops.io/mythic-v3-2-highlights-interactive-tasking-push-c2-and-dynamic-file-browser-7035065e2b3d)
- [4] [Skrypty przeglądarki — dokumentacja Mythic](https://docs.mythic-c2.net/operational-pieces/browser-scripts)
- [5] [Zmiany w Mythic 3.3->3.4](https://docs.mythic-c2.net/updating/mythic-3.3-greater-than-3.4-updates)
- [6] [Nowe możliwości Mythic usprawniające działania zespołów red team: skrypty przeglądarki](https://specterops.io/blog/2025/08/21/transforming-red-team-ops-with-mythics-hidden-gems-browser-scripting/)
- [7] [Elastic protections-artifacts: reguły YARA Multi_Trojan_Mythic](https://github.com/elastic/protections-artifacts/blob/main/yara/rules/Multi_Trojan_Mythic.yar)
- [8] [Od forka do frameworka: czego nauczyła nas modyfikacja Apollo o infiltracji agentów](https://bishopfox.com/blog/from-fork-to-framework-what-modifying-apollo-taught-us-about-agent-invasion)
- [9] [Plik README Sage](https://github.com/MythicAgents/sage)
- [10] [Sage: sztuczna inteligencja do operacji typu assumed breach, wbudowana w Mythic](https://specterops.io/blog/2026/11/10/sage-ai-for-assumed-breach-operations-built-into-mythic/)
- [11] [Dokumentacja narzędzi i możliwości Sage](https://github.com/MythicAgents/sage/blob/main/docs/reference/TOOLS_AND_CAPABILITIES.md)
