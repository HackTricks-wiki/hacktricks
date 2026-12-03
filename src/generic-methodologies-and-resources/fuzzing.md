# <span class="translation-source-anchor" id="fuzzing-methodology"></span>Metodologia fuzzingu

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mutational-grammar-fuzzing-coverage-vs-semantics"></span>Fuzzing mutacyjny gramatyki: pokrycie a semantyka

W **mutacyjnym fuzzingu gramatyki** wejścia są modyfikowane z zachowaniem **zgodności z gramatyką**. W trybie sterowanym pokryciem jako ziarna korpusu zapisywane są tylko próbki, które wywołują **nowe pokrycie** . W przypadku **celów językowych** (parserów, interpreterów, silników) może to pomijać błędy wymagające **łańcuchów semantycznych/przepływu danych** , w których wynik jednej konstrukcji staje się wejściem kolejnej.<sup>[[1]](#references)</sup>

**Tryb awarii:** fuzzer znajduje ziarna, które osobno testują `document()` i `generate-id()` (lub podobne elementy prymitywne), ale **nie zachowuje łańcuchowego przepływu danych**, więc próbka „bliższa błędu” zostaje odrzucona, ponieważ nie zwiększa pokrycia. Przy **co najmniej 3 zależnych krokach** losowe rekombinacje stają się kosztowne, a informacja zwrotna o pokryciu nie ukierunkowuje wyszukiwania.<sup>[[1]](#references)</sup>

**Wniosek:** w przypadku gramatyk z licznymi zależnościami warto rozważyć **połączenie faz mutacyjnych i generatywnych** lub ukierunkować generowanie na wzorce **łączenia funkcji w łańcuch** (a nie tylko na pokrycie).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="corpus-diversity-pitfalls"></span>Pułapki związane z różnorodnością korpusu

Mutacje sterowane pokryciem działają **zachłannie**: próbka zapewniająca nowe pokrycie jest od razu zapisywana, często z dużymi niezmienionymi fragmentami. Z czasem korpusy stają się zbiorem **niemal identycznych duplikatów** o małej różnorodności strukturalnej. Agresywna minimalizacja może usunąć przydatny kontekst, dlatego praktycznym kompromisem jest **minimalizacja uwzględniająca gramatykę** , która **kończy się po osiągnięciu minimalnego progu tokenów** (ogranicza szum, zachowując wystarczającą strukturę otoczenia, by ułatwić mutacje).<sup>[[1]](#references)</sup>

Praktyczna zasada dotycząca korpusu w fuzzingu mutacyjnym brzmi: **zamiast dużego zbioru niemal identycznych duplikatów wybieraj niewielki zestaw zróżnicowanych strukturalnie ziaren maksymalizujących pokrycie** . W praktyce zwykle oznacza to, co następuje.<sup>[[1]](#references)[[3]](#references)</sup>

- Zacznij od **próbek z rzeczywistego świata** (publicznych korpusów, danych z crawlowania, przechwyconego ruchu, zestawów plików z ekosystemu danego celu).
- Ogranicz ich zbiór za pomocą **minimalizacji korpusu opartej na pokryciu** , zamiast zachowywać każdą poprawną próbkę.
- Ziarna powinny być **wystarczająco małe** , by mutacje trafiały w istotne pola, zamiast zużywać większość cykli na nieistotne bajty.
- Ponownie przeprowadź minimalizację korpusu po istotnych zmianach w środowisku testowym lub instrumentacji, ponieważ „najlepszy” korpus zmienia się wraz ze zmianą osiągalności.

## <span class="translation-source-anchor" id="large-generated-programs-and-timeout-bias"></span>Duże generowane programy i wpływ limitu czasu

W fuzzingu kompilatorów i interpreterów wejście może wymagać przekroczenia **progu rozmiaru wygenerowanego kodu** , a nie uruchomienia nowej gałęzi parsera. W [przykładzie przesunięcia procedury obsługi wyjątków w V8](../binary-exploitation/chrome-exploiting.md#exception-handler-offsets-narrower-than-maximum-bytecode-size) poprawny przypadek testowy wymagał ponad 256 MiB kodu bajtowego, zanim znaczenie nabrało skrócone przesunięcie procedury obsługi. Powtarzane konstrukcje `yield*` mogły doprowadzić do osiągnięcia tej granicy, ale kompilacja przypadku testowego trwała kilka sekund w kompilacji debugowej. Preferowanie małych wejść i krótkie limity czasu wykonania mogą niekorzystnie wpływać na tę klasę przypadków, nawet przy wysokim pokryciu gramatyki. Podczas audytu spakowanych przesunięć lub innych metadanych zależnych od długości warto rozpatrywać osobno progi rozmiaru i zasady limitów czasu; ta wskazówka dotycząca kampanii jest wnioskiem wyciągniętym z opisanego trybu awarii.<sup>[[29]](#references)</sup>

## <span class="translation-source-anchor" id="comparison-aware-mutation-for-magic-values"></span>Mutacje uwzględniające porównania dla wartości magicznych

Częstym powodem, dla którego fuzzery przestają robić postępy, nie jest składnia, lecz **trudne porównania**: magiczne bajty, sprawdzanie długości, ciągi wyliczeń, sumy kontrolne lub wartości sterujące wyborem parsera, chronione przez `memcmp`, tablice switch albo kaskadowe porównania. Czysto losowe mutacje marnują cykle na zgadywanie tych wartości bajt po bajcie.

W przypadku takich celów użyj **śledzenia porównań** (na przykład `CMPLOG` z AFL++ lub przepływów pracy w stylu Redqueen), aby fuzzer mógł obserwować operandy nieudanych porównań i ukierunkowywać mutacje na wartości, które je spełniają.<sup>[[3]](#references)</sup>

```bash
./configure --cc=afl-clang-fast
make
cp ./target ./target.afl

make clean
AFL_LLVM_CMPLOG=1 ./configure --cc=afl-clang-fast
make
cp ./target ./target.cmplog

afl-fuzz -i in -o out -c ./target.cmplog -- ./target.afl @@
```

**Uwagi praktyczne:**

- Jest to szczególnie przydatne, gdy cel blokuje dostęp do głębszej logiki za pomocą **sygnatur plików**, **czasowników protokołu**, **znaczników typów** lub **bitów funkcji zależnych od wersji**.
- Połącz to ze **słownikami** utworzonymi na podstawie rzeczywistych próbek, specyfikacji protokołu lub dzienników debugowania. Niewielki słownik zawierający tokeny gramatyki, nazwy fragmentów, czasowniki i separatory często jest cenniejszy niż ogromna, ogólna lista słów.
- Jeśli cel wykonuje wiele kolejnych sprawdzeń, najpierw rozwiąż najwcześniejsze porównania „magiczne”, a następnie ponownie zminimalizuj wynikowy korpus, aby kolejne etapy zaczynały od już poprawnych prefiksów.

## <span class="translation-source-anchor" id="fuzzing-file-apis-that-hide-a-filename-language"></span>Testowanie fuzzingowe API plików, które ukrywają język nazw plików

Parametr o nazwie `filename`, `path` lub `URL` może być punktem wejścia do interpretera, a nie zwykłym wyszukiwaniem pliku. Na przykład składnia rozszerzonych nazw plików CFITSIO (EFS) przetwarza selektory w nawiasach kwadratowych, wyrażenia dotyczące wierszy i pikseli, obliczane kolumny, histogramy i przekształcenia, zanim zwróci otwarty obiekt; niektóre formy tworzą również kopie tymczasowe. Podczas mapowania powierzchni ataku sklasyfikuj każde API otwierania/importowania jako **ścieżkę literalną** lub **ścieżkę interpretowaną**, a następnie testuj fuzzingiem produkcyjny punkt wejścia, z którego faktycznie korzystają aplikacje.<sup>[[20]](#references)[[22]](#references)</sup>

Informacje o wynikających z tego mechanizmach SSRF, kopiowania plików i obsługi protokołów — oraz o bezpieczniejszych API ścieżek literalnych — znajdziesz w artykule [Mini-języki nazw plików jako mechanizmy SSRF i operacji na plikach](../pentesting-web/ssrf-server-side-request-forgery/index.html#filename-mini-languages-as-ssrffile-primitives-cfitsio-efs).<sup>[[20]](#references)</sup>

### <span class="translation-source-anchor" id="keep-the-backing-object-separate-from-the-fuzzed-program"></span>Oddziel obiekt bazowy od fuzzowanego programu

Gdy gramatyka jest zawarta w sufiksie nazwy pliku, mutowanie wyłącznie bajtów wskazywanego pliku nie pozwala przetestować parsera. Zamiast tego niewielki harness może odczytać pojedynczy przypadek testowy jako ciąg znaków i przekazać go do API otwierania interpretującego nazwę; kampania CFITSIO dotarła do większości parserów i ewaluatorów EFS, wywołując `fits_open_file()` w trybie tylko do odczytu. Przechowuj poprawne pliki bazowe osobno, aby mutacje mogły skupiać się na języku selektorów i wyrażeń, zamiast nieustannie uszkadzać ścieżkę bazową.<sup>[[22]](#references)</sup>

Używaj ziaren, z których każde dociera do innej rodziny gramatycznej, a następnie utwórz zwięzły słownik zarówno na podstawie specyfikacji, jak i kodu leksera/parsera. Jeśli pokrycie przestaje rosnąć, a dane wejściowe wielokrotnie kończą się w tej samej ścieżce błędu składni, zachowaj poprawne prefiksy i dodaj separatory, operatory, słowa kluczowe, nazwy funkcji oraz przykładowe nazwy pól, zamiast jedynie wydłużać czas losowych mutacji.<sup>[[22]](#references)</sup>

Uruchom harness ze słownikiem gramatyki, na przykład:<sup>[[3]](#references)[[22]](#references)</sup>

```bash
afl-fuzz -i filename-seeds -o out -x filename-language.dict -- ./filename-harness @@
```

### <span class="translation-source-anchor" id="contain-read-only-harness-side-effects"></span>Ogranicz skutki uboczne harnessu „tylko do odczytu”

Flaga biblioteki oznaczająca tryb tylko do odczytu nie gwarantuje, że przypadek testowy nie wywoła skutków ubocznych: język nazw plików może przepisać dane wejściowe, utworzyć pliki wyjściowe lub utworzyć obiekty tymczasowe. Kampania CFITSIO początkowo niszczyła pliki ziaren i pozostawiała nieoczekiwane pliki w różnych miejscach systemu plików, dlatego konieczne było sprzątanie i izolacja.<sup>[[22]](#references)</sup>

- Przydziel każdemu procesowi roboczemu tymczasowy katalog roboczy i prywatny katalog plików tymczasowych.
- Udostępniaj kopie kanonicznych plików bazowych; nigdy nie pozwalaj celowi modyfikować jedynej kopii korpusu.
- Wyłącz dostęp do sieci, chyba że docelowym obszarem są zdalne backendy, i ogranicz zapisywalne ścieżki za pomocą kontenera, przestrzeni nazw montowań lub równoważnej piaskownicy.
- Resetuj katalog po każdym uruchomieniu lub partii zadań workera i traktuj nieoczekiwane zmiany w systemie plików jako dodatkowe ustalenia.

### <span class="translation-source-anchor" id="crash-to-patch-to-fuzz-loop"></span>Pętla: awaria–poprawka–fuzzing

Pogrupuj awarie przed naprawą, aby tysiące artefaktów nie przerodziły się w tysiące zadań związanych z poprawkami. W ocenie CFITSIO AFLTriage zredukował początkowy zbiór awarii do kilku przyczyn źródłowych; wynikający z niej komunikat dotyczący bezpieczeństwa opisuje odrębne błędy, w tym nieprawidłowe sprawdzanie rozmiaru bufora docelowego, nieaktualne wskaźniki po `realloc()`, błędy arytmetyczne oraz niebezpieczne ścieżki czyszczenia w parserze.<sup>[[21]](#references)[[22]](#references)</sup>

1. Zminimalizuj reprezentatywne dane wejściowe dla każdego klastra i odtwórz awarię z użyciem AddressSanitizer.
2. Zapisz dokładnie, która operacja dostępu zawiodła, jej lokalizację w kodzie źródłowym, historię alokacji i zwalniania pamięci oraz stan parsera, który doprowadził do naruszenia niezmiennika.
3. Zastosuj jedną, ściśle ograniczoną poprawkę kandydującą i przebuduj program z użyciem tej samej instrumentacji pokrycia i sanitizera.
4. Odtwórz pierwotny przypadek wywołujący awarię **oraz wszystkie dane wejściowe z jego klastra**; włącz też wykrywanie wycieków, ponieważ poprawka dotycząca bezpieczeństwa pamięci może naruszyć zasady zarządzania własnością na ścieżce obsługi błędu.
5. Uruchom testy funkcjonalne na rzeczywistych plikach, a następnie wznów fuzzing z użyciem zgromadzonej kolejki (lub zaimportuj ją ponownie, jeśli silnik wymaga nowego katalogu wyjściowego po zmianie pliku binarnego).
6. Powtarzaj: usunięcie pierwszej, powierzchownej awarii często pozwala istniejącym ziarnom przejść do głębszego stanu parsera.

LLM może przyspieszyć krok 2 i przygotować szkic poprawki w kroku 3, jeśli otrzyma dane wejściowe wywołujące awarię, raport sanitizera, uprząż testową i odpowiedni kod źródłowy, ale jego poprawka pozostaje niezaufana. O jej przyjęciu decydują ponowne uruchomienie z użyciem sanitizera i bramki regresyjne — nie wyjaśnienie modelu.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="richer-feedback-when-edge-coverage-collapses-different-paths"></span>Bogatsze informacje zwrotne, gdy pokrycie krawędzi nie rozróżnia różnych ścieżek

Standardowe pokrycie krawędzi nie pozwala odróżnić dwóch wykonań, które przechodzą przez ten sam podprogram pomocniczy, lecz mają różnych wywołujących lub różne kombinacje gałęzi wewnątrz funkcji. Ma to znaczenie we współdzielonych dekoderach, dyspozytorach protokołów i funkcjach pomocniczych interpreterów, gdzie **ścieżka** prowadząca do krawędzi decyduje o aktywnym stanie. Naive śledzenie każdego kontekstu wywołania również jest ryzykowne: mapa pokrycia i kolejka mogą gwałtownie urosnąć. Dlatego badania nad fuzzingiem uwzględniającym kontekst zalecają doprecyzowywanie tylko obiecujących kontekstów, zamiast traktowania całego grafu wywołań jako zależnego od kontekstu.<sup>[[14]](#references)</sup>

Najnowsze kompilacje AFL++ zapewniają **pokrycie ścieżek w funkcji według algorytmu Ball-Larusa** oprócz standardowego pokrycia krawędzi. Przypisują cechę każdej ścieżce acyklicznej przebiegającej przez funkcję; krawędzie powrotne pętli są usuwane, więc te informacje zwrotne rozróżniają kombinacje gałęzi, ale **nie liczbę iteracji pętli**. Zacznij od łagodnego poziomu `1`, a następnie stosuj bardziej rygorystyczne tryby tylko do podejrzanego kodu parsera lub maszyny stanów, ponieważ liczba ścieżek może rosnąć wykładniczo.<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-fast
export CXX=afl-clang-fast++
export AFL_LLVM_PATH=1                 # 1=relaxed, 2=restricted, 3=strict
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

W przypadku funkcji pomocniczej wywoływanej z wielu miejsc istotnych z punktu widzenia bezpieczeństwa tryb LTO może łączyć każdą ścieżkę funkcji z jej bezpośrednim miejscem wywołania:<sup>[[13]](#references)</sup>

```bash
make clean
export CC=afl-clang-lto
export CXX=afl-clang-lto++
export AFL_LLVM_LTO_CALLER=1
export AFL_LLVM_LTO_PATH=1
./configure
make -j"$(nproc)"
afl-fuzz -i in -o out -- ./target @@
```

**Wskazówki dotyczące kampanii:** stosuj bogatsze informacje zwrotne z rozwagą i monitoruj ich koszt pod względem mapy pokrycia oraz kolejki.<sup>[[13]](#references)[[14]](#references)</sup>

- Uruchom równolegle instancję korzystającą ze zwykłego pokrycia krawędzi; bogatsze informacje zwrotne są przydatne tylko wtedy, gdy dodatkowy koszt mapy i kolejki nie obniża liczby wykonań na sekundę.
- Użyj `AFL_LLVM_ALLOWLIST`, aby ograniczyć instrumentację ścieżek i wywołujących, gdy dużą część mapy zajmują rozbudowane biblioteki oparte na szablonach lub ogólny kod narzędziowy.
- Funkcje z nadmierną liczbą ścieżek acyklicznych mogą być pomijane przez AFL++; ostrzeżenia podczas kompilacji wskazują, że cel wymaga umieszczenia na liście dozwolonych albo mniej restrykcyjnego poziomu.
- Pokrycie wywołującego i ścieżki obsługuje tylko jeden poziom wywołującego. Nie łącz go z głębszymi stosami kontekstu.
- Identyfikatory ścieżek mogą się zmieniać między głównymi wersjami LLVM. Na czas kampanii korzystaj ze stałego łańcucha narzędzi i nie synchronizuj korpusów opartych na PATH tak, jakby ich identyfikatory funkcji były stabilne między kompilacjami.
- Te informacje zwrotne uzupełniają `CMPLOG`: śledzenie porównań rozstrzyga, **jaka wartość przechodzi przez warunek ochronny**, natomiast informacje o ścieżkach i wywołujących zachowują wiedzę o tym, **która trasa i kombinacja gałęzi doprowadziły do tego miejsca**.

## <span class="translation-source-anchor" id="stateful-fuzzing-sequences-are-seeds"></span>Testowanie rozmyte systemów stanowych: sekwencje są ziarnami

W przypadku **protokołów**, **uwierzytelnionych przepływów pracy** i **wieloetapowych parserów** interesującą jednostką często nie jest pojedynczy blok danych, lecz **sekwencja komunikatów**. Połączenie całego przebiegu w jeden plik i ślepe modyfikowanie go jest zwykle nieefektywne, ponieważ tester rozmyty modyfikuje wszystkie kroki jednakowo, nawet jeśli tylko późniejszy komunikat dociera do podatnego stanu.<sup>[[4]](#references)</sup>

Skuteczniejszym podejściem jest traktowanie **samej sekwencji jako ziarna** i wykorzystywanie **obserwowalnego stanu** (kodów odpowiedzi, stanów protokołu, faz parsera, zwracanych typów obiektów) jako dodatkowych informacji zwrotnych.<sup>[[4]](#references)</sup>

- Zachowuj **poprawne komunikaty prefiksu** bez zmian i skupiaj modyfikacje na komunikacie **sterującym przejściem** .
- Buforuj identyfikatory i wartości generowane przez serwer z poprzednich odpowiedzi, jeśli zależy od nich następny krok.
- Zamiast modyfikować cały zserializowany przebieg jako nieprzezroczysty blok, wybieraj modyfikowanie i łączenie poszczególnych komunikatów.
- Jeśli protokół udostępnia znaczące kody odpowiedzi, wykorzystuj je jako **tani wyrocznię stanu** , aby nadawać priorytet sekwencjom, które prowadzą dalej.

Z tego samego powodu błędy związane z uwierzytelnianiem, ukryte przejścia czy błędy parsera występujące „dopiero po uzgodnieniu” często umykają standardowemu testowaniu rozmytemu plików: tester musi zachować **kolejność, stan i zależności**, a nie tylko strukturę.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="android-binder-multi-client-driver-fuzzing"></span>Android Binder: testowanie rozmyte sterownika z wieloma klientami

Wysokie pokrycie krawędzi nadal może nie wykryć błędów sterownika IPC, ponieważ pokrycie nie opisuje **własności obiektów, liczników referencji, oczekujących komunikatów, kolejności czyszczenia ani przeplotów wątków**. Strona [Wewnętrzne mechanizmy Android Binder IPC](../binary-exploitation/linux-kernel-exploitation/android-binder-ipc-internals-kernel-vulnerability-research.md) omawia model obiektów sterownika; ten przykład skupia się na sterowniku testowym. Android Binder to przydatny model: dotarcie zarówno do ścieżek alokacji, jak i zwalniania nie wystarczy, jeśli tester nie potrafi doprowadzić do tego, by wiele procesów operowało na tym samym obiekcie jądra w wymaganej kolejności.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="model-the-protocol-not-isolated-ioctl-buffers"></span>Modeluj protokół, a nie odizolowane bufory `ioctl`

Reprezentuj przypadek testowy jako uporządkowaną gramatykę: **tożsamość klienta + operacja + ustrukturyzowane argumenty**. Fuzzer Binder LKL korzysta z protobuf i `libprotobuf-mutator`, z jednym trwałym klientem menedżera kontekstu i dwoma zwykłymi klientami. Semantyczny sterownik testowy zachowuje następnie zależności, które ślepa modyfikacja bajtów by zniszczyła.<sup>[[15]](#references)</sup>

- Buforuj wartości zwracane przez wcześniejsze operacje. Na przykład `BC_FREE_BUFFER` musi ponownie użyć wskaźnika bufora transakcji zwróconego przez wcześniejsze wywołanie `ioctl`.
- Generuj poprawne domyślne odpowiedzi, aby transakcje synchroniczne mogły się zakończyć, a późniejsze operacje pozostały osiągalne.
- Odrzucaj niemożliwe przejścia, takie jak transakcje do samego siebie lub wiele oczekujących transakcji skierowanych do tego samego celu.
- Pozostaw stan inicjalizacji singletona poza resetowaniem wykonywanym dla każdego wejścia. Binder dopuszcza tylko jedną rejestrację `BINDER_SET_CONTEXT_MGR` podczas uruchamiania, więc wielokrotne niszczenie i odtwarzanie tego klienta sprawiłoby, że kolejne wejścia byłyby nieprawidłowe.

Przydatny wzorzec do badania wyścigów związanych z czasem życia obiektów polega na tym, by jeden klient przekazał obiekt, rozpoczął czyszczenie wątku lub procesu, a w tym samym czasie klient odbierający zwolnił bufor transakcji. W przykładzie CVE-2020-0423 przekazanie `BINDER_TYPE_WEAK_BINDER`, po którym następuje `BINDER_THREAD_EXIT` ścigające się z `BC_FREE_BUFFER`, mogło zwolnić osadzony obiekt `binder_work`, gdy ścieżka czyszczenia kończącego pracę wątku wciąż z niego korzystała.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="reintroduce-controlled-interleavings-in-a-userspace-kernel"></span>Przywróć kontrolowane przeploty w jądrze działającym w przestrzeni użytkownika

[Linux Kernel Library (LKL)](https://github.com/lkl/linux) dołącza rzeczywisty kod jądra do programu testowego w przestrzeni użytkownika i udostępnia jego interfejs wywołań systemowych za pośrednictwem `lkl_syscall`. Dzięki temu można łatwo koordynować stan protobuf, pokrycie kodu i KASAN w jednym procesie. Jednak LKL zazwyczaj wykonuje wywołanie systemowe bez przerywania go przez inny wątek jądra. W kampaniach testujących wyścigi umieść punkty `schedule()` przy wybranych granicach blokowania/odblokowywania i czasu życia, a następnie pozwól programowi testowemu losowo wybierać kolejnego klienta przy każdym ustąpieniu sterowania. Umieszczaj te punkty tylko w wybranych miejscach, ponieważ każdy z nich zwiększa przestrzeń przeszukiwania harmonogramów. Opisany przez badaczy losowy harmonogramista **nie** jest częścią upstreamowego fuzzera Bindera.<sup>[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="build-and-replay-serialized-regression-seeds"></span>Budowanie i odtwarzanie serializowanych ziaren regresyjnych

Upstreamowy program testowy przypina zgodną wersję `libprotobuf-mutator`, włącza instrumentację fuzzingu LKL i KASAN za pomocą `LKL_FUZZING=1` oraz włącza `CONFIG_MMU` dla Bindera przy użyciu `MMU=1`.<sup>[[16]](#references)</sup>

```bash
PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  tools/lkl/scripts/libprotobuf-mutator-build.sh

make -C tools/lkl LKL_FUZZING=1 MMU=1 \
  PROTOBUF_MUTATOR_DIR=/tmp/libprotobuf-mutator \
  clean-conf fuzzers -j"$(nproc)"
```

Po pobraniu celowo podatnej wersji lub zastosowaniu udokumentowanych upstreamowo poprawek cofających zmiany serializowane ziarno może odtworzyć całą wielokliencką zmianę stanu bez konieczności rekonstruowania jej w doraźnym dowodzie koncepcji w C:<sup>[[16]](#references)</sup>

```bash
tools/lkl/fuzzers/binder/binder-fuzzer \
  tools/lkl/fuzzers/binder/seeds/CVE-2023-20938
```

Potraktuj wykryte przez KASAN użycie zwolnionej pamięci jako potwierdzenie, że ziarno dotarło do podatnej ścieżki czasu życia. **Nie** dowodzi ono wystąpienia późniejszych prymitywów wymaganych do wykonania kodu jądra lub eskalacji uprawnień.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="single-machine-diversity-trick-jackalope-style"></span>Sztuczka zapewniająca różnorodność na jednej maszynie (w stylu Jackalope)

Praktycznym sposobem na połączenie **nowości generatywnej** z **ponownym wykorzystaniem pokrycia** jest **restartowanie krótkotrwałych procesów roboczych** w połączeniu z trwałym serwerem. Każdy proces roboczy rozpoczyna z pustym korpusem, synchronizuje się po `T` sekundach, przez kolejne `T` sekund pracuje na połączonym korpusie, ponownie się synchronizuje, a następnie kończy działanie. Dzięki temu **każda generacja tworzy nowe struktury** , a jednocześnie wykorzystuje zgromadzone pokrycie kodu.<sup>[[1]](#references)[[2]](#references)</sup>

**Serwer:**

```bash
/path/to/fuzzer -start_server 127.0.0.1:8337 -out serverout
```

**Procesy robocze uruchamiane sekwencyjnie (przykładowa pętla):**

<details>
<summary>Pętla restartująca proces roboczy Jackalope</summary>

```python
import subprocess
import time

T = 3600

while True:
  subprocess.run(["rm", "-rf", "workerout"])
  p = subprocess.Popen([
      "/path/to/fuzzer",
      "-grammar", "grammar.txt",
      "-instrumentation", "sancov",
      "-in", "empty",
      "-out", "workerout",
      "-t", "1000",
      "-delivery", "shmem",
      "-iterations", "10000",
      "-mute_child",
      "-nthreads", "6",
      "-server", "127.0.0.1:8337",
      "-server_update_interval", str(T),
      "--", "./harness", "-m", "@@",
  ])
  time.sleep(T * 2)
  p.kill()
```

</details>

**Uwagi:**

- `-in empty` wymusza użycie **nowego korpusu** w każdej generacji.
- `-server_update_interval T` zapewnia w przybliżeniu **opóźnioną synchronizację** (najpierw nowości, później ponowne wykorzystanie).
- W trybie fuzzowania gramatyki **początkowa synchronizacja z serwerem jest domyślnie pomijana** (nie ma potrzeby używania `-skip_initial_server_sync`).
- Optymalna wartość `T` **zależy od celu**; najlepiej sprawdza się zwykle przełączenie po tym, jak worker znajdzie większość „łatwego” pokrycia.

## <span class="translation-source-anchor" id="snapshot-fuzzing-for-hard-to-harness-targets"></span>Fuzzowanie za pomocą migawek w przypadku celów trudnych do przygotowania

Gdy kod, który chcesz testować, staje się osiągalny dopiero **po kosztownej konfiguracji** (uruchomieniu maszyny wirtualnej, zakończeniu logowania, odebraniu pakietu, przetworzeniu kontenera, zainicjowaniu usługi), przydatną alternatywą jest **fuzzowanie za pomocą migawek**: zapisz stan gotowego procesu lub maszyny wirtualnej, wstrzykuj każdy przypadek testowy do ścieżki wejściowej celu, wykonuj go do awarii lub przekroczenia limitu czasu, a następnie przywracaj migawkę. Pozwala to uniknąć ponawiania inicjalizacji lub prefiksów protokołu i sprawdza się w przypadku **usług sieciowych**, **oprogramowania układowego**, **powierzchni ataku dostępnych po uwierzytelnieniu** oraz **celów dostępnych wyłącznie w postaci binarnej**.<sup>[[9]](#references)[[10]](#references)</sup>

1. Uruchom cel, aż osiągnie interesujący stan.
2. Zapisz migawkę **pamięci i rejestrów** w tym momencie.
3. Dla każdego przypadku testowego zapisz zmutowane wejście bezpośrednio w odpowiednim buforze procesu lub systemu gościa.
4. Wykonuj do awarii, przekroczenia limitu czasu lub resetu.
5. Przywróć migawkę; w przypadku celów działających na maszynie wirtualnej przywracaj tylko **zmodyfikowane strony** , jeśli jest to obsługiwane, a następnie powtórz.

Umieść migawkę tak blisko, jak to praktyczne, pierwszego kosztownego etapu parsowania lub dyspozycji, na przykład po punkcie `recv`/`read` lub deserializacji pakietu, i zanotuj bufor wejściowy używany przez cel. Zgodnie z zasadą adaptacyjnego umieszczania migawkę przesuwa się w głąb przetwarzania wejścia, aby uniknąć powtarzania pracy.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="incremental-snapshots-for-protocol-states"></span>Migawki przyrostowe dla stanów protokołu

Stała migawka pozwala uniknąć kosztów konfiguracji, ale sama nie umożliwia eksplorowania przejść wymagających kilku poprawnych komunikatów. Harness LibAFL-Qemu może monitorować zapisy do pola stanu protokołu i zapisywać nową migawkę przy zmianie stanu. W [harnessie TCP libslirp](https://github.com/quarkslab/slirp_snapshots_stateful) monitorowane jest pole `tcpcb.t_state`; stan i flagi odpowiedzi są haszowane w celu eliminowania zduplikowanych migawek, a zmodyfikowane strony są przechowywane względem migawki nadrzędnej. Przed mutacją następnej ustrukturyzowanej wiadomości przywracana jest wybrana migawka wraz z jej łańcuchem nadrzędnym. Przypadek testowy przechowuje `SnapshotId` i wygenerowane bajty wejściowe (`gen_bytes`); menedżer migawek śledzi relację nadrzędności potrzebną do odtworzenia.<sup>[[27]](#references)[[28]](#references)</sup>

Moduł użytkownika `SnapshotModule` w LibAFL-Qemu zapisuje mapowania i pamięć celu, ale nie rejestry procesora; w razie potrzeby należy zachować je osobno. Opisany menedżer obsługuje jedno drzewo migawek z migawką główną i nie może współdzielić identyfikatorów migawek między workerami. Jego tryb wielu migawek nie może też bezpośrednio ponownie wykorzystywać stanu cienia QASAN. Na potrzeby analizy offline odtwórz łańcuch wejściowy w osobnym, instrumentowanym procesie. W przypadku użycia modułów `AsanHostModule` i `DrCovModule` funkcja `fuzzer.evaluate_input` uruchamia wymagane wywołania zwrotne `pre_exec`/`post_exec`; samo `qemu.run` tego nie robi.<sup>[[27]](#references)[[28]](#references)</sup>

### <span class="translation-source-anchor" id="catch-logical-ring-buffer-overreads"></span>Wykrywanie odczytów poza logicznym buforem pierścieniowym

Odczyt poza *liczbą prawidłowych danych* w buforze może nadal mieścić się w pamięci przydzielonej dla niego przez alokator i umknąć standardowemu ASAN. Przykład pilnych danych w [libslirp](../binary-exploitation/qemu-kvm-vm-escape-chains.md#tcp-urgent-pointer-vs-valid-ring-buffer-bytes) powoduje również niedomiar wartości licznika bajtów bez znaku. Jeśli dostępny jest kod źródłowy, instrumentacja wykrywająca przepełnienia liczb całkowitych ze znakiem i bez znaku może wykryć ten efekt uboczny; przed wyciszeniem raportów należy odróżnić go od zamierzonego zawijania numerów sekwencyjnych TCP. Silniejszy, proponowany mechanizm wykrywania polega na oznaczeniu niestandardowej alokacji bufora pierścieniowego jako niedostępnej, oznaczaniu jako dostępnych wyłącznie prawidłowych zakresów w miarę przesuwania się wewnętrznego alokatora oraz ponownym oznaczaniu zwolnionych zakresów jako niedostępnych. LibAFL-Qemu udostępnia API do oznaczania pamięci jako niedostępnej dla celów, w których instrumentacja kodu źródłowego jest niepraktyczna.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="linux-kernel-race-exploration-with-maccconc"></span>Badanie wyścigów w jądrze Linuksa za pomocą MAccConc

[MAccConc](https://github.com/googleprojectzero/MAccConc) przekształca zależne od czasu wyścigi w jądrze Linuksa w powtarzalne harmonogramy dostępu do pamięci. Może automatycznie wyliczać wykonania **A-B-A** w dwóch kontekstach albo pozwolić analitykowi narzucić ograniczenia kolejności w interfejsie terminalowym lub graficznym. To eksperymentalne narzędzie badawcze, a nie kompletny fuzzer współbieżności: obecnie wymaga LLVM 23+ i jądra z poprawkami projektu, a narzędzia wiersza poleceń obsługują dwa wątki testowe, a proponowana warstwa fuzzingu w przestrzeni użytkownika nie została zaimplementowana.<sup>[[17]](#references)[[18]](#references)</sup>

### <span class="translation-source-anchor" id="collect-cross-context-communication-points"></span>Zbieranie punktów komunikacji między kontekstami

Zbuduj instrumentowane jądro z wywołaniami zwrotnymi KASAN w trybie outline oraz poprawioną obsługą rejestrowania dostępu do pamięci w KCOV. Plik README projektu zaleca również wyłączenie optymalizacji wywołań rodzeńskich, aby ślady wywołań pozostały użyteczne.<sup>[[17]](#references)[[18]](#references)</sup>

```text
CONFIG_KASAN=y
CONFIG_KASAN_OUTLINE=y
CONFIG_KCOV=y
CONFIG_KCOV_EXT_RECORDS=y
CONFIG_KCOV_MEMORY=y
CONFIG_KALLSYMS_ALL=y
CONFIG_DEBUG_INFO_DWARF5=y
CONFIG_PREEMPT=y
CONFIG_RANDOMIZE_BASE=n
```

```bash
export KCFLAGS="-fno-optimize-sibling-calls -mllvm -sanitizer-coverage-prune-blocks=false"
```

Tryb outline KASAN (`asan-instrumentation-with-call-threshold=0`) zamienia instrumentowane dostępy na wywołania funkcji pomocniczych. Poprawki jądra MAccConc wyłączają `asan-opt-same-temp`, aby kolejne dostępy nie były łączone; wyłącz również optymalizację `asan-opt-globals`, gdy wyścigi dotyczące zmiennych globalnych muszą być widoczne. KCOV przekazuje wynikowe rekordy do przestrzeni użytkownika. Porównuj dostępy z różnych kontekstów wykonania i zachowuj pary, których zakresy bajtów nakładają się, a przynajmniej jedna strona zapisuje; traktuj `kfree()` jako zapis, aby zmiany cyklu życia obiektów również stawały się kandydatami.<sup>[[17]](#references)</sup>

W przypadku pracy wykraczającej poza zadanie inicjujące, takiej jak przetwarzanie pakietów lub wywołania zwrotne RCU, podsystem musi przekazywać uchwyt zdalnego pokrycia KCOV. Zdalne KCOV w głównej gałęzi jest opt-in i nie jest automatycznie dostępne dla dowolnej pracy w tle, więc brak przekazywania uchwytu może sprawić, że rzeczywista interakcja pozostanie niewidoczna.<sup>[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="identify-the-same-dynamic-access-on-every-run"></span>Identyfikowanie tego samego dynamicznego dostępu przy każdym uruchomieniu

Nie odtwarzaj wykonania względem konkretnego adresu sterty, który może się zmienić po każdej alokacji, ani wyłącznie względem adresu instrukcji, który jest niejednoznaczny w funkcjach pomocniczych, takich jak `memcpy()` i `spin_lock()`. MAccConc używa **stosu śladów wywołań wzbogaconego o liczniki**: każda ramka identyfikuje funkcję wywoływaną oraz liczbę jej wywołań w obrębie funkcji wywołującej, a ostatni element identyfikuje instrukcję dostępu do pamięci. Rekordy wejścia i wyjścia z funkcji SanitizerCoverage pozwalają przestrzeni użytkownika odtworzyć ten dynamiczny identyfikator, który pozostaje stabilny mimo zmian adresów i niepowiązanych zakłóceń przepływu sterowania.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="convert-candidate-pairs-into-forced-schedules"></span>Przekształcanie par kandydatów w wymuszone harmonogramy

Poprawiony ioctl `KCOV_SET_DI` przypisuje identyfikator dostępu z licznikiem do akcji z użyciem wspólnej flagi.<sup>[[17]](#references)</sup>

| Akcja | Semantyka |
| --- | --- |
| `DI_STACK_WAKE_PRE` | Ustaw flagę *N* bezpośrednio przed wybranym dostępem. |
| `DI_STACK_WAIT` | Przed wybranym dostępem czekaj w pętli, aż flaga *N* zostanie ustawiona lub upłynie skonfigurowany limit. |
| `DI_STACK_WAKE_POST` | Ustaw flagę *N* bezpośrednio po wybranym dostępie. |

Aby wymusić częściowy warunek **A-happens-before-B** , przypisz do A `DI_STACK_WAKE_POST`, a do B `DI_STACK_WAIT`, używając tej samej flagi. W przypadku w pełni określonego harmonogramu dla dwóch kontekstów rozpocznij od zablokowania B, a następnie spraw, by A wybudziło B i czekało w pierwszym punkcie przekazania; B wykonuje odwrotną operację przy następnym przekazaniu. To drugie rozwiązanie działa jak deterministyczne przełączanie kontekstu i jest używane przez automatyczny eksplorator A-B-A.<sup>[[17]](#references)</sup>

Minimalna kampania polega na skompilowaniu przypadku testowego z czterema punktami zaczepienia (`test_setup`, dwiema funkcjami wątków i `test_end`) jako biblioteki współdzielonej, zebraniu śladu bez ograniczeń, a następnie wyliczeniu kandydatów A-B-A lub dodaniu ręcznych ograniczeń wokół podejrzanych dostępów.<sup>[[18]](#references)</sup>

```bash
cc -shared -fPIC -o testcase.so testcase.c
./kcov-autorace ./testcase.so
# or interactively:
./kcov-terminal ./testcase.so
```

Rozróżniaj przekroczenia limitu czasu od pomyślnych zmian kolejności: żądana kolejność może być niemożliwa, ponieważ blokada lub zależność od inicjalizacji/publikacji uniemożliwia drugiemu kontekstowi dotarcie do punktu wstrzyknięcia. Pamiętaj też o ograniczeniach KASAN: bezpośrednie dostępy do stosu zwykle nie są objęte punktami zaczepienia, chyba że mogą wykraczać poza dozwolony zakres; zmienne globalne są pomijane przy domyślnej optymalizacji, a obecne kompilatory nie potrafią jednocześnie emitować punktów zaczepienia ASAN i TSAN. Na koniec: prototyp traci bufor KCOV, gdy gość ulega panice, dlatego zachowaj niezależną konsolę/wyrocznię awarii.<sup>[[17]](#references)</sup>

W przyszłości, na potrzeby fuzzingu sterowanego współbieżnością, zapisuj podsumowania dostępów do pamięci dla każdego wejścia lub wywołania syscall, łącz operacje, które mogłyby utworzyć punkty komunikacji między kontekstami, a następnie eksploruj tylko te kombinacje. Migawki maszyn wirtualnych stabilizują stan globalny i adresy; bez migawek metadane miejsca alokacji mogą służyć do abstrakcyjnego ujmowania obiektów między uruchomieniami. To proponowane rozszerzenie, a nie funkcja obecnych narzędzi użytkownika MAccConc.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="harness-introspection-find-shallow-fuzzers-early"></span>Analiza introspekcyjna harnessu: wczesne wykrywanie płytkich fuzzerów

Gdy kampania utknie, problemem często nie jest mutator, lecz **harness**. Użyj **analizy osiągalności i pokrycia** , aby znaleźć funkcje statycznie osiągalne z celu fuzzingu, ale rzadko lub nigdy niepokrywane dynamicznie. Takie funkcje zwykle wskazują na jeden z trzech problemów.<sup>[[12]](#references)</sup>

- Harness wchodzi do celu zbyt późno lub zbyt wcześnie.
- W korpusie ziaren brakuje całej rodziny funkcji.
- Cel naprawdę wymaga **drugiego harnessu** , zamiast jednego, nadmiernie rozbudowanego harnessu typu „do wszystkiego”.

Jeśli korzystasz z procesów pracy w stylu OSS-Fuzz / ClusterFuzz, Fuzz Introspector może porównać statyczną osiągalność z pokryciem w czasie działania i wygenerować raporty na podstawie przebiegu o określonym czasie lub publicznego korpusu.<sup>[[12]](#references)</sup>

```bash
python3 infra/helper.py introspector libdwarf --seconds=30
python3 infra/helper.py introspector libdwarf --public-corpora
```

Użyj raportu, aby zdecydować, czy dodać nowy harness dla nieprzetestowanej ścieżki parsera, rozszerzyć korpus dla konkretnej funkcji, czy podzielić monolityczny harness na mniejsze punkty wejścia.

## <span class="translation-source-anchor" id="graph-first-fuzz-target-selection-and-mutation-triage"></span>Wybór celów fuzzingu i analiza mutantów w pierwszej kolejności na podstawie grafu

Jeśli masz już **wyniki analizy statycznej**, **mutanty, które przetrwały testy mutacyjne** oraz **raporty pokrycia**, nie analizuj ich jako niezależnych list. Najpierw zbuduj **graf wywołań** , opisz węzły za pomocą informacji o **złożoności cyklomatycznej**, **dostępności z punktów wejścia / możliwości dotarcia niezaufanych danych** i wszelkich zewnętrznych ustaleniach, a następnie zadaj pytania dotyczące grafu.<sup>[[5]](#references)[[6]](#references)</sup>

- Które funkcje o wysokiej złożoności są osiągalne z poziomu niezaufanych danych wejściowych?
- Które mutanty, które przetrwały testy, znajdują się na ścieżkach od parserów/obsługi żądań do kodu krytycznego z punktu widzenia bezpieczeństwa?
- Które funkcje są architektonicznymi wąskimi gardłami o wyjątkowo dużym **promieniu oddziaływania**?

To zwykle pozwala znaleźć lepsze cele fuzzingu niż samo kryterium „najniższego pokrycia”. Parser/dekoder o **wysokiej złożoności** , do którego potwierdzono **dostęp z zewnątrz** , jest lepszym kandydatem na harness niż odizolowana funkcja pomocnicza o niskim pokryciu, do której nie prowadzi żadna ścieżka kontrolowana przez atakującego.

### <span class="translation-source-anchor" id="practical-triage-workflow"></span>Praktyczny przepływ analizy

1. Zbuduj **graf kodu** na podstawie bazy kodu i wyodrębnij metryki złożoności/liczby rozgałęzień dla poszczególnych funkcji.
2. Wyszukaj **punkty wejścia** przyjmujące dane kontrolowane przez atakującego: obsługę żądań, dekodery, moduły importujące, parsery protokołów oraz czytniki CLI/plików.
3. Uruchom **zapytania o ścieżki** od tych punktów wejścia do funkcji-kandydatów, aby odróżnić osiągalną powierzchnię ataku od martwego kodu lub kodu dostępnego wyłącznie wewnętrznie.
4. Nadaj priorytet węzłom łączącym:
   - wysoką **złożoność cyklomatyczną**
   - potwierdzoną **osiągalność z niezaufanych danych wejściowych**
   - duży **promień oddziaływania** lub wiele zależnych funkcji
   - potwierdzające dowody, takie jak ustalenia w **SARIF** , notatki z audytu lub mutanty, które przetrwały testy
5. Najpierw przygotuj ukierunkowane harnessy dla węzłów z najwyższą oceną, zwłaszcza **parserów/kodeków** , takich jak dekodery szesnastkowe, Base64, IP i komunikatów.

### <span class="translation-source-anchor" id="mutation-survivors-equivalent-vs-actionable"></span>Mutanty, które przetrwały testy: równoważne czy istotne?

Testy mutacyjne często zwracają zaszumioną listę mutantów, które przetrwały testy. Zanim uznasz każdy z nich za lukę w zabezpieczeniach, wykorzystaj graf, aby sprawdzić:

- Czy zmodyfikowana funkcja jest osiągalna z punktu wejścia przyjmującego dane kontrolowane przez atakującego?
- Czy wszystkie ścieżki wywołań podlegają silniejszym niezmiennikom niż zmodyfikowany warunek kontrolny?
- Czy węzeł znajduje się w martwym kodzie, logice służącej wyłącznie formatowaniu, czy też w ścieżce obliczeń arytmetycznych/parsera o dużym wpływie?

Mutanty, które pozostają nieosiągalne lub są strukturalnie ograniczone, to często **mutanty równoważne**. Ocalałe przypadki, które pozostają **osiągalne** i dotyczą **warunków brzegowych**, **ścieżek przepełnienia/przeniesienia** lub **krytycznych z punktu widzenia bezpieczeństwa operacji arytmetycznych/parsowania** , należy przenieść do:

- nowych harnessów fuzzingowych
- bezpośrednich testów właściwości/niezmienników
- ukierunkowanych wektorów przypadków brzegowych

### <span class="translation-source-anchor" id="correlate-external-findings-onto-the-graph"></span>Powiąż zewnętrzne wyniki z grafem

Jeśli Twój potok SAST eksportuje **SARIF**, przypisz wyniki do węzłów grafu na podstawie **pliku i zakresu wierszy** , a następnie użyj grafu, by rozszerzyć analizę wpływu.<sup>[[6]](#references)</sup>

- obliczyć **zasięg oddziaływania** wskazanej funkcji
- sprawdzić, czy wynik dotyczy ścieżki prowadzącej z punktu wejścia
- pogrupować pobliskie wyniki, które zbiegają się w tym samym wąskim gardle

Przydaje się to przy podejmowaniu decyzji, czy poświęcić czas na fuzzing konkretnej funkcji: węzeł, który jest **osiągalny**, **złożony** i ma już **wyniki SAST** , często jest lepszym celem niż tylko złożony węzeł, do którego nie prowadzi żadna ścieżka ataku.

Przykładowy przepływ pracy z Trailmark.<sup>[[6]](#references)</sup>

```bash
uv pip install trailmark
trailmark analyze --complexity 10 path/to/project
```

```python
from trailmark.query.api import QueryEngine

engine = QueryEngine.from_directory("path/to/project", language="c")
engine.preanalysis()
engine.complexity_hotspots(10)
engine.paths_between("handle_request", "parse_ipv6")
```

Kluczowa jest metodologia oparta na przecięciu tych czynników: **złożoność × ekspozycja × wpływ**. Użyj grafu, aby wybrać cele fuzzingu o najwyższej oczekiwanej wartości z punktu widzenia bezpieczeństwa, a następnie wykorzystaj przetrwałe mutacje, by ustalić, które granice i niezmienniki musi testować Twój harness.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="differential-fuzzing-of-cryptographic-key-encodings"></span>Różnicowy fuzzing kodowań kluczy kryptograficznych

Zacznij od prawidłowo serializowanych kluczy lub standardowych wektorów testowych. Modyfikuj zakodowane pola, nie naruszając długości ani struktury wymaganych do dotarcia do ścieżek importu i operacji, a następnie przekaż te same bajty niezależnym implementacjom. Porównaj akceptację i błędy. Losowe podpisy i szyfrogramy wymagają wyroczni poprawności, a nie porównania bajt po bajcie: weryfikuj podpisy lub porównuj wspólne sekrety uzyskane w rundzie enkapsulacji/dekapsulacji. Wektory testowe potwierdzają zgodność dla znanych przypadków; różnicowe mutacje badają niepoprawne kodowania wykraczające poza te przypadki.<sup>[[23]](#references)[[26]](#references)</sup>

W przypadku tych formatów kluczy stosuj wyrocznie specyficzne dla danego formatu:<sup>[[24]](#references)[[25]](#references)[[26]](#references)</sup>

- **Rozwinięte klucze podpisujące ML-DSA:** zmieniaj spakowane współczynniki `s1` lub `s2`, tak aby wykraczały poza zakres `[-η, η]`, zachowując możliwość sparsowania klucza. Sprawdź, czy import lub podpisywanie odrzuca taki klucz oraz czy jakikolwiek uzyskany podpis przechodzi weryfikację. Sama różnica w akceptacji nie oznacza naruszenia standardów, ponieważ FIPS 204 nie wymaga dodatkowej weryfikacji klucza prywatnego. Zobacz [mechanizm wycieku warunkowego](../crypto/public-key/#malformed-ml-dsa-signing-keys-and-rejection-sampling-leakage).
- **Pary kluczy ML-KEM:** odróżnij wymagane sprawdzenia klucza enkapsulacji i wejścia dekapsulacji od opcjonalnego sprawdzenia zgodności pary (PCT) dla importowanej pary. Wykonaj enkapsulację przy użyciu klucza publicznego, dekapsulację przy użyciu klucza prywatnego i porównaj wspólne sekrety; niezgodność może zakłócić szyfrowaną komunikację, nawet gdy poszczególne klucze przechodzą sprawdzenia wejściowe. Sprawdź, czy API weryfikuje dane wejściowe podczas operacji, czy za pomocą osobnego wywołania; libcrux udostępnia funkcje `validate_public_key(pk)` i `validate_private_key(sk, ct)`, które nie zastępują PCT.
- **Surowe klucze XMSS/XMSSMT:** testuj serializację oraz ponowne wczytywanie kluczy **podpisujących i weryfikujących** dla różnych zestawów parametrów, a nie tylko operacje na kluczach przechowywanych w pamięci. XMSS i XMSSMT mają oddzielne czterobajtowe przestrzenie nazw OID, więc parser oparty wyłącznie na OID, który najpierw próbuje XMSS, może błędnie rozpoznać kolidujący klucz XMSSMT i odrzucić import. Opisany parser RustCrypto pokazuje problem interoperacyjności/dostępności, a nie fałszowanie podpisu.

## <span class="translation-source-anchor" id="go-fuzzing-with-gosentry-stronger-engine-typed-inputs-and-differential-checks"></span>Fuzzing w Go z gosentry: wydajniejszy silnik, typowane dane wejściowe i kontrole różnicowe

Jeśli cel w Go ma już natywny harness `testing.F`, praktyczną ścieżką ulepszenia jest uruchomienie tego samego harnessu z [gosentry](https://github.com/trailofbits/gosentry) — rozwidleniem toolchaina Go, które zachowuje `go test -fuzz`, ale zamienia backend na **LibAFL**.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --focus-on-new-code=false --catch-races=true --catch-leaks=true
```

Przydaje się to, gdy natywny fuzzer Go zatrzymuje się na **trudnych porównaniach**, **typowanych danych wejściowych** lub **formatach wymagających intensywnego parsowania**. Metodyka pozostaje taka sama:

- Nadal używaj `f.Add(...)` dla ziaren oraz `f.Fuzz(...)` dla funkcji zwrotnej.
- Użyj ponownie tego samego harnessu, ale uruchom go za pomocą pliku binarnego `go` z gosentry zamiast standardowego toolchaina.
- Traktuj wynikową kampanię jak zwykły przebieg sterowany pokryciem, ale z harmonogramowaniem i mutacjami LibAFL oraz lepszymi dodatkowymi detektorami.

### <span class="translation-source-anchor" id="turn-silent-failures-into-fuzz-findings"></span>Zamień ciche błędy w wyniki fuzzingu

Powtarzającym się problemem w analizach bezpieczeństwa Go jest to, że niebezpieczne zachowanie często domyślnie **nie** powoduje awarii. Gosentry pozwala przekształcić kilka klas „złych, ale cichych” stanów w wyniki fuzzingu.<sup>[[7]](#references)[[8]](#references)</sup>

- `--panic-on=pkg.Func,...` sprawia, że wybrane ścieżki logowania/błędów zachowują się jak awarie (przydatne w przypadku ścieżek kodu w stylu `log.Fatal`, które w przeciwnym razie tylko zapisują log i kontynuują działanie).
- `--catch-races=true` ponownie odtwarza nowo wykryte wpisy kolejki z detektorem wyścigów Go.
- `--catch-leaks=true` ponownie odtwarza nowe wpisy kolejki z użyciem `goleak` i zatrzymuje działanie po wykryciu wycieków goroutine.
- Obsługa zawieszeń w LibAFL pozwala zachować **nieskończone pętle / bardzo wolne dane wejściowe** jako wyniki fuzzingu, zamiast pozwalać im znikać jako przekroczenia limitu czasu.
- Domyślnie wbudowane kontrole przepełnienia arytmetycznego oraz opcjonalne kontrole obcięcia przez instrumentację w stylu go-panikint.

Jest to szczególnie cenne w przypadku celów, w których skutkiem dla bezpieczeństwa jest **błąd parsera bez paniki**, **błąd współbieżności** lub **zawieszenie powodujące wyłącznie DoS** , a nie uszkodzenie pamięci.

### <span class="translation-source-anchor" id="struct-aware-fuzzing-for-typed-go-apis"></span>Fuzzing uwzględniający struktury dla typowanych interfejsów API Go

Natywny fuzzing w Go zakłada głównie typy skalarne, takie jak `[]byte`, `string` i liczby. Jeśli testowany kod przyjmuje typowane obiekty, gosentry może bezpośrednio fuzzować **wartości złożone** (struktury, wycinki, tablice, wskaźniki), nadal mutując pod spodem bajty.<sup>[[7]](#references)[[8]](#references)</sup>

```go
type Input struct {
    Data []byte
    S    string
    N    int
}

func FuzzStructInput(f *testing.F) {
    f.Add(Input{Data: []byte("hello"), S: "world", N: 42})
    f.Fuzz(func(t *testing.T, in Input) {
        Process(in)
    })
}
```

Użyj tego rozwiązania, gdy utworzenie fikcyjnego formatu przewodowego wyłącznie na potrzeby fuzzingu ukryłoby błędy logiki za kodem parsującym używanym tylko w harnessie. W kampaniach różnicowych lub opartych na gramatyce pozostaw dane wejściowe harnessu jako pojedyncze `[]byte` lub `string` i parsuj je wewnątrz funkcji zwrotnej.

### <span class="translation-source-anchor" id="grammar-based-fuzzing-for-parsers-and-protocol-inputs"></span>Fuzzing oparty na gramatyce dla parserów i danych wejściowych protokołów

W przypadku parserów, formatów i języków wejściowych gosentry może uruchomić **fuzzing gramatyczny Nautilus** w oparciu o LibAFL. Gramatyka jest tablicą reguł produkcji w formacie JSON, a harness powinien zwykle przyjmować pojedynczy argument typu `[]byte` lub `string`.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzGrammarJSON --use-grammar --grammar=./testdata/JSON.json --focus-on-new-code=false
```

Uwagi dotyczące metodyki:

- Używaj trybu gramatycznego, gdy mutacje na poziomie bajtów zwykle kończą się na wczesnych kontrolach składni.
- Skup gramatykę na **podzbiorze języka/protokołu istotnym z punktu widzenia bezpieczeństwa** , zamiast modelować całą specyfikację.
- Używaj dużych wartości granicznych w terminalach/nieterminalach, aby testować skrajne przypadki dotyczące liczb całkowitych, długości i maszyn stanów.
- Tryb gramatyczny zapewnia poprawność gramatyczną danych wejściowych, ale cel nadal otrzymuje **bajty/ciągi znaków**, więc parsowanie i kontrole semantyczne pozostają w testowanym kodzie.

### <span class="translation-source-anchor" id="differential-fuzzing-compare-implementations-not-just-crashes"></span>Fuzzing różnicowy: porównuj implementacje, a nie tylko awarie

W ekosystemach Go skutecznym podejściem jest **fuzzing różnicowy oparty na gramatyce**: generuj poprawne, ustrukturyzowane dane wejściowe i przekazuj je do dwóch parserów, klientów lub silników przejść stanów.<sup>[[7]](#references)[[8]](#references)</sup>

```go
f.Fuzz(func(t *testing.T, data []byte) {
    gotA, errA := ParseA(data)
    gotB, errB := ParseB(data)
    if (errA == nil) != (errB == nil) {
        t.Fatalf("parser disagreement: A=%v B=%v", errA, errB)
    }
    _ = gotA
    _ = gotB
})
```

Za znalezione problemy uznaj:

- jedna implementacja zgłasza panic, a druga poprawnie odrzuca dane wejściowe
- niezgodność w akceptowaniu/odrzucaniu danych wejściowych
- różne drzewa parsowania lub zdekodowane obiekty
- rozbieżne przejścia stanów, wartości nonce, salda lub korzenie stanu

To praktyczny sposób na wykrywanie **niezgodności konsensusu**, **niejednoznaczności parsera** oraz **rozbieżności między specyfikacją a implementacją** , które często umykają fuzzingowi ukierunkowanemu wyłącznie na awarie.

{{#ref}}
proof-assistant-formal-verification-security.md
{{#endref}}

### <span class="translation-source-anchor" id="reuse-the-campaign-corpus-for-coverage-reporting"></span>Wykorzystaj ponownie korpus kampanii do raportowania pokrycia

Po zakończeniu kampanii odtwórz zapisany korpus kolejki, aby wygenerować raport pokrycia kodu Go bez ręcznego eksportowania osobnego korpusu.<sup>[[7]](#references)[[8]](#references)</sup>

```bash
./bin/go test -fuzz=FuzzHarness --generate-coverage .
```

Uruchom polecenie z **tego samego pakietu** i z **tym samym celem `-fuzz`** , aby gosentry odnalazło właściwy stan kampanii zapisany w pamięci podręcznej.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Mutacyjny fuzzing gramatyczny](https://projectzero.google/2026/03/mutational-grammar-fuzzing.html)
- [2] [Jackalope](https://github.com/googleprojectzero/Jackalope)
- [3] [Fuzzing AFL++ — szczegółowe omówienie](https://aflplus.plus/docs/fuzzing_in_depth/)
- [4] [AFLNet pięć lat później: fuzzing protokołów sterowany pokryciem](https://arxiv.org/abs/2412.20324)
- [5] [Trailmark zamienia kod w grafy](https://blog.trailofbits.com/2026/04/23/trailmark-turns-code-into-graphs/)
- [6] [trailofbits/trailmark](https://github.com/trailofbits/trailmark)
- [7] [W fuzzingu Go brakowało połowy narzędzi. Zmieniliśmy łańcuch narzędzi, by to naprawić.](https://blog.trailofbits.com/2026/05/12/go-fuzzing-was-missing-half-the-toolkit.-we-forked-the-toolchain-to-fix-it./)
- [8] [trailofbits/gosentry](https://github.com/trailofbits/gosentry)
- [9] [SNPSFuzzer: szybki fuzzer typu greybox dla protokołów sieciowych ze stanem, wykorzystujący migawki](https://arxiv.org/abs/2202.03643)
- [10] [Bez gramatyki nie ma problemu: ku fuzzingowi jądra Linuksa bez opisów wywołań systemowych](https://seclab.bu.edu/papers/FuzzNG-ndss2023.pdf)
- [11] [Snappy: wydajne fuzzowanie z adaptacyjnymi i modyfikowalnymi migawkami](https://project-theseus.nl/publication/2022/snappy/)
- [12] [Fuzz Introspector](https://google.github.io/oss-fuzz/advanced-topics/fuzz-introspector/)
- [13] [Instrumentacja LLVM w AFL++: pokrycie ścieżek i wywołujących](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.llvm.md)
- [14] [Predykcyjne fuzzowanie uwzględniające kontekst](https://www.ndss-symposium.org/ndss-paper/predictive-context-sensitive-fuzzing/)
- [15] [Blog Android Offensive Security — fuzzowanie Binder](https://androidoffsec.withgoogle.com/posts/binder-fuzzing/)
- [16] [Fuzzer Binder dla LKL Android — dokumentacja kompilacji i ziaren regresyjnych](https://github.com/lkl/linux/blob/master/tools/lkl/fuzzers/binder/README.md)
- [17] [MAccConc: badanie warunków wyścigu w jądrze Linuksa za pomocą kontrolowanych przeplotów dostępu do pamięci](https://projectzero.google/2026/09/maccconc-race-condition.html)
- [18] [googleprojectzero/MAccConc](https://github.com/googleprojectzero/MAccConc)
- [19] [KCOV: pokrycie kodu na potrzeby fuzzowania](https://docs.kernel.org/dev-tools/kcov.html)
- [20] [Rozszerzona składnia nazw plików CFITSIO](https://heasarc.gsfc.nasa.gov/docs/software/fitsio/filters.html)
- [21] [Biuletyn bezpieczeństwa Doyensec: CFITSIO, IV kwartał 2025 r.](https://www.doyensec.com/resources/Doyensec_Advisory_CFITSIO_Q42025.pdf)
- [22] [Fuzzowanie rozszerzonej składni nazw plików CFITSIO: 16 luk w zabezpieczeniach pamięci i analiza wspomagana przez Codex](https://blog.doyensec.com/2026/04/20/cfitsio-fuzzing.html)
- [23] [Różnicowe fuzzowanie kryptografii](https://blog.quarkslab.com/differential-fuzzing-for-cryptography.html)
- [24] [NIST FIPS 203: standard mechanizmu enkapsulacji klucza opartego na module kraty](https://doi.org/10.6028/NIST.FIPS.203)
- [25] [Błąd parsowania OID w XMSSMT — zgłoszenie RustCrypto nr 1442](https://github.com/RustCrypto/signatures/issues/1442)
- [26] [Stan implementacji kryptografii postkwantowej](http://blog.quarkslab.com/state-of-post-quantum-cryptography-implementations.html)
- [27] [Jak migawki doprowadziły nas do CVE-2026-9539](http://blog.quarkslab.com/snapshotting-our-way-to-cve-2026-9539.html)
- [28] [Quarkslab migawki_stanu_slirp](https://github.com/quarkslab/slirp_snapshots_stateful)
- [29] [Project Zero — fuzzery kontra AI: porównanie Fuzzilli i BigSleep w silnikach JavaScript](https://projectzero.google/2026/10/fuzzing-v-AI.html)

{{#include ../banners/hacktricks-training.md}}
