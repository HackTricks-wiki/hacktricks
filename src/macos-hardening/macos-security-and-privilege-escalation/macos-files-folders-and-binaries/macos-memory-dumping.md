# <span class="translation-source-anchor" id="zrzut-pamięci-macos"></span><span class="translation-source-anchor" id="macos-memory-dumping"></span>Zrzucanie pamięci w macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="memory-artifacts"></span>Artefakty pamięci

### <span class="translation-source-anchor" id="pliki-swap"></span><span class="translation-source-anchor" id="swap-files"></span>Pliki wymiany

Pliki wymiany, takie jak `/private/var/vm/swapfile0`, służą jako **bufory podręczne, gdy pamięć fizyczna jest pełna**. Gdy w pamięci fizycznej zabraknie miejsca, jej dane są przenoszone do pliku wymiany, a następnie w razie potrzeby przywracane do pamięci fizycznej. Może być obecnych wiele plików wymiany o nazwach takich jak swapfile0, swapfile1 itd.

### <span class="translation-source-anchor" id="hibernate-image"></span>Obraz hibernacji

Plik znajdujący się pod ścieżką `/private/var/vm/sleepimage` odgrywa kluczową rolę w **trybie hibernacji**. **Podczas hibernacji systemu OS X dane z pamięci są zapisywane w tym pliku**. Po wybudzeniu komputera system pobiera z niego dane pamięci, umożliwiając użytkownikowi kontynuowanie pracy w miejscu, w którym ją przerwał.

W nowoczesnych systemach macOS ten plik jest zwykle szyfrowany, co utrudnia odzyskanie danych.

- Aby sprawdzić, czy obraz uśpienia jest szyfrowany, można uruchomić polecenie `sysctl vm.swapusage`. Wyświetli ono informację, czy plik jest szyfrowany.

### <span class="translation-source-anchor" id="logi-presji-pamięci"></span><span class="translation-source-anchor" id="memory-pressure-logs"></span>Dzienniki presji pamięci

Innym artefaktem związanym z pamięcią w macOS jest **dziennik presji pamięci**. Dzienniki te zawierają informacje o użyciu pamięci i zdarzeniach związanych z jej presją oraz mogą pomóc wyjaśnić, jak system zarządzał pamięcią na przestrzeni czasu. Starsze wersje mogą przechowywać odpowiednie pliki w katalogu `/var/log`; bieżące wersje udostępniają również informacje o presji pamięci za pośrednictwem zunifikowanego dziennika i raportów diagnostycznych.

## <span class="translation-source-anchor" id="zrzut-pamięci-za-pomocą-osxpmem"></span><span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Zrzucanie pamięci za pomocą osxpmem

Aby zrzucić pamięć fizyczną w obsługiwanych starszych wersjach macOS, możesz użyć [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Uwaga**: Obecnie jest to przede wszystkim **przestarzała procedura**. `osxpmem` wymaga załadowania rozszerzenia jądra, projekt [Rekall](https://github.com/google/rekall) został zarchiwizowany, najnowsze wydanie pochodzi z **2017 roku**, a opublikowany plik binarny jest przeznaczony dla **komputerów Mac z procesorami Intel**. W obecnych wersjach macOS, szczególnie na **Apple Silicon**, pozyskiwanie zawartości całej pamięci RAM za pomocą kextów jest zwykle blokowane przez współczesne ograniczenia dotyczące rozszerzeń jądra, SIP i wymogi podpisywania platformy. W praktyce na nowoczesnych systemach częściej kończy się na **zrzucie pamięci konkretnego procesu** zamiast obrazu całej pamięci RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Jeśli napotkasz ten błąd: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Możesz go naprawić, wykonując:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Inne błędy** można naprawić, **zezwalając na załadowanie kexta** w sekcji „Bezpieczeństwo i prywatność --> Ogólne” — po prostu kliknij **Zezwól**.

Możesz też użyć tego **jednowierszowego polecenia**, aby pobrać aplikację, załadować kext i zrzucić pamięć:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Zrzucanie pamięci działającego procesu za pomocą LLDB

W przypadku **nowszych wersji macOS** najpraktyczniejszym podejściem jest zazwyczaj zrzucenie pamięci **konkretnego procesu** zamiast próby utworzenia obrazu całej pamięci fizycznej.

LLDB może zapisać plik zrzutu pamięci Mach-O z działającego procesu:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Domyślnie zwykle tworzy to **minimalny zrzut core**. Aby wymusić uwzględnienie przez LLDB całej zmapowanej pamięci procesu:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Przydatne polecenia do wykonania przed zrzutem pamięci:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Zwykle wystarcza to, gdy celem jest odzyskanie:

- Odszyfrowanych blobów konfiguracji
- Tokenów, plików cookie lub poświadczeń znajdujących się w pamięci
- Zwykłego tekstu tajnych danych, które są chronione tylko w stanie spoczynku
- Odszyfrowanych stron Mach-O po rozpakowaniu / JIT / modyfikowaniu w czasie działania

Jeśli proces docelowy jest chroniony przez **hardened runtime** albo `taskgated` odmawia podłączenia, zazwyczaj musisz spełnić jeden z tych warunków:

- Proces docelowy ma **`get-task-allow`**
- Twój debugger jest podpisany z odpowiednim **uprawnieniem debuggera**
- Jesteś użytkownikiem **root**, a proces docelowy jest procesem innej firmy, który nie korzysta z hardened runtime

Więcej informacji na temat uzyskiwania portu zadania i tego, co można za jego pomocą zrobić:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="szybkie-kontrole-przed-attach"></span><span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Szybkie kontrole przed podłączeniem

Zanim poświęcisz czas na LLDB/Frida, szybko sprawdź, czy proces docelowy można realnie **zrzucić**:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

Operacyjnie zwykle oznacza to, że:

- Aplikację innej firmy dostarczoną z **`get-task-allow`** często można bezpośrednio zrzucić za pomocą LLDB, a wynikowy zrzut może ujawnić dane chronione przez TCC, do których aplikacja miała już dostęp.<sup>[[1]](#references)</sup>
- **Wzmocniony** cel bez `get-task-allow` zwykle odrzuci próby dołączenia, nawet gdy działasz jako `root`, chyba że kontrolujesz odpowiednie uprawnienia debuggera / ścieżkę polityki.
- Niewzmocnione procesy aplikacji innych firm nadal najłatwiej poddają się użyciu `lldb`, `vmmap`, Fridy lub własnych narzędzi odczytujących dane przez `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="poszukaj-zrzucalnych-zagnieżdżonych-helperów"></span><span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Szukaj zrzucalnych, zagnieżdżonych procesów pomocniczych

Nowsze badania notaryzowanych aplikacji macOS wciąż wykrywają **`get-task-allow` w zagnieżdżonych procesach pomocniczych**, a nie w głównym pliku binarnym GUI. Jeśli aplikacja najwyższego poziomu wygląda na wzmocnioną, przed rezygnacją sprawdź jej **usługi XPC**, **elementy logowania**, **narzędzia pomocnicze** i dołączone narzędzia CLI:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Zagnieżdżony plik wykonywalny z `get-task-allow` jest często najłatwiejszym miejscem do podłączenia się za pomocą `lldb`, zrzucenia pliku core lub odczytania pamięci przy użyciu niestandardowego klienta `task_for_pid`, nawet gdy główna aplikacja jest lepiej zabezpieczona.

## <span class="translation-source-anchor" id="selektywne-zrzuty-za-pomocą-frida-lub-userland-readers"></span><span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Selektywne zrzuty za pomocą Frida lub czytników działających w przestrzeni użytkownika

Gdy pełny zrzut pliku core zawiera zbyt dużo szumu, zrzucenie tylko **interesujących, czytelnych zakresów** jest często szybsze. Frida jest szczególnie przydatna, ponieważ dobrze sprawdza się w przypadku **ukierunkowanego wyodrębniania danych**, gdy można już podłączyć się do procesu.

Przykładowe podejście:

1. Wylicz czytelne/zapisywalne zakresy
2. Filtruj według modułu, sterty, stosu lub pamięci anonimowej
3. Zrzucaj tylko regiony zawierające potencjalnie interesujące ciągi znaków, klucze, protobufy, dane plist/XML lub odszyfrowany kod/dane

Minimalny przykład Frida zrzucający wszystkie czytelne, anonimowe zakresy:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Jest to przydatne, gdy chcesz uniknąć ogromnych plików core i zbierać tylko:

- Fragmenty sterty aplikacji zawierające sekrety
- Anonimowe regiony utworzone przez niestandardowe packery lub loadery
- Strony kodu JIT / rozpakowanego kodu po zmianie uprawnień

Gdy proces docelowy nadal **przydziela / zwalnia pamięć** podczas zrzutu, w przypadku niestabilnych zakresów preferuj prymityw Fridy **`readVolatile()`** zamiast `readByteArray()`. Jest wolniejszy, ale zapobiega zabiciu procesu docelowego, jeśli strona stanie się nieczytelna w trakcie odczytu. Przy większych zrzutach można też wygodniej przesyłać fragmenty za pomocą `send(..., data)` i kompresować je po stronie kontrolera, zamiast tworzyć tysiące małych plików w procesie docelowym.

Istnieją też starsze narzędzia działające w przestrzeni użytkownika, takie jak [`readmem`](https://github.com/gdbinit/readmem), ale przydają się głównie jako **materiały źródłowe** dotyczące zrzutów w stylu bezpośredniego użycia `task_for_pid`/`vm_read` i nie są dobrze utrzymywane z myślą o nowoczesnych procesach roboczych na Apple Silicon.

## <span class="translation-source-anchor" id="migawki-heap--vm-z-memgraph"></span><span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Migawki sterty / VM w formacie `.memgraph`

Jeśli interesują Cię głównie **obiekty sterty**, **pochodzenie alokacji** lub migawka, którą można przenieść na inny komputer, plik `.memgraph` jest często praktyczniejszy niż ogromny plik core Mach-O. Narzędzia `leaks` mogą wygenerować go z działającego procesu:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Następnie przeprowadź jego wstępną analizę w trybie offline za pomocą standardowych narzędzi Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` to główny powód, by zachować zrzut `-fullContent`, ponieważ etykiety opisujące zawartość pamięci są pomijane w minimalnym pliku `.memgraph`.

Jest to szczególnie przydatne, gdy:

- Chcesz uzyskać **mniejszą migawkę, którą łatwo udostępnić**, zamiast pełnego zrzutu pamięci
- Włączono `MallocStackLogging` i chcesz uzyskać **backtrace’y alokacji**
- Znasz już **interesujący adres sterty** i chcesz podążyć tym tropem za pomocą `malloc_history`
- Potrzebujesz szybkiego **zestawienia VM/sterty**, zanim zdecydujesz, czy pełny zrzut jest wart dodatkowego szumu

### <span class="translation-source-anchor" id="wstępna-analiza-różnicowa-memgraph"></span><span class="translation-source-anchor" id="differential-memgraph-triage"></span>Analiza różnicowa memgraph

Jeśli masz kontrolę nad sposobem uruchamiania celu, włącz **historyczne logowanie alokacji** przed uruchomieniem, aby późniejsze migawki zachowały przydatne backtrace’y alokacji i zwalniania:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Następnie przechwyć migawki przed interesującą akcją i po niej, a potem porównaj je offline:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

To praktyczny sposób na wyizolowanie **obiektów pojawiających się po uwierzytelnieniu**, **dużych buforów `CFData`** lub **anonimowych obszarów VM**, które pojawiają się dopiero po etapie deszyfrowania, rozpakowywania lub pobierania sekretu.

## <span class="translation-source-anchor" id="cele-oparte-w-dużej-mierze-na-swift-swift-inspect"></span><span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Cele intensywnie korzystające ze Swifta: `swift-inspect`

W przypadku aplikacji, które przechowują cenne dane w **obiektach środowiska uruchomieniowego Swifta**, `swift-inspect` może stanowić dobre uzupełnienie LLDB lub Fridy. Zamiast najpierw zrzucać wszystko, możesz odpytywać konkretne struktury środowiska uruchomieniowego Swifta w działającym procesie:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Przydaje się to do identyfikowania:

- Dużych tablic Swift buforujących interesujące dane
- Alokacji metadanych ujawniających typy załadowane w czasie wykonywania
- Stanu współbieżności Swift (`Task`, relacje między aktorami i wątkami) przed wykonaniem bardziej ukierunkowanego zrzutu

Aby przeprowadzić dalszą analizę obiektów w czasie wykonywania, gdy masz już możliwość sprawdzenia procesu, zajrzyj na [dedykowaną stronę poświęconą obiektom w pamięci](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="szybkie-uwagi-dotyczące-triage"></span><span class="translation-source-anchor" id="quick-triage-notes"></span>Notatki do szybkiej analizy

- `sysctl vm.swapusage` to nadal szybki sposób na sprawdzenie **użycia swapu** i tego, czy swap jest **szyfrowany**.
- `sleepimage` pozostaje istotny głównie w scenariuszach **hibernacji/bezpiecznego uśpienia**, ale nowoczesne systemy często go chronią, dlatego należy traktować go jako **źródło artefaktów do sprawdzenia**, a nie niezawodną metodę pozyskiwania danych.
- W nowszych wersjach macOS **zrzut na poziomie procesu** jest na ogół bardziej realistyczny niż **obrazowanie całej pamięci fizycznej**, chyba że masz kontrolę nad polityką rozruchu, stanem SIP i ładowaniem kextów.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Zezwolić na get-task-allow czy nie: analiza bezpieczeństwa macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Strona podręcznika leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
