# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Zrzut pamięci w macOS

{{#include ../../../banners/hacktricks-training.md}}

W przypadku pozyskanych obrazów pamięci systemowej lub małych zrzutów awaryjnych skorzystaj z [indeksu wieloplatformowych narzędzi do analizy pamięci](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Ta strona łączy informacje o pozyskiwaniu danych z macOS oraz analizie procesów i sterty.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Artefakty pamięci

### <span class="translation-source-anchor" id="swap-files"></span>Pliki wymiany

Pliki wymiany, takie jak `/private/var/vm/swapfile0`, służą jako **pamięć podręczna, gdy pamięć fizyczna jest pełna**. Gdy w pamięci fizycznej zabraknie miejsca, jej dane są przenoszone do pliku wymiany, a następnie w razie potrzeby przywracane do pamięci fizycznej. Może być obecnych wiele plików wymiany o nazwach takich jak swapfile0, swapfile1 i tak dalej.

### <span class="translation-source-anchor" id="hibernate-image"></span>Obraz hibernacji

Plik znajdujący się w `/private/var/vm/sleepimage` odgrywa kluczową rolę podczas **hibernacji**. **Podczas hibernacji systemu OS X dane z pamięci są zapisywane w tym pliku**. Po wybudzeniu komputera system pobiera z niego dane pamięci, umożliwiając użytkownikowi kontynuowanie pracy od miejsca, w którym ją przerwał.

We współczesnych systemach macOS plik ten jest zwykle szyfrowany, co utrudnia odzyskiwanie danych.

- Aby sprawdzić, czy plik sleepimage jest szyfrowany, można uruchomić polecenie `sysctl vm.swapusage`. Wyświetli ono informację, czy plik jest szyfrowany.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Dzienniki presji pamięci

Innym artefaktem związanym z pamięcią w macOS jest **dziennik presji pamięci**. Dzienniki te zawierają informacje o użyciu pamięci i zdarzeniach związanych z presją pamięci, dzięki czemu mogą pomóc wyjaśnić, jak system zarządzał pamięcią na przestrzeni czasu. Starsze wersje mogą przechowywać odpowiednie pliki w `/var/log`; nowsze udostępniają również informacje o presji pamięci w dzienniku ujednoliconym i raportach diagnostycznych.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Zrzucanie pamięci za pomocą osxpmem

Aby zrzucić pamięć fizyczną w obsługiwanych, starszych wersjach macOS, można użyć [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Uwaga**: Obecnie jest to głównie **przestarzała procedura** . `osxpmem` wymaga załadowania rozszerzenia jądra, projekt [Rekall](https://github.com/google/rekall) został zarchiwizowany, najnowsze wydanie pochodzi z **2017** roku, a opublikowany plik binarny jest przeznaczony dla komputerów **Mac z procesorami Intel**. W obecnych wersjach macOS, zwłaszcza na urządzeniach z **Apple Silicon**, pozyskiwanie pełnej zawartości pamięci RAM za pomocą kextów jest zwykle blokowane przez współczesne ograniczenia dotyczące rozszerzeń jądra, SIP i wymogi podpisywania platformy. W praktyce na nowoczesnych systemach częściej wykonuje się **zrzut ograniczony do procesu** zamiast obrazu całej pamięci RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Jeśli pojawi się ten błąd: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Można go naprawić, wykonując:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

**Inne błędy** można naprawić, **zezwalając na załadowanie kexta** w sekcji „Bezpieczeństwo i prywatność --> Ogólne” — wystarczy kliknąć **„Zezwól”** .

Można też użyć tego **jednowierszowego polecenia** , aby pobrać aplikację, załadować kext i zrzucić pamięć:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Zrzut pamięci działającego procesu za pomocą LLDB

W przypadku **nowszych wersji macOS** najpraktyczniejszym rozwiązaniem jest zazwyczaj zrzucenie pamięci **konkretnego procesu** , zamiast próby zrzucenia całej pamięci fizycznej.

LLDB może zapisać plik zrzutu Mach-O z działającego procesu:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Domyślnie zwykle tworzy to **zrzut typu skinny**. Aby wymusić uwzględnienie przez LLDB całej zmapowanej pamięci procesu:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Przydatne polecenia do wykonania przed zrzutem:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Zwykle wystarcza to, gdy celem jest odzyskanie:

- Odszyfrowanych bloków konfiguracji
- Tokenów, plików cookie lub danych uwierzytelniających przechowywanych w pamięci
- Tajemnic w postaci zwykłego tekstu, chronionych wyłącznie podczas przechowywania
- Odszyfrowanych stron Mach-O po rozpakowaniu / JIT / poprawkach w czasie działania

Jeśli proces docelowy jest chroniony przez **wzmocnione środowisko uruchomieniowe** albo `taskgated` odmawia dołączenia, zwykle konieczne jest spełnienie jednego z poniższych warunków:

- Proces docelowy ma ustawione **`get-task-allow`**
- Debugger jest podpisany z odpowiednim **uprawnieniem debuggera**
- Masz uprawnienia **root** , a proces docelowy jest procesem innej firmy bez wzmocnionej ochrony

Więcej informacji o uzyskiwaniu portu zadania i możliwościach, jakie on daje:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Szybkie kontrole przed dołączeniem

Zanim poświęcisz czas na LLDB/Frida, szybko sprawdź, czy zrzucenie pamięci procesu docelowego jest w praktyce **możliwe**:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

W praktyce zwykle oznacza to, że:

- Aplikację innej firmy dostarczoną z **`get-task-allow`** można często bezpośrednio zrzucić za pomocą LLDB, a taki zrzut może ujawnić dane chronione przez TCC, do których aplikacja miała już dostęp.<sup>[[1]](#references)</sup>
- Proces docelowy z **wzmocnioną ochroną** i bez `get-task-allow` zwykle odrzuci próbę dołączenia, nawet z uprawnieniami `root`, chyba że masz kontrolę nad odpowiednimi uprawnieniami debuggera lub ścieżką zasad.
- Procesy innych firm bez wzmocnionej ochrony to nadal najłatwiejsze cele dla `lldb`, `vmmap`, Fridy lub własnych narzędzi odczytujących dane za pomocą `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Poszukaj zrzucalnych procesów pomocniczych zagnieżdżonych w aplikacji

Nowsze badania nad aplikacjami macOS poświadczonymi notarialnie wciąż ujawniają **`get-task-allow` w zagnieżdżonych procesach pomocniczych** , a nie w głównym pliku binarnym interfejsu graficznego. Gdy aplikacja najwyższego poziomu wygląda na chronioną przez wzmocnione środowisko, przed rezygnacją sprawdź jej **usługi XPC**, **elementy logowania**, **narzędzia pomocnicze** i dołączone narzędzia CLI:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Zagnieżdżony plik wykonywalny z `get-task-allow` jest często najłatwiejszym miejscem do podłączenia się za pomocą `lldb`, zrzucenia zrzutu pamięci lub pobrania pamięci przy użyciu własnego klienta `task_for_pid`, nawet jeśli główna aplikacja jest lepiej zabezpieczona.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Selektywne zrzuty za pomocą Fridy lub czytników działających w przestrzeni użytkownika

Gdy pełny zrzut pamięci zawiera zbyt dużo zbędnych danych, często szybciej jest zrzucić tylko **interesujące, czytelne obszary** . Frida jest szczególnie przydatna, ponieważ dobrze sprawdza się przy **ukierunkowanym pobieraniu danych** , gdy można już podłączyć się do procesu.

Przykładowe podejście:

1. Wylicz czytelne/zapisywalne obszary
2. Filtruj według modułu, sterty, stosu lub pamięci anonimowej
3. Zrzucaj tylko obszary zawierające potencjalne ciągi znaków, klucze, dane protobuf, bloby plist/XML lub odszyfrowany kod/dane

Minimalny przykład użycia Fridy do zrzucenia wszystkich czytelnych obszarów anonimowych:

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

Przydaje się to, gdy chcesz uniknąć ogromnych plików zrzutu pamięci i zebrać tylko:

- Fragmenty sterty aplikacji zawierające sekrety
- Obszary anonimowe utworzone przez niestandardowe pakery lub programy ładujące
- Strony kodu JIT / rozpakowanego po zmianie uprawnień

Gdy cel **przydziela / zwalnia** pamięć podczas zrzucania, w przypadku niestabilnych obszarów użyj prymitywu Fridy **`readVolatile()`** zamiast `readByteArray()`. Jest wolniejszy, ale zapobiega zakończeniu działania procesu docelowego, jeśli strona stanie się nieczytelna w trakcie odczytu. W przypadku większych zrzutów danych wygodniej może też być przesyłanie fragmentów za pomocą `send(..., data)` i kompresowanie ich po stronie kontrolera, zamiast tworzenia tysięcy małych plików w procesie docelowym.

Istnieją również starsze narzędzia działające w przestrzeni użytkownika, takie jak [`readmem`](https://github.com/gdbinit/readmem), ale przydają się głównie jako **materiały źródłowe** dotyczące zrzucania danych bezpośrednio za pomocą `task_for_pid`/`vm_read` i nie są dobrze utrzymywane pod kątem współczesnych środowisk Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Migawki sterty / VM w formacie `.memgraph`

Jeśli interesują Cię przede wszystkim **obiekty sterty**, **pochodzenie alokacji** lub migawka, którą można przenieść na inną maszynę, plik `.memgraph` jest często praktyczniejszy niż ogromny zrzut Mach-O. Narzędzie `leaks` może wygenerować go z działającego procesu:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Następnie przeanalizuj go offline za pomocą standardowych narzędzi Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

`stringdups` to główny powód, by zachować zrzut `-fullContent`, ponieważ etykiety opisujące zawartość pamięci są pomijane w minimalnym pliku `.memgraph`.

Przydaje się to szczególnie wtedy, gdy:

- Chcesz uzyskać **mniejszą migawkę, którą można łatwo udostępnić** , zamiast pełnego zrzutu pamięci
- Opcja `MallocStackLogging` była włączona i chcesz uzyskać **ścieżki wywołań alokacji**
- Znasz już **interesujący adres sterty** i chcesz prześledzić jego historię za pomocą `malloc_history`
- Potrzebujesz szybkiego **zestawienia VM/heap** , zanim zdecydujesz, czy pełny zrzut jest wart tego zamieszania

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Wstępna analiza różnicowa memgraph

Jeśli kontrolujesz sposób uruchamiania procesu docelowego, włącz **rejestrowanie historycznych alokacji** przed uruchomieniem, aby późniejsze migawki zachowały przydatne ślady stosu alokacji i zwalniania pamięci:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Następnie przechwyć migawki przed interesującą operacją i po niej, a potem porównaj je w trybie offline:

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

To praktyczny sposób na wyodrębnienie **obiektów powstałych po uwierzytelnieniu**, **dużych buforów `CFData`** lub **anonimowych regionów VM** , które pojawiają się dopiero po etapie deszyfrowania, rozpakowywania lub pobierania sekretu.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Cele intensywnie korzystające ze Swifta: `swift-inspect`

W przypadku aplikacji przechowujących cenne dane w **obiektach środowiska uruchomieniowego Swifta**, `swift-inspect` może dobrze uzupełniać LLDB lub Fridę. Zamiast najpierw zrzucać wszystko, możesz odpytywać konkretne struktury środowiska uruchomieniowego Swifta w działającym procesie:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Przydaje się to do identyfikowania:

- Dużych tablic Swifta buforujących interesujące dane
- Alokacji metadanych ujawniających typy załadowane w czasie działania
- Stanu współbieżności Swifta (`Task`, aktor, powiązania wątków) przed wykonaniem bardziej ukierunkowanego zrzutu

Aby przeprowadzić dokładniejszą analizę obiektów w czasie działania, gdy możesz już sprawdzić proces, zobacz [dedykowaną stronę o obiektach w pamięci](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Krótkie notatki z analizy wstępnej

- `sysctl vm.swapusage` to nadal szybki sposób na sprawdzenie **użycia pliku wymiany** i tego, czy plik wymiany jest **szyfrowany**.
- `sleepimage` ma znaczenie głównie w scenariuszach **hibernacji/bezpiecznego uśpienia** , ale nowoczesne systemy zwykle je chronią, więc należy traktować je jako **źródło artefaktów do sprawdzenia**, a nie niezawodną metodę pozyskiwania danych.
- W nowszych wersjach macOS **zrzut na poziomie procesu** jest na ogół bardziej realistyczny niż **pełny obraz pamięci fizycznej** , chyba że kontrolujesz zasady rozruchu, stan SIP i ładowanie kextów.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Czy zezwolić na get-task-allow? Analiza bezpieczeństwa macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [strona podręcznika leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
