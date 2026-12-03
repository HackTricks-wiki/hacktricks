# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Wstrzykiwanie do procesu Windows za pomocą nazw wątków i oczekujących wątków

{{#include ../banners/hacktricks-training.md}}

Thread Name-Calling (TNC) przesyła bajty do działającego procesu bez użycia `WriteProcessMemory`; Waiting Thread Hijacking (WTH) uruchamia je w istniejącym wątku bez użycia `SetThreadContext` ani tworzenia zdalnego wątku.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Są to **mechanizmy wstrzykiwania do procesu, a nie luki umożliwiające eskalację uprawnień**: wstrzykujący nadal musi mieć dostęp do procesu docelowego i jego wątku. Interfejsy API opisów wątków wymagają systemu Windows 10 w wersji 1607 lub nowszej.<sup>[[1]](#references)[[3]](#references)</sup> Zobacz [Omijanie programów antywirusowych (AV)](av-bypass.md), aby poznać inne metody wstrzykiwania i unikania wykrycia.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: kopiowanie ładunku po stronie procesu docelowego

`NtSetInformationThread(ThreadNameInformation)` kopiuje przekazany obiekt `UNICODE_STRING` do obszaru przechowywania nazwy wątku. Wywołanie `GetThreadDescription` **wewnątrz procesu docelowego** tworzy następnie kopię tej nazwy na stercie trybu użytkownika. Dzięki temu przesyłanie ładunku jest oddzielone od końcowego kopiowania pamięci: wstrzykujący może odczytać zwrócony **wskaźnik** do sterty, a APC wykonujący `RtlMoveMemory` wewnątrz procesu docelowego kopiuje bajty do miejsca docelowego.<sup>[[1]](#references)</sup> Oryginalna technika obsługuje również specjalne APC trybu użytkownika; implementacja WhisperHijack używa natomiast zwykłego `NtQueueApcThread` w oczekującym wątku.<sup>[[1]](#references)[[3]](#references)</sup>

Dla każdego fragmentu o rozmiarze do `0xFFFE` bajtów PoC stosuje następującą kolejność. Zduplikowane zdarzenie z automatycznym resetowaniem sygnalizuje zakończenie dopiero po wypełnieniu przez proces docelowy tymczasowego slotu; wstrzykujący czeka na ten sygnał, zanim odczyta wskaźnik. Zdarzenie potwierdza obsługę APC przekazującego wskaźnik do sterty, a nie późniejszego APC kopiującego dane. Po zakolejkowaniu operacji kopiowania PoC wysyła sygnał do tego samego wątku i polega na kolejności APC, zamiast używać drugiego sygnału zakończenia.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

Adres tymczasowego slotu musi być zapisywalny w procesie docelowym i znany wstrzykującemu, zanim ten cokolwiek pod tym adresem zapisze. Oryginalny PoC używa `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> WhisperHijack udostępnia też `PEB.PostProcessInitRoutine`, a domyślnie korzysta z `TEB.TlsSlots[63]` (lokalizowanego za pomocą `NtQueryInformationThread(ThreadBasicInformation)`). Nie ma **gwarancji, że slot TLS jest nieużywany** w każdym procesie docelowym; nadpisanie aktywnego slotu może zakłócić działanie wątku. Włącz dokładnie jedną opcję w pliku `Main.c`. Kontrole czasu kompilacji odrzucają brakujące lub sprzeczne wybory PEB/TEB.<sup>[[4]](#references)</sup>

Zwykłe wywołanie `RtlInitUnicodeString` zatrzymałoby się na osadzonym szerokim znaku null. Aby przenosić dane binarne, zainicjuj długość `UNICODE_STRING` za pomocą bufora wypełniającego o tym samym rozmiarze, który nie zawiera znaków null, zastąp bajty pola `Buffer` właściwym fragmentem, a następnie przekaż go do `NtSetInformationThread`. Ten transfer oparty na długości różni się od przekazania kodu powłoki bezpośrednio do `SetThreadDescription` jako ciągu zakończonego znakiem null.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: powrót z oczekiwania na kolejkę

Wylicz wątki za pomocą `NtQuerySystemInformation(SystemProcessInformation)` i wyszukaj te, dla których `ThreadState == Waiting` oraz `WaitReason == WrQueue`. Wątek zablokowany w opakowaniu syscalla, takim jak `NtWaitForWorkViaWorkerFactory`, ma zapisany adres powrotu wywołującego pod adresem `[Rsp]`. Zastąpienie tego miejsca na stosie przekierowuje instrukcję `ret` opakowania do procedury pośredniczącej, bez zmiany `Rip` za pomocą `SetThreadContext`. Procedura pośrednicząca musi zachować flagi i rejestry, wykonać **call** ładunku, który wraca, odtworzyć stan, a następnie wykonać skok pod zapisany pierwotny adres powrotu.<sup>[[2]](#references)[[3]](#references)</sup>

W PoC dla x64 procedura pośrednicząca ma 8-bajtowe miejsce na zapisany adres powrotu pod adresem `+0x00`, instrukcje pod adresem `+0x08`, a ładunek pod adresem `+0x45`. Do miejsca na stosie trafia `allocation_base + 0x08`, a nie adres miejsca na dane. Sam `WrQueue` **nie jest dowodem** oczekiwania na fabrykę wątków: pierwotne badanie wskazuje również `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` jako ścieżkę oczekiwania na kolejkę. Przed poleganiem na tym układzie sprawdź rzeczywisty stos oczekiwania/wywołań oraz to, czy `[Rsp]` jest zamierzonym miejscem na adres powrotu.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Łączenie TNC i WTH bez zapisów międzyprocesowych

WhisperHijack prezentuje połączony przepływ pracy w odniesieniu do istniejącego natywnego procesu x64. Jego Writer wybiera kandydujący proces/wątek, a proces potomny Flipper dziedziczy uchwyty potrzebne do końcowego przekazania. Żądane uprawnienia uchwytu procesu obejmują `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **a nie** `PROCESS_VM_WRITE`; mimo to bieżący PoC otwiera wątek z uprawnieniami `THREAD_ALL_ACCESS`. Nadal obowiązują kontrole dostępu i mechanizmy ograniczające procesy.<sup>[[3]](#references)[[4]](#references)</sup>

Połączony PoC stosuje następującą sekwencję; APC kopiujące pamięć są wykonywane w procesie docelowym, a nie za pośrednictwem uchwytu z prawami zdalnego zapisu.<sup>[[4]](#references)</sup>

1. Zarezerwuj w procesie docelowym wolne bloki wyrównane do 64 KB, a następnie zatwierdź ich strony 4 KB jako `PAGE_READWRITE`. PoC sprawdza stałe adresy kandydujące za pomocą `NtQueryVirtualMemory`; adresy te są wyborem implementacyjnym, a nie wymogiem TNC ani WTH.
2. Zmontuj `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, gdzie końcowy wskaźnik to `allocation_base + 0x08`. Dostarcz ten bufor za pomocą pętli fragmentów TNC.
3. W Flipperze pobierz wartość `Rsp` oczekującego wątku za pomocą `NtGetContextThread(CONTEXT_CONTROL)`. Dodaj do kolejki APC wykonywane w procesie docelowym, które wywoła `RtlMoveMemory`, aby skopiować pierwotną 8-bajtową wartość spod adresu `[Rsp]` do miejsca na dane procedury pośredniczącej.
4. Zmień uprawnienia przygotowanego regionu na wykonywalne za pomocą `NtProtectVirtualMemory`. Ten PoC wybiera `PAGE_EXECUTE_READWRITE`, ponieważ jego polimorficzny ładunek sam się dekoduje; WTH samo w sobie nie wymaga ładunku modyfikującego własny kod.
5. Dodaj do kolejki kolejne APC wykonywane w procesie docelowym, które wywoła `RtlMoveMemory`, aby skopiować **wcześniej przygotowany wskaźnik końcowy** pod adres `[Rsp]`, a następnie wywołaj `NtAlertThread`. Kolejność FIFO APC sprawia, że pierwotny adres powrotu zostaje zapisany przed jego zastąpieniem; powrót z opakowania trafia do procedury pośredniczącej, a po powrocie z ładunku wznawia działanie pierwotnego wywołującego.

Brak `NtWriteVirtualMemory` **nie** oznacza, że nie dochodzi do zapisów w procesie docelowym: `GetThreadDescription` i `RtlMoveMemory` wykonują je wewnątrz procesu docelowego.<sup>[[1]](#references)[[3]](#references)</sup> Dostarczenie zwykłego APC użytkownika zależy również od tego, czy wybrany wątek obsłuży swoją kolejkę APC; migawka `WrQueue` i alert nie dają ogólnej gwarancji natychmiastowego wykonania.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Przykład nie tworzy zdalnego wątku, nie zawiesza go ani bezpośrednio nie zastępuje kontekstu, ale pozostaje widoczny ze względu na swoje APC i zmianę uprawnień ochrony.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Check Point Research – wywoływanie nazwy wątku](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – przejmowanie wątku oczekującego](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – PoC WhisperHijack i plik README](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – implementacja Main.c WhisperHijack](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
