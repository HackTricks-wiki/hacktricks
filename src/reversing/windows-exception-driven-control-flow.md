# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Przepływ sterowania oparty na wyjątkach w systemie Windows i przeciwdziałanie debugowaniu

{{#include ../banners/hacktricks-training.md}}

Chroniony program Windows może używać celowo wywołanego wyjątku jako rozgałęzienia: instrukcja powodująca błąd jest jedynie wejściem do procedury obsługi, która wybiera następny adres kodu użytkownika. Ukrywa to krawędzie przed dezasemblacją liniową i przenosi wybór następnego kroku do mechanizmu obsługi wyjątków.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Znaczenie ma sposób obsługi wyjątków

Debugger dołączony do procesu otrzymuje wyjątek **pierwszej szansy** przed procedurami obsługi aplikacji. Jeśli przekaże zdarzenie jako nieobsłużone, system Windows przeszuka procedury obsługi procesu; wyjątek, dla którego nie ma procedury obsługi, wraca do debuggera jako wyjątek **ostatniej szansy**. Debugger, który przechwytuje zdarzenie punktu przerwania lub pojedynczego kroku, może więc zmienić to, czy zostanie uruchomiona procedura obsługi programu.<sup>[[2]](#references)</sup>

`AddVectoredExceptionHandler(1, handler)` rejestruje w całym procesie procedurę VEH na początku listy procedur wektorowych. Działa ona przed procedurami SEH opartymi na ramkach, ale późniejsza rejestracja z najwyższym priorytetem może umieścić przed nią inną procedurę obsługi. Zwrócenie `EXCEPTION_CONTINUE_SEARCH` pozostawia wyjątek do obsłużenia innym procedurom; `EXCEPTION_CONTINUE_EXECUTION` wznawia wykonanie na podstawie zapisanego `CONTEXT`, uwzględniając zmiany rejestrów wprowadzone przez procedurę obsługi.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Klasyczny SEH na x86 korzysta z połączonych ze stosem rejestracji, które można sprawdzić poleceniem `!exchain`. Natywny x64 używa wpisów `RUNTIME_FUNCTION` w `.pdata` oraz danych odwijania stosu w `.xdata`, a nie łańcucha x86. Nie stosuj [procedury nadpisywania SEH dla x86](../binary-exploitation/stack-overflow/windows-seh-overflow.md) do natywnego procesu x64.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Zamień błąd na krawędź przepływu sterowania

Na przykład dzielnik równy zero może celowo wywołać `EXCEPTION_INT_DIVIDE_BY_ZERO`, zamiast oznaczać błąd w programie. Procedura obsługi musi rozpoznać wyjątek i adres błędu, a następnie ustawić `ContextRecord->Rip` (lub `Eip` w x86) na prawidłowy adres kontynuacji, zanim zwróci `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Poniższy rdzeń procedury obsługi zakłada, że `fault_site` i `continuation` są znanymi adresami w tym samym kontekście przepływu sterowania. Rzeczywista implementacja musi zachować oczekiwany stan stosu i rejestrów; nie może też wznawiać wykonania od tej samej instrukcji powodującej błąd, bo błąd wystąpi ponownie.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Ten sam mechanizm może przechwycić celowe `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) i przekierować wykonanie. **Nie** zwiększaj bezmyślnie wartości `Rip`, aby „pominąć punkt przerwania”: zapisana wartość adresu i wymagane przesunięcie zależą od pułapki, kodowania instrukcji i zachowania debuggera. Porównaj `ExceptionRecord->ExceptionAddress` z zapisanym wskaźnikiem instrukcji i zdeasembluj bajty, zanim wybierzesz adres kontynuacji.<sup>[[8]](#references)</sup> Osobnym przykładem jest moduł ładujący [Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) który wykorzystuje sprzętowy punkt przerwania do zmiany stanu zwracanego przez wywołanie systemowe modułu ładującego.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Materializacja stron wywoływana błędem dostępu

Procedura VEH może przekształcić błąd strony w **leniwy moduł ładujący**, a nie tylko w skok. Zarezerwuj prywatny obszar obrazu z niezatwierdzonymi stronami albo, jeśli to obsługiwane, ustaw ochronę na mapowanych stronach. Przed uruchomieniem obrazu utwórz indeks miejsc relokacji i wpisów IAT według strony docelowej. W przypadku błędu w tym zakresie procedura obsługi zatwierdza stronę lub ustawia ją jako zapisywalną, kopiuje bajty sekcji, stosuje relokacje i importy tej strony, ustawia jej końcowe uprawnienia i zwraca `EXCEPTION_CONTINUE_EXECUTION`. Pierwotna instrukcja jest wykonywana ponownie; **nie** zwiększaj `Rip`, jak w procedurze obsługi pomijającej instrukcję powodującą błąd. Strony, do których nigdy nie uzyskano dostępu, nie muszą zawierać ładunku w pamięci.<sup>[[11]](#references)</sup>

W przypadku naruszenia dostępu `ExceptionRecord->ExceptionAddress` wskazuje **instrukcję** , która spowodowała błąd, a `ExceptionInformation[1]` wskazuje adres, do którego uzyskano dostęp.<sup>[[10]](#references)</sup> Sprawdź kod wyjątku, liczbę parametrów i zakres adresów dostępu przed załadowaniem strony do pamięci; w przeciwnym razie niezwiązany z tym błąd może zostać uznany za żądanie modułu ładującego.<sup>[[10]](#references)[[11]](#references)</sup> `PAGE_GUARD` przy pierwszym dostępie zgłasza `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`), a system Windows automatycznie usuwa bit ochrony strony, dlatego ponowne włączenie ochrony jest osobnym krokiem, a nie ciągłym przechwytywaniem.<sup>[[12]](#references)</sup> Zapewnij dostępność VEH i wszelkich potrzebnych mu metadanych podczas obsługi wyjątku.<sup>[[11]](#references)</sup> W systemie x64 dane rozwijania stosu mogą być potrzebne przed pierwszym błędem; przywołany moduł ładujący ładuje strony do pamięci z wyprzedzeniem, zanim wywoła `DllMain`, aby uniknąć wyścigów podczas inicjalizacji.<sup>[[11]](#references)</sup> Opróżnij pamięć podręczną instrukcji po zapisaniu kodu, a przed jego wykonaniem.<sup>[[13]](#references)</sup>

Aby odtworzyć ten przepływ podczas inżynierii wstecznej, ustaw przerwanie na wyjątkach naruszenia ochrony strony i naruszenia dostępu przy pierwszym zgłoszeniu, a następnie sprawdź rekord wyjątku, po czym przekaż zdarzenie procedurze obsługi aplikacji za pomocą `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Użyj `!vprot` dla adresu, do którego uzyskano dostęp, aby sprawdzić bieżące uprawnienia strony.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Po załadowaniu strony do pamięci przez procedurę obsługi zrzuć jej bajty i porównaj je z obrazem pliku.<sup>[[11]](#references)</sup> Wynik `!vprot` uzyskany po błędzie nie dowodzi, że strona była wcześniej chroniona, ponieważ status ochrony jest jednorazowy.<sup>[[11]](#references)[[12]](#references)</sup> Gdy znany jest już odpowiedni zakres obrazu, zawęź filtry wyjątków lub punkty przerwania w procedurze obsługi, aby uniknąć niezwiązanych błędów.<sup>[[16]](#references)</sup> Zobacz [Automatyzacja obsługi wyjątków w WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception), aby skonfigurować filtry.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Flaga Trap jako bramka zależna od debuggera

Bit `0x100` w `EFLAGS`/`RFLAGS` to flaga Trap (TF). Ustawienie jej powoduje zgłoszenie wyjątku `STATUS_SINGLE_STEP` (`0x80000004`) na granicy następnej instrukcji. Gałąź VEH lub SEH może rozróżnić zdarzenie pojedynczego kroku przekazane aplikacji od zdarzenia obsłużonego przez debugger, ale jest to **heurystyka zależna od polityki obsługi wyjątków debuggera**, a nie wiarygodny dowód na obecność debuggera.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Jeśli procedura obsługi ma wykonać tylko jeden krok, wyczyść `0x100` w kontekście wznowienia, w polu `EFlags`, przed kontynuowaniem. Rozróżniaj też kroki wywołane przez TF od zdarzeń sprzętowych punktów przerwania, sprawdzając adres wyzwalający i stan debugowania; oba rodzaje mogą zgłaszać `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Informacje o ustawieniach WinDbg `sxe`, `sxd` i `sxi` dla wyjątków pierwszego i drugiego stopnia znajdziesz w sekcji [Automatyzacja obsługi wyjątków w WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Check Point Research — Anti-Debug: wyjątki](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn — obsługa wyjątków przez debugger](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Microsoft Learn — AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn — Obsługa wyjątków wektorowych](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn — obsługa wyjątków x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Microsoft Learn — !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn — używanie procedury obsługi wyjątków wektorowych](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research — instrukcje asemblera do wykrywania debugera](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn — architektura x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn — EXCEPTION_RECORD](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon — ładowanie obrazów sterowane błędami](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn — tworzenie stron ochronnych](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Microsoft Learn — VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn — .exr (wyświetlanie rekordu wyjątku)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Microsoft Learn — !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn — filtry wyjątków sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn — gn (kontynuowanie po nieobsłużonym wyjątku)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
