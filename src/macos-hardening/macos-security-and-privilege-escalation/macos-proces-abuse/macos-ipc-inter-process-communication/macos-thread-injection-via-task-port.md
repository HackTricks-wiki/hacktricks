# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>Wstrzykiwanie do wątków macOS za pomocą portu zadania

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="code"></span>Kod

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## <span class="translation-source-anchor" id="1-thread-hijacking"></span>1. Przejęcie wątku

Najpierw na porcie zadania wywoływana jest funkcja `task_threads()`, aby pobrać listę wątków ze zdalnego zadania. Do przejęcia wybierany jest wątek. To podejście różni się od konwencjonalnych metod wstrzykiwania kodu, ponieważ utworzenie nowego zdalnego wątku jest zabronione przez mechanizm ograniczający, który blokuje `thread_create_running()`.<sup>[[1]](#references)</sup>

Aby przejąć kontrolę nad wątkiem, wywoływana jest funkcja `thread_suspend()`, która wstrzymuje jego działanie.<sup>[[1]](#references)</sup>

Jedynymi dozwolonymi operacjami na zdalnym wątku są jego **zatrzymywanie** i **wznawianie** oraz **pobieranie**/**modyfikowanie** wartości jego rejestrów. Zdalne wywołania funkcji inicjuje się przez ustawienie rejestrów od `x0` do `x7` na **argumenty**, skonfigurowanie `pc` tak, aby wskazywał żądaną funkcję, i wznowienie wątku. Aby wątek nie uległ awarii po powrocie, należy wykryć ten powrót.<sup>[[1]](#references)</sup>

Jedna ze strategii polega na zarejestrowaniu dla zdalnego wątku **procedury obsługi wyjątków** za pomocą `thread_set_exception_ports()` i ustawieniu rejestru `lr` na nieprawidłowy adres przed wywołaniem funkcji. Po wykonaniu funkcji wyzwala to wyjątek, wysyłając komunikat do portu wyjątków i umożliwiając sprawdzenie stanu wątku w celu odzyskania wartości zwracanej. Alternatywnie, zgodnie z rozwiązaniem zastosowanym w exploicie *triple_fetch* Iana Beera, `lr` ustawia się tak, by wykonywał nieskończoną pętlę; następnie nieustannie monitoruje się rejestry wątku, aż `pc` wskaże tę instrukcję.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Porty Mach do komunikacji

Kolejny etap polega na utworzeniu portów Mach, które umożliwią komunikację ze zdalnym wątkiem. Porty te służą do przekazywania między zadaniami dowolnych praw do wysyłania i odbierania.<sup>[[1]](#references)</sup>

Do komunikacji dwukierunkowej tworzy się dwa prawa do odbierania z portów Mach: jedno w zadaniu lokalnym, a drugie w zdalnym. Następnie prawo do wysyłania dla każdego portu przekazuje się do zadania po drugiej stronie, co umożliwia wymianę komunikatów.<sup>[[1]](#references)</sup>

W przypadku portu lokalnego prawo do odbierania należy do zadania lokalnego. Port tworzy się za pomocą `mach_port_allocate()`. Wyzwanie polega na przekazaniu prawa do wysyłania do tego portu do zadania zdalnego.<sup>[[1]](#references)</sup>

Jedna ze strategii polega na wykorzystaniu `thread_set_special_port()` do umieszczenia prawa do wysyłania do portu lokalnego w `THREAD_KERNEL_PORT` zdalnego wątku. Następnie zdalnemu wątkowi zleca się wywołanie `mach_thread_self()`, aby uzyskać to prawo do wysyłania.<sup>[[1]](#references)</sup>

W przypadku portu zdalnego proces przebiega zasadniczo odwrotnie. Zdalny wątek otrzymuje polecenie utworzenia portu Mach za pomocą `mach_reply_port()` (ponieważ `mach_port_allocate()` nie nadaje się do tego ze względu na sposób zwracania wyniku). Po utworzeniu portu w zdalnym wątku wywołuje się `mach_port_insert_right()`, aby ustanowić prawo do wysyłania. Następnie prawo to umieszcza się w jądrze za pomocą `thread_set_special_port()`. Po powrocie do zadania lokalnego za pomocą `thread_get_special_port()` na zdalnym wątku uzyskuje się prawo do wysyłania do nowo przydzielonego portu Mach w zadaniu zdalnym.<sup>[[1]](#references)</sup>

Po wykonaniu tych kroków porty Mach są ustanowione, co stanowi podstawę komunikacji dwukierunkowej.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Podstawowe mechanizmy odczytu i zapisu pamięci

W tej sekcji skupiamy się na wykorzystaniu prymitywu wykonywania kodu do ustanowienia podstawowych mechanizmów odczytu i zapisu pamięci. Te początkowe kroki mają kluczowe znaczenie dla uzyskania większej kontroli nad procesem zdalnym, choć prymitywy na tym etapie nie będą zbyt przydatne. Wkrótce zostaną zastąpione bardziej zaawansowanymi wersjami.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Odczyt i zapis pamięci za pomocą prymitywu execute

Celem jest odczytywanie i zapisywanie pamięci za pomocą określonych funkcji. Aby **odczytać pamięć**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Aby **zapisać pamięć**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Tym funkcjom odpowiada następujący kod asemblera:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Identyfikowanie odpowiednich funkcji

Skanowanie popularnych bibliotek pozwoliło znaleźć odpowiednie funkcje do tych operacji:<sup>[[1]](#references)</sup>

1. **Odczyt pamięci — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Zapis pamięci — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

Aby wykonać 64-bitowy zapis pod dowolnym adresem:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Po przygotowaniu tych prymitywów można przejść do tworzenia pamięci współdzielonej, co stanowi istotny postęp w kontrolowaniu procesu zdalnego.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Konfiguracja pamięci współdzielonej

Celem jest utworzenie pamięci współdzielonej między zadaniami lokalnymi i zdalnymi, co upraszcza przesyłanie danych i umożliwia wywoływanie funkcji z wieloma argumentami. Podejście to wykorzystuje `libxpc` oraz typ obiektu `OS_xpc_shmem`, który bazuje na wpisach pamięci Mach.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Przegląd procesu

1. **Przydzielanie pamięci**
   * Przydziel pamięć do współdzielenia za pomocą `mach_vm_allocate()`.  
   * Użyj `xpc_shmem_create()`, aby utworzyć obiekt `OS_xpc_shmem` dla przydzielonego obszaru.
2. **Tworzenie pamięci współdzielonej w procesie zdalnym**
   * Przydziel pamięć na obiekt `OS_xpc_shmem` w procesie zdalnym (`remote_malloc`).  
   * Skopiuj lokalny obiekt szablonowy; nadal trzeba poprawić osadzone prawo wysyłania Mach pod przesunięciem `0x18`.
3. **Korygowanie wpisu pamięci Mach**
   * Wstaw prawo wysyłania za pomocą `thread_set_special_port()` i nadpisz pole `0x18` nazwą zdalnego wpisu.
4. **Finalizacja**
   * Zweryfikuj zdalny obiekt i zmapuj go za pomocą zdalnego wywołania `xpc_shmem_remote()`.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Pełna kontrola

Gdy dostępne jest już dowolne wykonywanie kodu i kanał zwrotny oparty na pamięci współdzielonej, faktycznie przejmujesz kontrolę nad procesem docelowym:<sup>[[1]](#references)</sup>

* **Dowolny odczyt/zapis pamięci** — użyj `memcpy()` między obszarami lokalnym i współdzielonym.  
* **Wywołania funkcji z > 8 argumentami** — umieść dodatkowe argumenty na stosie zgodnie z konwencją wywołań arm64.  
* **Przekazywanie portów Mach** — przekazuj uprawnienia w komunikatach Mach za pośrednictwem ustanowionych portów.  
* **Przekazywanie deskryptorów plików** — wykorzystaj fileporty (zob. *triple_fetch*).

Wszystko to opakowano w bibliotekę [`threadexec`](https://github.com/bazad/threadexec), aby ułatwić ponowne wykorzystanie.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Specyfika Apple Silicon (arm64e)

Na urządzeniach Apple Silicon (arm64e) **kody uwierzytelniania wskaźników (PAC)** chronią wszystkie adresy powrotu i wiele wskaźników funkcji. Techniki przejmowania wątku, które *wykorzystują istniejący kod* , nadal działają, ponieważ oryginalne wartości w `lr`/`pc` mają już prawidłowe podpisy PAC. Problemy pojawiają się, gdy próbujesz skoczyć do pamięci kontrolowanej przez atakującego:

1. Przydziel pamięć wykonywalną w procesie docelowym (zdalne `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. Skopiuj swój ładunek.
3. Podpisz wskaźnik w *zdalnym* procesie:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Ustaw `pc = ptr` w stanie przejętego wątku.

Możesz też zachować zgodność z PAC, łącząc istniejące gadżety/funkcje (tradycyjne ROP).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Wykrywanie i wzmacnianie zabezpieczeń za pomocą EndpointSecurity

Framework **EndpointSecurity (ES)** udostępnia zdarzenia jądra, które pozwalają obrońcom obserwować próby wstrzykiwania wątków lub im zapobiegać:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – wywoływane, gdy proces żąda portu zadania innego procesu (np. `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – emitowane za każdym razem, gdy w *innym* zadaniu tworzony jest wątek.<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (dodane w macOS 14 Sonoma) – wskazuje manipulację rejestrami istniejącego wątku.

Minimalny klient Swift, który wypisuje zdarzenia dotyczące zdalnych wątków:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Zapytanie za pomocą **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Uwagi dotyczące hardened runtime

Dystrybucja aplikacji **bez** uprawnienia `com.apple.security.get-task-allow` uniemożliwia atakującym bez uprawnień roota uzyskanie portu zadania. Ochrona integralności systemu (SIP) nadal blokuje dostęp do wielu plików binarnych Apple, ale oprogramowanie innych firm musi jawnie zrezygnować z tej ochrony.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Najnowsze publiczne narzędzia (2023–2025)

| Narzędzie | Rok | Uwagi |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Kompaktowy PoC demonstrujący przejmowanie wątków z uwzględnieniem PAC w systemach Ventura/Sonoma<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | Pomocnik EndpointSecurity używany przez kilku dostawców EDR do wykrywania zdarzeń `REMOTE_THREAD_CREATE` |

> Czytanie kodu źródłowego tych projektów pomaga zrozumieć zmiany w API wprowadzone w macOS 13/14 i zachować zgodność między platformami Intel ↔ Apple Silicon.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Omijanie ograniczeń dotyczących plików binarnych platformy za pomocą task_threads() - bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine — GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE - dokumentacja Apple dla deweloperów](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
