# <span class="translation-source-anchor" id="jtag-and-swd"></span>JTAG i SWD

{{#include ../../banners/hacktricks-training.md}}


## <span class="translation-source-anchor" id="jtag-and-boundary-scan"></span>JTAG i skanowanie graniczne

JTAG (IEEE 1149.1) obsługuje testowanie skanowania granicznego za pomocą komórek umieszczonych wokół pinów wejścia/wyjścia urządzenia. Wiele procesorów udostępnia również za pośrednictwem tego samego portu dostępu testowego (TAP) funkcje debugowania specyficzne dla danego producenta; skanowanie graniczne i debugowanie procesora to powiązane zastosowania JTAG, ale nie synonimy.<sup>[[7]](#references)</sup>

Standard JTAG definiuje **konkretne polecenia służące do przeprowadzania skanowania granicznego**, w tym:

- **BYPASS** wybiera jednobitowy rejestr obejściowy, dzięki czemu można uzyskać dostęp do innych urządzeń w łańcuchu skanowania przy minimalnym narzucie.
- **SAMPLE/PRELOAD** zapisuje wartości pinów podczas normalnej pracy i może wstępnie załadować rejestr skanowania granicznego przed wykonaniem innej instrukcji.
- **EXTEST** ustawia i odczytuje stany pinów.

Może również obsługiwać inne polecenia, takie jak:

- **IDCODE** do identyfikacji urządzenia
- **INTEST** do testowania wewnętrznego urządzenia

Możesz natknąć się na te instrukcje podczas korzystania z narzędzia takiego jak JTAGulator.

### <span class="translation-source-anchor" id="the-test-access-port"></span>Port dostępu testowego

**Port dostępu testowego (TAP)** zapewnia dostęp do logiki testowej JTAG komponentu. Wymagane są cztery sygnały, a `TRST` jest opcjonalny:<sup>[[7]](#references)</sup>

- Wejście zegara testowego (**TCK**) TCK to **zegar** , który określa, jak często kontroler TAP wykonuje pojedyncze działanie (innymi słowy, przechodzi do następnego stanu w maszynie stanów).
- Wejście wyboru trybu testowego (**TMS**) Sygnał TMS steruje **maszyną stanów skończonych**. Przy każdym takcie zegara kontroler JTAG TAP urządzenia sprawdza napięcie na pinie TMS. Jeśli napięcie jest niższe od określonego progu, sygnał uznaje się za niski i interpretuje jako 0; jeśli zaś jest wyższe od określonego progu, sygnał uznaje się za wysoki i interpretuje jako 1.
- Wejście danych testowych (**TDI**) przesuwa szeregowo instrukcję lub dane testowe do wybranego rejestru TAP. Standard IEEE 1149.1 definiuje sposób przesyłania danych przez TAP, natomiast producenci definiują opcjonalne instrukcje i rejestry debugowania.
- Wyjście danych testowych (**TDO**) TDO to pin, który przesyła **dane poza układ**.
- Wejście resetu testowego (**TRST**) Opcjonalny sygnał TRST resetuje maszynę stanów skończonych **do znanego, prawidłowego stanu**. Alternatywnie, jeśli sygnał TMS pozostaje w stanie 1 przez pięć kolejnych cykli zegara, wywołuje reset w taki sam sposób jak pin TRST, dlatego TRST jest opcjonalny.

Czasami piny te mogą być oznaczone na płytce drukowanej. W innych przypadkach może być konieczne **ich odnalezienie**.

## <span class="translation-source-anchor" id="serial-wire-debug-swd"></span>Debugowanie przez interfejs szeregowy (SWD)

SWD to dwupinowy, pakietowy interfejs debugowania firmy Arm.<sup>[[10]](#references)</sup>

Interfejs wykorzystuje dwukierunkowy sygnał **SWDIO** do przesyłania danych oraz **SWCLK** jako sygnał zegarowy. Wiele urządzeń implementuje **port debugowania Serial Wire/JTAG (SWJ-DP)** , który umożliwia wybór między SWD a JTAG na wspólnych pinach.<sup>[[10]](#references)</sup>

## <span class="translation-source-anchor" id="safer-pin-hunting-and-hardware-setup"></span>Bezpieczniejsze wyszukiwanie pinów i konfiguracja sprzętu

- Najpierw zidentyfikuj Vtref i GND za pomocą multimetru. Wiele adapterów wymaga sygnału Vtref do ustawienia napięcia wejścia/wyjścia.
- Konwersja poziomów: wybieraj dwukierunkowe konwertery poziomów przeznaczone do sygnałów push-pull (linie JTAG nie są typu open-drain). Unikaj automatycznych konwerterów kierunku I2C do JTAG.
- Przydatne adaptery: płytki FT2232H/FT232H (np. Tigard), CMSIS-DAP, J-Link, ST-LINK (własnościowy), ESP-USB-JTAG (w ESP32-Sx). Podłącz co najmniej TCK, TMS, TDI, TDO, GND i Vtref; opcjonalnie także TRST i SRST.

W przypadku niezidentyfikowanego złącza znajdź GND, sprawdzając ciągłość połączenia ze znaną płaszczyzną masy **przy wyłączonym zasilaniu układu docelowego**. Po przełączeniu multimetru na pomiar napięcia i włączeniu zasilania nie uznawaj każdego pinu o wysokim napięciu za Vtref: na mierniku wysokie napięcie na wejściu cyfrowym może wyglądać podobnie. Prześledź ścieżki potencjalnych linii zasilających do pobliskich kondensatorów odsprzęgających i porównaj ich przebiegi podczas włączania i wyłączania zasilania za pomocą oscyloskopu. Wolniejszy, przypominający przebieg kondensatora wzrost lub spadek napięcia wskazuje na linię zasilającą lub referencyjną, ale przed podłączeniem sondy z konwersją poziomów sprawdź napięcie i połączenia. W PiFex można wybrać zewnętrzne napięcie referencyjne układu docelowego o niższej wartości przez `VCCA_IN`, zamiast domyślnego ustawienia 3,3 V.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="identifying-jtag-pins"></span>Identyfikacja pinów JTAG

Szybkim, specjalnie zaprojektowanym, ale stosunkowo drogim rozwiązaniem do wykrywania portów JTAG jest **JTAGulator**, który potrafi też identyfikować rozkład pinów UART.<sup>[[8]](#references)</sup>

Ma **24 kanały** , które można podłączyć do punktów testowych na płytce. Sprawdza możliwe kombinacje pinów za pomocą skanów **IDCODE** i **BYPASS** , a następnie wskazuje kanały odpowiadające wykrytym sygnałom JTAG.

Tańszym, ale znacznie wolniejszym sposobem identyfikacji rozkładu pinów JTAG jest użycie [**JTAGenum**](https://github.com/cyphunk/JTAGenum/) uruchomionego na mikrokontrolerze zgodnym z Arduino.

W przypadku **JTAGenum** najpierw określ piny mikrokontrolera sondującego, które będą używane do enumeracji. Sprawdź jego rozkład pinów, a następnie połącz te piny z potencjalnymi punktami testowymi na płytce układu docelowego.<sup>[[9]](#references)</sup>

**Trzecim sposobem** identyfikacji pinów JTAG jest **sprawdzenie płytki PCB** pod kątem znanego footprintu. Na niektórych płytkach znajduje się footprint **Tag-Connect** , ale Tag-Connect to system złączy, który może obsługiwać JTAG, SWD, UART lub inny interfejs — sam w sobie nie potwierdza, że piny służą do JTAG. Rzeczywiste sygnały można następnie zidentyfikować na podstawie kart katalogowych komponentów i pomiarów ciągłości połączeń.<sup>[[11]](#references)</sup>

### JTAGenum

**JTAGenum** to narzędzie, które można uruchomić na mikrokontrolerze zgodnym z Arduino lub, eksperymentalnie, na Raspberry Pi, aby metodą brute force ustalić nieznany rozkład pinów JTAG i enumerować rejestry instrukcji.<sup>[[3]](#references)</sup>

- Arduino: podłącz piny cyfrowe D2–D11 do maksymalnie 10 podejrzewanych padów/punktów testowych JTAG, a GND Arduino do GND układu docelowego. Zasilaj układ docelowy osobno, chyba że masz pewność, że dana linia zasilająca jest bezpieczna. Wybierz logikę 3,3 V (np. Arduino Due) albo użyj konwertera poziomów lub rezystorów szeregowych podczas sondowania układów docelowych 1,8–3,3 V.
- Raspberry Pi: wersja dla Pi udostępnia mniej użytecznych pinów GPIO (więc skanowanie trwa dłużej); sprawdź repozytorium, aby poznać aktualną mapę pinów i ograniczenia.

Po wgraniu programu otwórz monitor portu szeregowego z szybkością 115200 bodów i wyślij `h`, aby wyświetlić pomoc. Typowy przebieg:

- `l` znajdź pętle zwrotne, aby uniknąć wyników fałszywie dodatnich
- `r` w razie potrzeby przełącz wewnętrzne rezystory podciągające
- `s` skanowanie TCK/TMS/TDI/TDO (a czasem TRST/SRST)
- `y` brute force IR w celu odkrycia nieudokumentowanych kodów operacji
- `x` migawka stanów pinów ze skanowania granic

![JTAG — JTAGenum: x migawka stanów pinów ze skanowania granic](<../../images/image (939).png>)

![JTAG — JTAGenum: x migawka stanów pinów ze skanowania granic](<../../images/image (578).png>)

![JTAG — JTAGenum: x migawka stanów pinów ze skanowania granic](<../../images/image (774).png>)



Jeśli zostanie znaleziony prawidłowy TAP, zobaczysz wiersze zaczynające się od `FOUND!`, wskazujące wykryte piny.

#### <span class="translation-source-anchor" id="jtagenum-safety-tips"></span>Wskazówki dotyczące bezpieczeństwa JTAGenum

- Zawsze łącz masy i nigdy nie podawaj na nieznane piny napięcia wyższego niż Vtref układu docelowego. W razie wątpliwości dodaj rezystory szeregowe 100–470 Ω do testowanych pinów.
- Jeśli urządzenie korzysta z SWD/SWJ zamiast 4-przewodowego JTAG, JTAGenum może go nie wykryć; spróbuj użyć narzędzi SWD lub adaptera obsługującego SWJ-DP.

### <span class="translation-source-anchor" id="gpio-pin-discovery-with-go-jtagenum"></span>Wykrywanie pinów GPIO za pomocą go-jtagenum

W zasilanym układzie docelowym, przy sprawdzonej wspólnej masie i zgodnym napięciu wejścia/wyjścia, `go-jtagenum` może wyliczyć potencjalne sygnały JTAG na pinach GPIO Raspberry Pi. Plik JSON `-pins` mapuje etykiety na **numery GPIO**, a nie pozycje na fizycznym złączu.<sup>[[5]](#references)</sup> W przykładzie z dyskiem SSD pierwszy skan IDCODE zgłosił również niewiarygodnie długi łańcuch zmieniających się wartości: sama zmieniająca się linia TDO nie dowodzi istnienia prawidłowego TAP. Sprawdź wiarygodny wynik za pomocą skanowania BYPASS, które przesuwa znany wzorzec bitów z TDI przez jednobitowy rejestr obejściowy do TDO.<sup>[[4]](#references)</sup>

```bash
PINS='{ "pin2": 2, "pin3": 3, "pin9": 9, "pin10": 10, "pin14": 14, "pin15": 15 }'
go-jtagenum -pins "$PINS" -command scan_idcode -delay-tck 50
go-jtagenum -pins "$PINS" -command scan_bypass -delay-tck 50
```

Dla tej płytki skan BYPASS potwierdził `TCK=10`, `TMS=14`, `TDI=9` i `TDO=15`; dodatkowe piny były jedynie **możliwymi** kandydatami na nTRST. Jeśli kandydat zwraca same zera lub niespójny wzorzec, sprawdź połączenia, zasilanie układu docelowego, rezystory podciągające, oraz opóźnienia zegara/resetu, zanim przypiszesz mu sygnał.<sup>[[4]](#references)[[5]](#references)</sup> Narzędzie obsługuje też `-known-pins` z `test_bypass`, aby ponownie sprawdzić odzyskane mapowanie.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="characterize-an-undocumented-tap-with-urjtag"></span>Charakteryzowanie nieudokumentowanego TAP za pomocą UrJTAG

Wykryty układ pinów nie pozwala ustalić kodów operacji rejestru instrukcji (IR) ani szerokości rejestru danych (DR) potrzebnych do debugowania. W kompilacji UrJTAG obsługującej kabel GPIO Raspberry Pi ustaw odzyskane mapowanie i uruchom kolejno `idcode`, `detect`, a następnie `discover`. Przykład z dyskiem SSD zwrócił jeden TAP, czterobitowy IR oraz różne szerokości DR dla różnych wartości IR. Długość DR `-1` ani komunikat „TDO stuck at 0” nie stanowią użytecznej definicji rejestru; sprawdź taktowanie, okablowanie i wybraną instrukcję, zamiast przypisywać mu szerokość.<sup>[[4]](#references)</sup>

```text
jtag> cable gpio tck=10 tdi=9 tms=14 tdo=15
jtag> idcode
jtag> detect
jtag> discover
```

To rekonesans TAP, a nie automatyczna identyfikacja procesora: porównaj uzyskany IDCODE z dokumentacją urządzenia i obsługiwanymi celami OpenOCD. Lokalna baza producentów UrJTAG może oznaczyć prawidłowy skądinąd identyfikator jako nieznany.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="first-contact-with-openocd-scan-and-idcode"></span>Pierwszy kontakt z OpenOCD (skanowanie i IDCODE)

OpenOCD to de facto standardowe oprogramowanie open source do JTAG/SWD. Z obsługiwanym adapterem możesz przeskanować łańcuch i odczytać IDCODE:<sup>[[1]](#references)</sup>

- Ogólny przykład z J-Linkiem:
```
openocd -f interface/jlink.cfg -c "transport select jtag; adapter speed 1000" \
  -c "init; scan_chain; shutdown"
```
- Wbudowany USB-JTAG w ESP32-S3 (bez zewnętrznego programatora):<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg -c "init; scan_chain; shutdown"
```
### <span class="translation-source-anchor" id="notes"></span>Uwagi

- Jeśli IDCODE składa się z samych jedynek lub zer, sprawdź okablowanie, zasilanie, Vtref oraz czy port nie jest zablokowany przez bezpieczniki lub bajty opcji.
- Zobacz niskopoziomowe polecenia OpenOCD `irscan`/`drscan`, służące do ręcznej komunikacji z TAP podczas uruchamiania nieznanych łańcuchów.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bring-an-undocumented-target-into-openocd"></span>Dodawanie nieudokumentowanego układu do OpenOCD

Gdy znasz już identyfikator TAP i długość IR, sprawdź skrypty OpenOCD `cpu/`, `target/` i `board/`, aby znaleźć **pasującą architekturę procesora**, a następnie utwórz osobne konfiguracje adaptera i układu docelowego.<sup>[[4]](#references)[[6]](#references)</sup> Poniższe mapowanie GPIO Raspberry Pi i układ docelowy ARCv2 to przetestowany przykład dla SSD, a nie uniwersalna konfiguracja JTAG. Wybór układu docelowego ARC i ustawienia debugowania były założeniami, które sprawdziły się w przypadku tego urządzenia; w przypadku innej płytki użyj zmierzonego identyfikatora, długości IR, architektury i numerów GPIO układu docelowego.<sup>[[4]](#references)</sup>

```tcl
# raspberrypi-io.cfg
source [find interface/raspberrypi-native.cfg]
transport select jtag
adapter gpio tck -chip 0 10
adapter gpio tms -chip 0 14
adapter gpio tdi -chip 0 9
adapter gpio tdo -chip 0 15
adapter speed 100
```

```tcl
# target.cfg: ARCv2 example only
source [find cpu/arc/hs.tcl]
set _CHIPNAME arc-em
set _TARGETNAME $_CHIPNAME.cpu
jtag newtap $_CHIPNAME cpu -irlen 4 -ircapture 0x1 -expected-id 0x100434b1
target create $_TARGETNAME arcv2 -chain-position $_TARGETNAME
$_TARGETNAME configure -coreid 0
$_TARGETNAME configure -dbgbase 0
$_TARGETNAME configure -event reset-assert "arc_hs_reset $_TARGETNAME"
arc_hs_init_regs
$_TARGETNAME arc cache l2 auto 1
```

Uruchom `openocd -f raspberrypi-io.cfg -f target.cfg` i przed odczytem pamięci upewnij się, że sprawdzanie TAP kończy się powodzeniem. Przykład uruchamiał Telnet na porcie `4444` i serwer GDB na porcie `3333`; sam rozpoznany IDCODE nie dowodzi, że można zbadać ani debugować wybrany układ docelowy procesora.<sup>[[4]](#references)</sup> Piny GPIO Raspberry Pi nie muszą być pinami oznaczonymi jako JTAG na płytce rozszerzeń, jeśli adapter pozwala na zmianę przypisania przez pozwala na zmianę mapowania za pomocą `adapter gpio`.<sup>[[4]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="halting-the-cpu-and-dumping-memoryflash"></span>Zatrzymywanie procesora i zrzut pamięci/flash

Po rozpoznaniu TAP i wybraniu skryptu układu docelowego możesz zatrzymać rdzeń i zrzucić zawartość regionów pamięci lub wewnętrznej pamięci flash. Przykłady (dostosuj układ docelowy, adresy bazowe i rozmiary):<sup>[[1]](#references)</sup>

- Ogólny układ docelowy po inicjalizacji:
```
openocd -f interface/jlink.cfg -f target/stm32f1x.cfg \
  -c "init; reset halt; mdw 0x08000000 4; dump_image flash.bin 0x08000000 0x00100000; shutdown"
```
- SoC RISC-V (jeśli to możliwe, użyj SBA):
```
openocd -f interface/ftdi/ft232h.cfg -f target/riscv.cfg \
  -c "init; riscv set_prefer_sba on; halt; dump_image sram.bin 0x80000000 0x20000; shutdown"
```
- ESP32-S3, programowanie lub odczyt za pomocą pomocniczego narzędzia OpenOCD:<sup>[[2]](#references)</sup>
```
openocd -f board/esp32s3-builtin.cfg \
  -c "program_esp app.bin 0x10000 verify exit"
```

### <span class="translation-source-anchor" id="memory-dumping-tips"></span>Wskazówki dotyczące zrzutów pamięci

- Użyj `mdw/mdh/mdb`, aby sprawdzić poprawność odczytu pamięci przed wykonaniem długich zrzutów.
- W łańcuchach wieloukładowych ustaw BYPASS dla układów niebędących celem albo użyj pliku płytki definiującego wszystkie TAP-y.

W przypadku nieudokumentowanej mapy pamięci badania SSD obejmowały sprawdzenie zrzutu o rozmiarze 1 MiB pod kątem rozpoznawalnych ciągów znaków kontrolera, a następnie użycie GDB obsługującego daną architekturę przez OpenOCD do sprawdzenia `$pc`, dezasemblacji i rejestrów. Te adresy odczytane na żywo posłużyły do wskazania drugiego regionu do zrzutu, który sprawdzono pod kątem zgodności z pasującymi instrukcjami w kompilacji Ghidry obsługującej ARC. Same ciągi znaków służą jedynie do sprawdzenia wiarygodności, a nie dowodzą, że obraz jest kompletny ani poprawnie zmapowany.<sup>[[4]](#references)</sup> Zobacz [analizę firmware’u](../firmware-analysis/), aby poznać szerszy zestaw metod analizy statycznej.

## <span class="translation-source-anchor" id="boundaryscan-tricks-extestsample"></span>Sztuczki ze skanowaniem granicznym (EXTEST/SAMPLE)

Nawet gdy dostęp do debugowania CPU jest zablokowany, skanowanie graniczne może być nadal dostępne. Za pomocą UrJTAG/OpenOCD możesz:<sup>[[1]](#references)</sup>
- Użyć SAMPLE do zarejestrowania stanów pinów podczas pracy systemu (wykrywania aktywności magistrali i potwierdzania mapowania pinów).
- Użyć EXTEST do sterowania pinami (np. bit-bangiem obsłużyć linie zewnętrznej pamięci flash SPI przez MCU i odczytać ją offline, jeśli pozwala na to połączenie na płytce).

Minimalny przebieg pracy z UrJTAG i adapterem FT2232x:
```
jtag> cable ft2232 vid=0x0403 pid=0x6010 interface=1
jtag> frequency 100000
jtag> detect
jtag> bsdl path /path/to/bsdl/files
jtag> instruction EXTEST
jtag> shift ir
jtag> dr  <bit pattern for boundary register>
```
Potrzebujesz pliku BSDL urządzenia, aby poznać kolejność bitów w rejestrze granicznym. Pamiętaj, że niektórzy producenci blokują komórki skanowania granicznego w produkcji.

## <span class="translation-source-anchor" id="modern-targets-and-notes"></span>Nowsze układy i uwagi

- ESP32‑S3/C3 mają wbudowany most USB‑JTAG; OpenOCD może komunikować się bezpośrednio przez USB, bez zewnętrznego adaptera. To bardzo wygodne podczas wstępnej diagnostyki i zrzutów danych.<sup>[[2]](#references)</sup>
- Debugowanie RISC‑V (v0.13+) jest szeroko obsługiwane przez OpenOCD; gdy nie można bezpiecznie zatrzymać rdzenia, do dostępu do pamięci preferuj SBA.
- Wiele mikrokontrolerów implementuje uwierzytelnianie debugowania i stany cyklu życia. Jeśli JTAG wydaje się nie działać mimo prawidłowego zasilania, urządzenie może mieć ustawione bezpieczniki blokujące dostęp albo może wymagać uwierzytelnionego adaptera.

## <span class="translation-source-anchor" id="defenses-and-hardening-what-to-expect-on-real-devices"></span>Zabezpieczenia i utwardzanie (czego można się spodziewać w rzeczywistych urządzeniach)

- Trwale wyłącz lub zablokuj JTAG/SWD w produkcji (np. STM32 RDP poziom 2, bezpieczniki eFuse w ESP wyłączające JTAG na pinach PAD, APPROTECT/DPAP w NXP/Nordic).
- Wymagaj uwierzytelnionego debugowania (ARMv8.2‑A ADIv6 Debug Authentication, zarządzane przez producenta OEM uwierzytelnianie typu challenge-response), zachowując jednocześnie dostęp na potrzeby produkcji.
- Nie wyprowadzaj łatwo dostępnych pól testowych; ukrywaj przelotki testowe, usuwaj lub montuj rezystory w celu odizolowania TAP, stosuj złącza z kluczowaniem lub uchwyty ze stykami sprężynowymi.
- Blokada debugowania przy włączaniu zasilania: zablokuj TAP za wczesnym ROM-em, który wymusza bezpieczne uruchamianie.

Informacje o pozostałych interfejsach płytki i analizie sygnałów znajdziesz w [przeglądzie hakowania sprzętu](README.md).

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Podręcznik użytkownika OpenOCD — polecenia JTAG i konfiguracja](https://openocd.org/doc-release/html/JTAG-Commands.html)
- [2] [Debugowanie JTAG w Espressif ESP32‑S3 (USB‑JTAG, korzystanie z OpenOCD)](https://docs.espressif.com/projects/esp-idf/en/latest/esp32s3/api-guides/jtag-debugging/)
- [3] [JTAGenum — skaner pinów JTAG oparty na Arduino](https://github.com/cyphunk/JTAGenum)
- [4] [VoidStar Security — hakowanie JTAG za pomocą Raspberry Pi](https://voidstarsec.com/blog/jtag-pifex)
- [5] [gremwell/go-jtagenum — enumeracja JTAG przez GPIO](https://github.com/gremwell/go-jtagenum)
- [6] [Podręcznik użytkownika OpenOCD — konfiguracja adaptera debugowania](https://openocd.org/doc-release/html/Debug-Adapter-Configuration.html)
- [7] [Grupa robocza IEEE 1149.1 — JTAG i skanowanie graniczne](https://sagroups.ieee.org/1149/1/)
- [8] [Dokumentacja JTAGulatora](https://github.com/grandideastudio/jtagulator/wiki)
- [9] [JTAGenum — wykrywanie pinów JTAG za pomocą Arduino](https://github.com/cyphunk/JTAGenum/)
- [10] [Arm — interfejsy debugowania o niewielkiej liczbie pinów dla systemów wielourządzeniowych](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Low_Pin-Count_Debug_Interfaces_for_Multi-device_Systems.pdf)
- [11] [Tag-Connect — pola lutownicze kabli do debugowania i programowania](https://www.tag-connect.com/info/)

{{#include ../../banners/hacktricks-training.md}}
