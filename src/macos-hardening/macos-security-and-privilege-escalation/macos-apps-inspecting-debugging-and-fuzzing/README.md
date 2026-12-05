# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Aplikacje macOS — inspekcja, debugowanie i fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Analiza statyczna

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool, objdump i nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (dawniej jtool2)

Możesz [**pobrać disarm stąd**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Pamiętaj, że **`disarm`** może działać również ze skompresowanymi plikami IM4P (takimi jak `kernelcache`) i wyodrębniać tylko wymagane części, a nawet analizować wymaganą część bez jej wyodrębniania.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Podpisywanie kodu / ldid

> [!TIP]
> **`Codesign`** jest dostępny w **macOS** , a **`ldid`** można znaleźć w **iOS**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

[**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) to przydatne narzędzie do inspekcji plików **.pkg** (instalatorów) i sprawdzania ich zawartości przed instalacją.\
Te instalatory zawierają skrypty bash `preinstall` i `postinstall`, które autorzy złośliwego oprogramowania często wykorzystują do **utrwalania** **tego** **złośliwego oprogramowania**.

### hdiutil

To narzędzie **montuje** pliki obrazów dysków Apple (`.dmg`), aby można było je sprawdzić przed uruchomieniem czegokolwiek:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Zostanie zamontowany w `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Spakowane pliki binarne

- Sprawdź entropię — czy jest wysoka
- Sprawdź ciągi znaków (jeśli prawie nie ma zrozumiałych ciągów, plik jest spakowany)
- Paker UPX dla macOS generuje sekcję o nazwie `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Statyczna analiza Objective-C

### <span class="translation-source-anchor" id="metadata"></span>Metadane

> [!CAUTION]
> Pamiętaj, że programy napisane w Objective-C **zachowują** deklaracje klas **po** **skompilowaniu** do [plików binarnych Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Takie deklaracje klas **zawierają** nazwy i typy:

- Zdefiniowane interfejsy
- Metody interfejsów
- Zmienne instancji interfejsu
- Zdefiniowane protokoły

Pamiętaj, że te nazwy mogą zostać zaciemnione, aby utrudnić inżynierię wsteczną pliku binarnego.

### <span class="translation-source-anchor" id="function-calling"></span>Wywoływanie funkcji

Gdy w pliku binarnym korzystającym z Objective-C wywoływana jest funkcja, skompilowany kod zamiast wywoływać tę funkcję, wywołuje **`objc_msgSend`**. Ta z kolei wywołuje właściwą funkcję:

![Metadane — wywoływanie funkcji: Gdy w pliku binarnym korzystającym z Objective-C wywoływana jest funkcja, skompilowany kod zamiast wywoływać tę funkcję, wywołuje objc_msgSend. Ta z kolei wywołuje właściwą funkcję...](<../../../images/image (305).png>)

Parametry oczekiwane przez tę funkcję to:

- Pierwszy parametr (**self**) to „wskaźnik wskazujący na **instancję klasy, która ma otrzymać komunikat**”. Mówiąc prościej, jest to obiekt, na którym wywoływana jest metoda. Jeśli metoda jest metodą klasową, będzie to instancja obiektu klasy (jako całości), natomiast w przypadku metody instancji self będzie wskazywać na utworzoną instancję klasy jako obiekt.
- Drugi parametr (**op**) to „selektor metody obsługującej komunikat”. Mówiąc prościej, jest to po prostu **nazwa metody.**
- Pozostałe parametry to wszelkie **wartości wymagane przez metodę** (op).

Zobacz, jak łatwo **uzyskać te informacje za pomocą `lldb` w ARM64** na tej stronie:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Argument**      | **Rejestr**                                                    | **(dla) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1. argument**  | **rdi**                                                         | **self: obiekt, na którym wywoływana jest metoda** |
| **2. argument**  | **rsi**                                                         | **op: nazwa metody**                             |
| **3. argument**  | **rdx**                                                         | **1. argument metody**                         |
| **4. argument**  | **rcx**                                                         | **2. argument metody**                         |
| **5. argument**  | **r8**                                                          | **3. argument metody**                         |
| **6. argument**  | **r9**                                                          | **4. argument metody**                         |
| **7. i kolejne argumenty** | <p><strong>rsp+</strong><br><strong>(na stosie)</strong></p> | **5. i kolejne argumenty metody**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Zrzut metadanych Objective-C

### Dynadump

[**Dynadump**](https://github.com/DerekSelander/dynadump) to narzędzie do zrzucania klas z plików binarnych Objective-C. Dokumentacja na GitHubie wspomina o bibliotekach dynamicznych, ale narzędzie działa również z plikami wykonywalnymi.

```bash
./dynadump dump /path/to/bin
```

W chwili pisania tego tekstu jest to **obecnie najlepsze działające narzędzie**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Standardowe narzędzia

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

[**class-dump**](https://github.com/nygard/class-dump/) to oryginalne narzędzie generujące deklaracje klas, kategorii i protokołów w kodzie sformatowanym dla Objective-C.

Jest stare i nie jest utrzymywane, więc prawdopodobnie nie będzie działać poprawnie.

#### ICDump

[**iCDump**](https://github.com/romainthomas/iCDump) to nowoczesne, wieloplatformowe narzędzie do zrzucania klas Objective-C. W porównaniu z istniejącymi narzędziami iCDump działa niezależnie od ekosystemu Apple i udostępnia powiązania z Pythonem.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Statyczna analiza Swift

W przypadku plików binarnych Swift, dzięki kompatybilności z Objective-C, czasami można wyodrębnić deklaracje za pomocą [class-dump](https://github.com/nygard/class-dump/), ale nie zawsze.

Za pomocą wierszy poleceń **`jtool -l`** lub **`otool -l`** można znaleźć kilka sekcji zaczynających się od prefiksu **`__swift5`** :

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Więcej informacji o [**informacjach przechowywanych w tych sekcjach znajdziesz w tym wpisie na blogu**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Ponadto **pliki binarne Swift mogą zawierać symbole** (na przykład biblioteki muszą przechowywać symbole, aby można było wywoływać ich funkcje). **Symbole zazwyczaj zawierają informacje o nazwie funkcji** i atrybutach w nieczytelnej postaci, dlatego są bardzo przydatne; istnieją „**demanglery”,** które potrafią odtworzyć oryginalną nazwę:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Analiza dynamiczna

> [!WARNING]
> **Nie wyłączaj SIP jako domyślnego kroku debugowania.** Wersje deweloperskie z uprawnieniem `com.apple.security.get-task-allow` można debugować przy włączonym SIP. Przed użyciem LLDB sprawdź cel poleceniem `codesign -d --entitlements :- /path/to/binary`. Samo uprawnienie debuggera nie zapewnia dostępu do celów chronionych przez SIP.<sup>[[15]](#references)</sup>
>
> Dystrybuowana aplikacja z zaostrzonymi zabezpieczeniami środowiska uruchomieniowego zwykle nie zawiera `get-task-allow` i blokuje dołączenie debuggera. Jeśli to możliwe, użyj dostarczonej przez dewelopera wersji debugowej; ponowne podpisanie kopii przeznaczonej do testów może zmienić badane zachowanie. Jeśli chroniony cel wymaga wyłączenia SIP, użyj dedykowanego komputera testowego lub maszyny wirtualnej, a nie komputera, na którym polegasz.<sup>[[16]](#references)</sup>
>
> Wcześniejsze wskazówki dotyczące chronionego celu w odizolowanym środowisku testowym wymieniały następujące alternatywy:
>
> Pamiętaj, że aby debugować pliki binarne, trzeba wyłączyć SIP (`csrutil disable` lub `csrutil enable --without debug`) albo skopiować pliki binarne do folderu tymczasowego i usunąć podpis za pomocą `codesign --remove-signature <binary-path>` albo zezwolić na debugowanie pliku binarnego (możesz użyć [tego skryptu](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Nie jest to ogólny wymóg dotyczący SIP: w miarę możliwości wybieraj wersję debugową i pamiętaj, że kopiowanie lub zmiana podpisu może wpłynąć na badane zachowanie.

> [!WARNING]
> Pamiętaj, że aby **instrumentować binarne pliki systemowe** (takie jak `cloudconfigurationd`) w systemie macOS, **SIP musi być wyłączony** (samo usunięcie podpisu nie wystarczy).

### <span class="translation-source-anchor" id="apis"></span>Interfejsy API

macOS udostępnia kilka interesujących interfejsów API, które dostarczają informacji o procesach:

- `proc_info`: To główne źródło wielu informacji o każdym procesie. Aby uzyskać informacje o innych procesach, musisz mieć uprawnienia roota, ale nie potrzebujesz specjalnych uprawnień ani portów Mach.
- `libsysmon.dylib`: Udostępnia informacje o procesach za pośrednictwem funkcji XPC, ale wywołujący muszą mieć uprawnienie `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshoty i mikroskopy

**Wykonywanie stackshotów** to technika służąca do przechwytywania stanu procesów, w tym stosów wywołań wszystkich uruchomionych wątków. Jest to szczególnie przydatne podczas debugowania, analizy wydajności i poznawania zachowania systemu w określonym momencie. W systemach iOS i macOS stackshoty można wykonywać za pomocą różnych narzędzi i metod, takich jak **`sample`** i **`spindump`**.

### Sysdiagnose

To narzędzie (`/usr/bini/ysdiagnose`) zasadniczo zbiera wiele informacji z komputera, wykonując dziesiątki różnych poleceń, takich jak `ps`, `zprint`...

Należy je uruchamiać jako **root** , a demon `/usr/libexec/sysdiagnosed` ma bardzo interesujące uprawnienia, takie jak `com.apple.system-task-ports` i `get-task-allow`.

Jego plik plist znajduje się w `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist`, gdzie zadeklarowano 3 usługi MachServices:

- `com.apple.sysdiagnose.CacheDelete`: Usuwa stare archiwa z /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Port specjalny 23 (jądro)
- `com.apple.sysdiagnose.service.xpc`: Interfejs w trybie użytkownika za pośrednictwem klasy Obj-C `Libsysdiagnose`. Można przekazać trzy argumenty w słowniku (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Dzienniki zunifikowane

macOS generuje obszerne dzienniki, które są przydatne podczas analizy działania aplikacji.

Niektóre pola dziennika zawierają znacznik `<private>`, aby ukryć informacje umożliwiające identyfikację użytkownika lub urządzenia. Starsze instrukcje czasami opisują instalację certyfikatu w celu ujawnienia tych pól; aktualne wskazówki dotyczące debugowania zalecają zamiast tego jawnie ograniczony profil konfiguracji z ustawieniem `Enable-Private-Data` lub ustawienie `OSLogPreferences` dla poszczególnych aplikacji, a zachowanie może się różnić w zależności od podsystemu i wydania macOS. Omówienie starszych certyfikatów i profili zachowano w materiałach źródłowych. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Lewy panel

W lewym panelu Hoppera można zobaczyć symbole (**etykiety**) pliku binarnego, listę procedur i funkcji (**Proc**) oraz ciągi znaków (**Str**). Nie są to wszystkie ciągi znaków, a jedynie te zdefiniowane w różnych częściach pliku Mach-O (takie jak _cstring lub_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Środkowy panel

W środkowym panelu widać **zdeasemblowany kod**. Można go wyświetlić jako **surowy** listing, **graf**, **kod zdekompilowany** lub **kod binarny** , klikając odpowiednią ikonę:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Klikając prawym przyciskiem myszy obiekt kodu, można wyświetlić **odwołania do tego obiektu i z niego** lub zmienić jego nazwę (nie działa to w zdekompilowanym pseudokodzie):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Ponadto **w dolnej części środkowego panelu można wpisywać polecenia Pythona**.

#### <span class="translation-source-anchor" id="right-panel"></span>Prawy panel

W prawym panelu można znaleźć przydatne informacje, takie jak **historia nawigacji** (dzięki niej wiadomo, jak dotarło się do bieżącego miejsca), **graf wywołań**, na którym widać wszystkie **funkcje wywołujące tę funkcję** oraz wszystkie funkcje **wywoływane przez tę funkcję**, a także informacje o **zmiennych lokalnych** .

### dtrace

Umożliwia użytkownikom dostęp do aplikacji na niezwykle **niskim poziomie** i pozwala **śledzić** **programy** , a nawet zmieniać przebieg ich wykonania. Dtrace korzysta z **sond** , które są **umieszczone w całym jądrze** w takich miejscach jak początek i koniec wywołań systemowych.

DTrace używa funkcji **`dtrace_probe_create`** do utworzenia sondy dla każdego wywołania systemowego. Sondy te można aktywować w **punkcie wejścia i wyjścia każdego wywołania systemowego**. Interakcja z DTrace odbywa się za pośrednictwem /dev/dtrace, dostępnego wyłącznie dla użytkownika root.<sup>[[1]](#references)</sup>

> [!TIP]
> Aby włączyć Dtrace bez całkowitego wyłączania ochrony SIP, możesz uruchomić w trybie odzyskiwania: `csrutil enable --without dtrace`
>
> Możesz też użyć **`dtrace`** lub **`dtruss`** na plikach binarnych, które **zostały skompilowane przez Ciebie**.

Dostępne sondy dtrace można wyświetlić poleceniem:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Nazwa sondy składa się z czterech części: dostawcy, modułu, funkcji i nazwy (`fbt:mach_kernel:ptrace:entry`). Jeśli nie podasz którejś części nazwy, Dtrace zastosuje w jej miejsce symbol wieloznaczny.

Aby skonfigurować DTrace do aktywowania sond i określić działania wykonywane po ich aktywacji, musimy użyć języka D.

Bardziej szczegółowe wyjaśnienie i więcej przykładów można znaleźć w [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Przykłady

Uruchom `man -k dtrace`, aby wyświetlić listę **dostępnych skryptów DTrace**. Przykład: `sudo dtruss -n binary`

- Wiersz poleceń

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- skrypt

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

To mechanizm śledzenia działania jądra. Udokumentowane kody można znaleźć w **`/usr/share/misc/trace.codes`**.

Narzędzia takie jak `latency`, `sc_usage`, `fs_usage` i `trace` korzystają z niego wewnętrznie.

Do komunikacji z `kdebug` używa się `sysctl` za pośrednictwem przestrzeni nazw `kern.kdebug`, a identyfikatory MIB, których należy użyć, można znaleźć w `sys/sysctl.h`; implementacje funkcji znajdują się w `bsd/kern/kdebug.c`.

Aby komunikować się z kdebug za pomocą własnego klienta, zwykle wykonuje się następujące kroki:

- Usuń istniejące ustawienia za pomocą KERN_KDSETREMOVE
- Ustaw śledzenie za pomocą KERN_KDSETBUF i KERN_KDSETUP
- Użyj KERN_KDGETBUF, aby uzyskać liczbę wpisów bufora
- Usuń własnego klienta ze śledzenia za pomocą KERN_KDPINDEX
- Włącz śledzenie za pomocą KERN_KDENABLE
- Odczytaj bufor, wywołując KERN_KDREADTR
- Aby dopasować każdy wątek do jego procesu, wywołaj KERN_KDTHRMAP.

Aby uzyskać te informacje, można użyć narzędzia Apple **`trace`** lub niestandardowego narzędzia [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Pamiętaj, że Kdebug jest dostępny tylko dla jednego użytkownika naraz.** Dlatego w danym momencie można uruchomić tylko jedno narzędzie korzystające z k-debug.

### ktrace

Interfejsy API `ktrace_*` pochodzą z biblioteki `libktrace.dylib`, która opakowuje interfejsy `Kdebug`. Klient może więc po prostu wywołać `ktrace_session_create` oraz `ktrace_events_[single/class]`, aby ustawić wywołania zwrotne dla określonych kodów, a następnie uruchomić sesję za pomocą `ktrace_start`.

Można używać tego narzędzia nawet przy **aktywnej funkcji SIP**.

Jako klientów można użyć narzędzia `ktrace`:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Lub `tailspin`.

### kperf

Służy do profilowania na poziomie jądra i jest zbudowane z użyciem wywołań zwrotnych `Kdebug`.

Zasadniczo sprawdzana jest zmienna globalna `kernel_debug_active`. Jeśli jest ustawiona, wywołuje ona `kperf_kdebug_handler` z kodem `Kdebug` i adresem wywołującej ramki jądra. Jeśli kod `Kdebug` pasuje do jednego z wybranych kodów, pobierane są skonfigurowane „działania” w postaci mapy bitowej (dostępne opcje opisano w pliku `osfmk/kperf/action.h`).

Kperf ma również tabelę MIB sysctl: (jako root) `sysctl kperf`. Kod można znaleźć w pliku `osfmk/kperf/kperfbsd.c`.

Ponadto podzbiór funkcji Kperf znajduje się w `kpc`, który udostępnia informacje o sprzętowych licznikach wydajności.

### ProcessMonitor

[**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) to bardzo przydatne narzędzie do sprawdzania działań związanych z procesami, które wykonuje dany proces (na przykład do monitorowania nowych procesów tworzonych przez dany proces).

### SpriteTree

[**SpriteTree**](https://themittenmac.com/tools/) to narzędzie wyświetlające relacje między procesami.\
Należy monitorować komputer Mac za pomocą polecenia takiego jak **`sudo eslogger fork exec rename create > cap.json`** (terminal, z którego jest ono uruchamiane, wymaga pełnego dostępu do dysku FDA). Następnie można wczytać plik JSON do tego narzędzia, aby wyświetlić wszystkie relacje:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

[**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) monitoruje zdarzenia dotyczące plików, takie jak ich tworzenie, modyfikowanie i usuwanie.

### Crescendo

[**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) to narzędzie GUI o wyglądzie i sposobie działania znanym użytkownikom systemu Windows z programu _Procmon_ firmy Microsoft Sysinternals. To narzędzie umożliwia rozpoczynanie i zatrzymywanie rejestrowania różnych typów zdarzeń, filtrowanie ich według kategorii, takich jak pliki, procesy, sieć itp., a także zapisywanie zarejestrowanych zdarzeń w formacie JSON.

### Apple Instruments

[**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) jest częścią narzędzi deweloperskich Xcode — służy do monitorowania wydajności aplikacji, wykrywania wycieków pamięci i śledzenia aktywności systemu plików.

![Crescendo — Apple Instruments: Apple Instruments jest częścią narzędzi deweloperskich Xcode — służy do monitorowania wydajności aplikacji, wykrywania wycieków pamięci i śledzenia aktywności systemu plików](<../../../images/image (1138).png>)

### fs_usage

Umożliwia śledzenie działań wykonywanych przez procesy:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

[**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) przydaje się do sprawdzania **bibliotek** używanych przez plik binarny, **plików** , z których korzysta, oraz połączeń **sieciowych** .\
Sprawdza również procesy pliku binarnego w **VirusTotal** i wyświetla informacje o tym pliku.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

W [**tym wpisie na blogu**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) znajdziesz przykład **debugowania działającego demona** , który używał **`PT_DENY_ATTACH`** , aby uniemożliwić debugowanie, nawet gdy SIP był wyłączony.<sup>[[6]](#references)</sup>

`PT_DENY_ATTACH` to specyficzne dla Darwina żądanie `ptrace(2)` o wartości **31** (`0x1f`); pozostałe argumenty są ignorowane. Proces może wywołać je bezpośrednio, bez forkowania, aby uniemożliwić późniejsze śledzenie przez proces nadrzędny.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Stan XNU i kolejność wywołań

Wynik zależy od tego, które żądanie `ptrace` jako pierwsze dotrze do XNU:<sup>[[11]](#references)[[12]](#references)</sup>

- **LLDB dołącza jako pierwszy:** `debugserver` używa `PT_ATTACHEXC`; XNU przekształca je w `PT_ATTACH`, przeprowadza autoryzację `KAUTH_PROCESS_CANTRACE` i ustawia `P_LTRACED` w procesie docelowym. Późniejsze żądanie `PT_DENY_ATTACH` napotyka tę flagę i kończy proces docelowy kodem `W_EXITCODE(ENOTSUP, 0)`, zwykle wyświetlanym przez LLDB jako status **45** (`0x2d`).
- **Proces docelowy odmawia jako pierwszy:** XNU ustawia `P_LNOATTACH`. Późniejsza próba dołączenia zostaje odrzucona przez mechanizm autoryzacji śledzenia procesów; ścieżka obsługi błędu dołączania wykrywa `P_LNOATTACH` i wysyła `SIGSEGV` do procesu próbującego dołączyć, co w LLDB może wyglądać jak utrata połączenia z `debugserver`.

Aby rozróżnić te ścieżki, włącz rejestrowanie zdarzeń przez `debugserver` przed uruchomieniem lub dołączeniem i sprawdź jego żądania `ptrace`:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Statyczna identyfikacja i obejście zabezpieczeń w ARM64

W przypadku niezaciemnionego pliku Mach-O dla ARM64 znajdź importowany symbol pośredniczący `_ptrace` i sprawdź miejsca jego wywołań. Pierwszy argument całkowitoliczbowy jest przekazywany w `w0`, więc ta sekwencja ujawnia bezpośrednio żądanie zapobiegające debugowaniu. Brak importu nie przesądza sprawy, ponieważ kod może dynamicznie rozwiązywać symbol `ptrace`. Zaimportowany `_sysctl` również może wskazywać na kontrole antydebugowe, choć on także może być rozwiązywany dynamicznie.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

W pokazanym przykładzie zmiana wartości bezpośredniej z `0x1f` na `0x0` zmienia żądanie na `PT_TRACE_ME` i pozwala programowi działać pod LLDB. To **obejście specyficzne dla próbki**, a nie ogólna operacja no-op: przed wyborem, czy zmienić żądanie, pominąć wywołanie, czy wymusić pomyślny zwrot, sprawdź kontrole wartości zwracanej i przepływ sterowania w kodzie wywołującym.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

**lldb** to **de facto narzędzie** do **debugowania** plików binarnych w systemie **macOS**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Możesz ustawić styl Intel podczas korzystania z lldb, tworząc w katalogu domowym plik **`.lldbinit`** z następującym wierszem:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> W lldb zrzut procesu wykonasz poleceniem `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Polecenie (lldb)</strong></td><td><strong>Opis</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Rozpocznij wykonywanie. Będzie ono kontynuowane do momentu napotkania punktu przerwania lub zakończenia procesu.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Rozpocznij wykonywanie i zatrzymaj się w punkcie wejścia.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Kontynuuj wykonywanie debugowanego procesu.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Wykonaj następną instrukcję. To polecenie pomija wywołania funkcji.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Wykonaj następną instrukcję. W przeciwieństwie do polecenia <code>nexti</code>, to polecenie wchodzi do wywołań funkcji.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Wykonaj pozostałe instrukcje bieżącej funkcji (ramki), wróć i zatrzymaj wykonywanie.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Wstrzymaj wykonywanie. Jeśli proces został uruchomiony (<code>r</code>) lub wznowiony (<code>c</code>), spowoduje to jego zatrzymanie w miejscu, w którym aktualnie się wykonuje.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Dowolna funkcja o nazwie main</p>
<p><code>b &lt;binname&gt;`main</code> # Główna funkcja pliku binarnego</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Główna funkcja wskazanego pliku binarnego</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Dowolna metoda NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Zatrzymaj we wszystkich funkcjach tej biblioteki</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Lista punktów przerwania</p>
<p><code>br e/dis &lt;num&gt;</code> # Włącz/wyłącz punkt przerwania</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Wyświetl pomoc dotyczącą polecenia punktu przerwania</p>
<p><code>help memory write</code> # Wyświetl pomoc dotyczącą zapisu do pamięci</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Wyświetl pamięć jako ciąg znaków zakończony znakiem null.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Wyświetl pamięć jako instrukcję asemblera.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Wyświetl pamięć jako bajt.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Wyświetla obiekt wskazywany przez parametr.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Większość interfejsów API lub metod Apple Objective-C zwraca obiekty, dlatego należy je wyświetlać poleceniem „print object” (<code>po</code>) Jeśli <code>po</code> nie daje użytecznych wyników, użyj <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Zapisz AAAA pod tym adresem<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Zapisz AAAA pod adresem
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Zdeasembluj bieżącą funkcję</p>
<p><code>dis -n &lt;funcname&gt;</code> # Zdeasembluj funkcję</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Zdeasembluj funkcję<br>
<code>dis -c 6</code> # Zdeasembluj sześć wierszy<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Zdeasembluj zakres od jednego adresu do drugiego<br>
<code>dis -p -c 4</code> # Rozpocznij dezasemblację od bieżącego adresu</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Sprawdź tablicę trzech komponentów w rejestrze <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Wyświetl mapę pamięci bieżącego procesu.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Pobierz adres każdego symbolu z CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Podczas wywoływania funkcji **`objc_sendMsg`** rejestr **rsi** zawiera **nazwę metody** jako ciąg znaków zakończony znakiem null („C”). Aby wyświetlić nazwę za pomocą lldb, wykonaj:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Analiza antydynamiczna

#### <span class="translation-source-anchor" id="vm-detection"></span>Wykrywanie maszyn wirtualnych

- Polecenie **`sysctl hw.model`** zwykle zwraca identyfikator modelu Maca na fizycznym sprzęcie, a w maszynie wirtualnej może zwrócić inną wartość.<sup>[[3]](#references)</sup>
- Niektóre złośliwe programy próbują wykryć maszynę wirtualną, manipulując wartościami **`hw.logicalcpu`** i **`hw.physicalcpu`** .<sup>[[4]](#references)</sup>
- Przed rozpakowaniem kolejnego etapu program ładujący może również sprawdzić obecność maszyny wirtualnej, odczytując przez `sysctl` wartości `kern.hv_vmm_present` i `machdep.cpu.brand_string`. Te kontrole uzupełniają, a nie zastępują, opisane poniżej sprawdzenie, czy debugger jest podłączony.<sup>[[20]](#references)</sup>
- Niektóre złośliwe programy potrafią także **wykryć** , czy maszyna jest oparta na **VMware** , na podstawie adresu MAC (00:50:56).
- Można też sprawdzić, **czy proces jest debugowany** , za pomocą prostego kodu, takiego jak:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Może również wywołać wywołanie systemowe `ptrace` z flagą `PT_DENY_ATTACH`. Uniemożliwia to debuggerowi podłączenie się i śledzenie procesu. Informacje o zależnym od kolejności działania XNU, logowaniu `debugserver` i procedurze poprawiania kodu ARM64 znajdziesz w [sekcji PT_DENY_ATTACH](#page-title).<sup>[[7]](#references)[[12]](#references)</sup>
- Może również wywołać wywołanie systemowe **`ptrace`** z flagą **`PT_DENY_ATTACH`** . Informacje o zależnym od kolejności działania XNU, logowaniu `debugserver` i procedurze poprawiania kodu ARM64 znajdziesz w [sekcji PT_DENY_ATTACH](#page-title).<sup>[[7]](#references)[[12]](#references)</sup>
  - Możesz sprawdzić, czy funkcje **`sysctl`** lub **`ptrace`** są **importowane** (złośliwy program może jednak importować je dynamicznie).
  - Jak zauważono w tym opracowaniu, „[Pokonywanie technik antydebugowych: warianty ptrace w macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)”:<sup>[[7]](#references)</sup>\
    „_Komunikat Process # exited with **status = 45 (0x0000002d)** zwykle jest charakterystycznym sygnałem, że debugowany program używa **PT_DENY_ATTACH**_”
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Przekazanie procesu `fork()`

Proces może uniknąć debuggera, który pozostaje podłączony do pierwotnego PID, wywołując `fork()` na początku działania, kończąc proces nadrzędny (funkcja `fork()` zwraca dodatni PID procesu potomnego) i kontynuując chronione działanie wyłącznie w procesie potomnym (funkcja `fork()` zwraca `0`). Rozwiązanie `fork` za pomocą `dlsym(RTLD_DEFAULT, "fork")` usuwa również bezpośrednie miejsce wywołania `_fork`, ale jest to jedynie przeszkoda w analizie: ciąg znaków będący nazwą symbolu oraz przepływ danych związany z dynamicznym rozwiązywaniem pozostają widoczne w pliku binarnym Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

Na arm64 wykrywaj ten wzorzec, śledząc przepływ danych, a nie stałe adresy: dwa pierwsze argumenty funkcji `dlsym` są przekazywane w rejestrach `x0` i `x1`, `RTLD_DEFAULT` może występować jako `-2` (na przykład `movn x0, #1`), a para `adrp`/`add` zwykle tworzy adres ciągu znaków `"fork"`. Po wywołaniu instrukcji `bl` prowadzącej do kodu pośredniczącego `dlsym` śledź zwrócony wskaźnik z `x0` przez kontrolę wartości null i zapisanie go, aż do późniejszego pośredniego wywołania `blr`. Następnie śledź wynik `fork()` w rejestrze `w0`: zero kieruje do kontynuacji procesu potomnego, natomiast wartości dodatnie i `-1` prowadzą ścieżką procesu nadrzędnego/błędu.<sup>[[13]](#references)[[14]](#references)</sup>

Statyczne obejście polega na pominięciu pośredniego wywołania i wymuszeniu, by istniejąca kontrola wyniku skierowała wykonanie na ścieżkę procesu potomnego. Na przykład, jeśli kompilator wygenerował sekwencję pokazaną poniżej, zastąp instrukcję `blr` i zapis wyniku instrukcją `nop`, ustaw syntetyczny wynik na zero i pozostaw logikę porównania/rozgałęzienia. Aplikacja będzie wtedy działać dalej z pierwotnym PID-em, bez tworzenia procesu potomnego; rejestry instrukcji i cele rozgałęzień należy dostosować do analizowanej kompilacji.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Zrzuty pamięci

Zrzuty pamięci są tworzone, jeśli:

- wartość sysctl `kern.coredump` jest ustawiona na 1 (domyślnie)
- proces nie ma ustawionego bitu suid/sgid albo wartość `kern.sugid_coredump` wynosi 1 (domyślnie 0)
- limit `AS_CORE` zezwala na tę operację. Tworzenie zrzutów pamięci można wyłączyć poleceniem `ulimit -c 0`, a ponownie włączyć poleceniem `ulimit -c unlimited`.

W takich przypadkach zrzuty pamięci są generowane zgodnie z ustawieniem sysctl `kern.corefile` i zwykle zapisywane w `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Testowanie fuzzingowe

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

ReportCrash **analizuje ulegające awarii procesy i zapisuje raport o awarii na dysku**. Raport o awarii zawiera informacje, które mogą **pomóc deweloperowi zdiagnozować** przyczynę awarii.\
W przypadku aplikacji i innych procesów **działających w kontekście launchd użytkownika** ReportCrash działa jako LaunchAgent i zapisuje raporty o awariach w katalogu użytkownika `~/Library/Logs/DiagnosticReports/`\
W przypadku demonów, innych procesów **działających w kontekście launchd systemu** oraz innych uprzywilejowanych procesów ReportCrash działa jako LaunchDaemon i zapisuje raporty o awariach w systemowym katalogu `/Library/Logs/DiagnosticReports`

Jeśli obawiasz się, że raporty o awariach **będą wysyłane do Apple** , możesz wyłączyć ich wysyłanie. W przeciwnym razie raporty o awariach mogą pomóc **ustalić, dlaczego serwer uległ awarii**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Uśpienie

Podczas fuzzingu w systemie macOS zapobiegaj usypianiu Maca:

- systemsetup -setsleep Nigdy
- pmset, Ustawienia systemowe
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Rozłączanie SSH

Jeśli fuzzujesz przez połączenie SSH, ważne jest, aby sesja nie wygasała. Zmień więc plik sshd_config, ustawiając:

- TCPKeepAlive Tak
- ClientAliveInterval 0
- ClientAliveCountMax 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Wewnętrzne procedury obsługi

**Odwiedź tę stronę** , aby dowiedzieć się, jak ustalić, która aplikacja odpowiada za **obsługę określonego schematu lub protokołu:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Wyliczanie procesów sieciowych

To przydatne przy wyszukiwaniu procesów zarządzających danymi sieciowymi:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Możesz też użyć `netstat` lub `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzzing stanowy Mach IPC

Usługi Mach udostępniane przez demony z uprawnieniami są przydatnymi celami fuzzingu, gdy nieuprzywilejowany klient lub klient działający w piaskownicy może uzyskać prawo do wysyłania. Zacznij od wpisu `MachServices` demona w launchd i użyj [procesu analizy MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md), aby przyporządkować identyfikatory komunikatów do procedur obsługi. Zanim zaczniesz modyfikować bajty, ustaw punkt przerwania w procedurze serwera MIG podczas korzystania z usługi przez zwykłego klienta i zapisz prawidłowe komunikaty żądań jako dane wejściowe. Zachowaj wymagane pola nagłówka, rozmiary komunikatów i układ deskryptorów, aby mutacje docierały do procedury obsługi, zamiast od razu kończyć się błędem podczas dyspozycji.<sup>[[17]](#references)</sup>

Wiele procedur obsługi zależy od wcześniejszych wywołań. Skonfiguruj w harnessie stan usługi, a następnie przetwarzaj każde wejście fuzzera jako sekwencję **operacji i argumentów**: wysyłaj żądania konfigurujące (takie jak otwarcie lub utworzenie), zachowuj zwrócone identyfikatory i używaj ich w kolejnych żądaniach. Dzięki temu informacja zwrotna o pokryciu kodu pozwala badać przejścia między stanami, zamiast wielokrotnie trafiać na kontrolę niezainicjowanego obiektu.<sup>[[17]](#references)</sup>

W przypadku celu o zamkniętym kodzie źródłowym harness działający w tym samym procesie, który wywołuje procedurę dyspozycji MIG, można instrumentować za pomocą Jackalope/TinyInst. [Harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) to konkretna implementacja, a nie gotowy harness do innych usług.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Każdy awaryjny przypadek sprawdź za pośrednictwem rzeczywistej ścieżki IPC.** Harness bezpośrednio wywołujący procedurę dyspozycji pomija walidację komunikatów Mach przez jądro i może dawać fałszywe alarmy, zwłaszcza gdy dostarcza nieprawidłowe deskryptory pamięci poza pasmem (OOL) lub portów. Przydziel prawidłową pamięć zapasową OOL w harnessie, a następnie odtwórz zredukowany przypadek testowy za pomocą `mach_msg` z klienta mającego pierwotny dostęp do usługi i sprawdź, czy demon nadal ulega awarii.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Fuzzery

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Działa z narzędziami CLI

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

„**Po prostu działa**” z wieloma narzędziami GUI w systemie macOS. Niektóre aplikacje mają dodatkowe wymagania, takie jak unikatowe nazwy plików, określone rozszerzenie lub odczytywanie plików z kontenera piaskownicy (`~/Library/Containers/com.apple.Safari/Data`).

Kilka przykładów:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Więcej informacji o fuzzingu w systemie macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Reagowanie na incydenty w systemie OS X: skrypty i analiza](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown — Lato fuzzingu: macOS — DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Sztuka złośliwego oprogramowania na Maca, tom I: analiza](https://taomm.org/)
- [4] [No Starch Press — Sztuka złośliwego oprogramowania na Maca: przewodnik po analizie złośliwego oprogramowania](https://nostarch.com/art-mac-malware)
- [5] [knight.sc — informacje przechowywane w tej sekcji wpisu na blogu](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc — debugowanie plików binarnych Apple, które używają Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com — obchodzenie technik antydebugowania: warianty ptrace w systemie macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Fora Apple Developer — uporządkowane logi Xcode i `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User — wyświetlanie prywatnych danych w ujednoliconym logu macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Definicje żądań `ptrace.h` w Apple XNU](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Implementacja `ptrace` w Apple XNU w pliku `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society — wewnętrzne działanie ptrace: jak zapobiega podłączaniu debugera](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples — przykłady użycia fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society — technika antydebugowania z użyciem dlsym i fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple — uprawnienie do narzędzia debugowania](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Fora Apple Developer — debugowanie utwardzonej aplikacji innej firmy](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero — Przełamywanie bariery dźwięku, część I: fuzzing CoreAudio za pomocą komunikatów Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero — harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero — fuzzownik Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist — nowa wersja złodzieja danych MacSync dla systemu macOS atakuje entuzjastów kryptowalut i programistów](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
