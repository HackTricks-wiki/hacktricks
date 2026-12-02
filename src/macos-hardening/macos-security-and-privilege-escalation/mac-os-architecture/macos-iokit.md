# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

I/O Kit to otwartoźródłowy, zorientowany obiektowo **framework sterowników urządzeń** w jądrze XNU, który obsługuje **dynamicznie ładowane sterowniki urządzeń**. Umożliwia dodawanie modułowego kodu do jądra w trakcie jego działania, zapewniając obsługę różnorodnego sprzętu.

Sterowniki IOKit zasadniczo **udostępniają funkcje jądra**. **Typy** parametrów tych funkcji są **z góry określone** i podlegają weryfikacji. Ponadto, podobnie jak XPC, IOKit jest kolejną warstwą **nad komunikatami Mach**.

**Kod IOKit w jądrze XNU** został udostępniony przez Apple jako kod źródłowy pod adresem [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Komponenty IOKit działające w przestrzeni użytkownika również mają otwarty kod źródłowy: [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Jednak **żadne sterowniki IOKit** nie mają otwartego kodu źródłowego. Mimo to od czasu do czasu wydanie sterownika może zawierać symbole ułatwiające jego debugowanie. Sprawdź, jak [**pobrać rozszerzenia sterowników z firmware’u tutaj**](macos-kernel-extensions.md#download)**.**

Kod jest napisany w **C++**. Zdekodowane nazwy symboli C++ można uzyskać za pomocą:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> **Udostępnione funkcje** IOKit mogą przeprowadzać **dodatkowe kontrole bezpieczeństwa**, gdy klient próbuje wywołać funkcję, ale należy pamiętać, że aplikacje są zwykle **ograniczane** przez **sandbox** w zakresie funkcji IOKit, z którymi mogą wchodzić w interakcję.

## <span class="translation-source-anchor" id="drivers"></span>Sterowniki

W macOS znajdują się w:

- **`/System/Library/Extensions`**
  - Pliki KEXT wbudowane w system operacyjny OS X.
- **`/Library/Extensions`**
  - Pliki KEXT instalowane przez oprogramowanie innych firm.

W iOS znajdują się w:

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

Do numeru 9 włącznie wymienione sterowniki są **ładowane pod adresem 0**. Oznacza to, że nie są to prawdziwe sterowniki, lecz **część jądra, której nie można wyładować**.

Aby znaleźć określone rozszerzenia, możesz użyć:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Aby załadować i wyładować rozszerzenia jądra, wykonaj:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** jest kluczową częścią frameworka IOKit w systemach macOS i iOS. Służy jako baza danych przedstawiająca konfigurację i stan sprzętu systemowego. Jest to **hierarchiczny zbiór obiektów reprezentujących cały sprzęt i sterowniki** załadowane w systemie oraz ich wzajemne powiązania.

Możesz użyć narzędzia wiersza poleceń **`ioreg`**, aby przeglądać IORegistry w konsoli (co jest szczególnie przydatne w iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Możesz pobrać **`IORegistryExplorer`** z pakietu **Xcode Additional Tools** dostępnego pod adresem [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) i przeglądać **macOS IORegistry** za pomocą interfejsu **graficznego**.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

W IORegistryExplorer „płaszczyzny” służą do organizowania i wyświetlania relacji między różnymi obiektami w IORegistry. Każda płaszczyzna przedstawia określony rodzaj relacji albo konkretny widok konfiguracji sprzętu i sterowników systemu. Oto niektóre z płaszczyzn, które można napotkać w IORegistryExplorer:

1. **Płaszczyzna IOService**: To najbardziej ogólna płaszczyzna, wyświetlająca obiekty usług reprezentujące sterowniki i nuby (kanały komunikacyjne między sterownikami). Pokazuje relacje dostawca–klient między tymi obiektami.
2. **Płaszczyzna IODeviceTree**: Przedstawia fizyczne połączenia między urządzeniami podłączonymi do systemu. Często służy do wizualizacji hierarchii urządzeń połączonych za pośrednictwem magistral takich jak USB czy PCI.
3. **Płaszczyzna IOPower**: Wyświetla obiekty i relacje między nimi z punktu widzenia zarządzania energią. Może pokazywać, które obiekty wpływają na stan zasilania innych, co jest przydatne podczas diagnozowania problemów związanych z zasilaniem.
4. **Płaszczyzna IOUSB**: Koncentruje się na urządzeniach USB i relacjach między nimi, pokazując hierarchię koncentratorów USB i podłączonych urządzeń.
5. **Płaszczyzna IOAudio**: Służy do przedstawiania urządzeń audio i relacji między nimi w systemie.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Przykład kodu komunikacji ze sterownikiem

Poniższy kod łączy się z usługą IOKit `YourServiceNameHere` i wywołuje selektor 0:

- Najpierw wywołuje **`IOServiceMatching`** oraz **`IOServiceGetMatchingServices`**, aby uzyskać usługę.
- Następnie nawiązuje połączenie, wywołując **`IOServiceOpen`**.
- Na koniec wywołuje funkcję za pomocą **`IOConnectCallScalarMethod`**, wskazując selektor 0 (selektor to numer przypisany funkcji, którą chcesz wywołać).

<details>
<summary>Przykładowe wywołanie selektora sterownika z przestrzeni użytkownika</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

Istnieją **inne** funkcje, których można użyć do wywoływania funkcji IOKit oprócz **`IOConnectCallScalarMethod`**, takie jak **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Analiza wsteczna punktu wejścia sterownika

Można je uzyskać na przykład z [**obrazu firmware (ipsw)**](macos-kernel-extensions.md#download). Następnie można go załadować do ulubionego dekompilatora.

Można zacząć od dekompilacji funkcji **`externalMethod`**, ponieważ to ta funkcja sterownika odbiera wywołanie i wywołuje odpowiednią funkcję:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

To nieczytelne wywołanie po zdekodowaniu nazwy oznacza:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Zauważ, że w poprzedniej definicji pominięto parametr **`self`**; poprawna definicja wyglądałaby tak:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

W rzeczywistości definicję można znaleźć pod adresem [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Dzięki tym informacjom możesz ponownie wybrać Ctrl+Right -> `Edit function signature` i ustawić znane typy:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Nowy kod po dekompilacji będzie wyglądał tak:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Przed następnym krokiem musimy zdefiniować strukturę **`IOExternalMethodDispatch2022`**. Jej kod źródłowy jest dostępny pod adresem [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176). Możesz ją zdefiniować tak:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Teraz, przechodząc do `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, zobaczysz wiele danych:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Zmień typ danych na **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

Po zmianie:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Ponieważ wiemy już, że znajduje się tam **tablica z 7 elementami** (sprawdź końcowy kod po dekompilacji), kliknij, aby utworzyć tablicę z 7 elementami:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Po utworzeniu tablicy zobaczysz wszystkie eksportowane funkcje:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Jeśli pamiętasz, aby **wywołać** **eksportowaną** funkcję z przestrzeni użytkownika, nie musimy używać nazwy funkcji, lecz **numeru selektora**. Tutaj widać, że selektor **0** odpowiada funkcji **`initializeDecoder`**, selektor **1** — funkcji **`startDecoder`**, a selektor **2** — funkcji **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Najnowsze powierzchnie ataku IOKit (2023–2025)

- **Przechwytywanie naciśnięć klawiszy przez IOHIDFamily** – CVE-2024-27799 (14.5) pokazała, że klient `IOHIDSystem` ze zbyt szerokimi uprawnieniami mógł przechwytywać zdarzenia HID nawet przy włączonym bezpiecznym wprowadzaniu danych; należy dopilnować, aby procedury obsługi `externalMethod` weryfikowały uprawnienia, zamiast polegać wyłącznie na typie klienta użytkownika.<sup>[[2]](#references)</sup>
- **Uszkodzenie pamięci w IOGPUFamily** – CVE-2024-44197 i CVE-2025-24257 dotyczyły zapisów poza granicami bufora, dostępnych dla aplikacji działających w sandboxie, które przekazywały klientom użytkownika GPU nieprawidłowo sformowane dane o zmiennej długości; typową przyczyną jest niewłaściwa kontrola granic argumentów `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Monitorowanie naciśnięć klawiszy przez starsze interfejsy** – CVE-2023-42891 (14.2) potwierdziła, że klienci użytkownika HID nadal umożliwiają ucieczkę z sandboxa; poddaj fuzzingowi każdy sterownik udostępniający kolejki zdarzeń lub zdarzeń klawiatury.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Wskazówki dotyczące szybkiej analizy i fuzzingu

- Wylicz wszystkie metody zewnętrzne klienta użytkownika z poziomu przestrzeni użytkownika, aby przygotować dane wejściowe dla fuzzera:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- Podczas analizy wstecznej zwracaj uwagę na wartości liczników w `IOExternalMethodDispatch2022`. Częstym wzorcem błędów w najnowszych CVE jest niezgodność `structureInputSize`/`structureOutputSize` z rzeczywistą długością `copyin`, prowadząca do odczytu lub zapisu poza granicami bufora na stercie w `IOConnectCallStructMethod`.
- Dostępność z poziomu sandboxa nadal zależy od uprawnień. Zanim poświęcisz czas na dany cel, sprawdź, czy klient jest dostępny dla aplikacji podmiotu trzeciego:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- W przypadku błędów GPU/iomfb przekazanie zbyt dużych tablic przez `IOConnectCallMethod` często wystarcza, aby wywołać błąd sprawdzania granic. Minimalny kod testowy (selektor X) wywołujący błędną interpretację rozmiaru:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — sterowniki w przestrzeni użytkownika

### <span class="translation-source-anchor" id="driverkit-basics"></span>Podstawy DriverKit

**DriverKit** to wprowadzony w macOS 10.15 zamiennik rozszerzeń jądra (kextów) firmy Apple, działający w przestrzeni użytkownika. Pliki binarne DriverKit (pakiety `.dext`) działają jako procesy w przestrzeni użytkownika, ale komunikują się bezpośrednio z jądrem przez uprzywilejowany interfejs IOKit.<sup>[[4]](#references)</sup>

Rozszerzenia DriverKit obsługują sprzęt:
- kontrolery i urządzenia **USB**
- urządzenia **Thunderbolt** / PCIe
- urządzenia **HID** (klawiatury, myszy, kontrolery gier)
- sprzęt **audio**
- interfejsy **sieciowe**
- urządzenia **szeregowe** i urządzenia **pamięci blokowej**

W przeciwieństwie do kextów (które wymagały uruchomienia systemu z wyłączonym SIP lub notaryzacji) rozszerzenia DriverKit są instalowane za pośrednictwem `SystemExtensions.framework` i wymagają jedynie **jednorazowej zgody użytkownika**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Wykrywanie i enumeracja

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>Konsekwencje dla bezpieczeństwa

> [!WARNING]
> Pliki binarne DriverKit mają **bezpośredni kanał komunikacji z jądrem**. Wysyłanie nieprawidłowo sformowanych komunikatów przez ten kanał może wywołać podatności w jądrze. Każdy sterownik rejestruje określone klasy klientów użytkownika, a nieprawidłowe wywołania `IOConnectCallMethod` mogą spowodować uszkodzenie pamięci jądra.

**Powierzchnia ataku:**
1. **Fuzzing komunikatów jądra IOKit** — Każdy klient użytkownika DriverKit udostępnia selektory, które można wywołać z przestrzeni użytkownika. Nieprawidłowe argumenty mogą wywołać błędy w jądrze.
2. **Podszywanie się pod urządzenie USB** — Przejęty plik binarny USB DriverKit może prezentować profil złośliwego urządzenia USB (np. emulować klawiaturę w celu wstrzykiwania zdarzeń HID).
3. **Ataki DMA** — Rozszerzenia PCIe/Thunderbolt DriverKit mogą mieć dostęp DMA do pamięci fizycznej.
4. **Utrzymywanie dostępu** — Po zainstalowaniu jako rozszerzenie systemowe pliki binarne DriverKit pozostają w systemie po ponownym uruchomieniu i aktualizacjach aplikacji.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing klientów użytkownika IOKit w DriverKit

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>Podatności CVE w DriverKit

| CVE | Opis |
|---|---|
| CVE-2022-26766 | Podatność w stosie USB DriverKit — wykonanie kodu w jądrze |
| CVE-2021-30838 | Pomylenie typów w kliencie użytkownika IOKit w sterownikach graficznych |
| CVE-2024-44197 | Zapis poza granicami bufora w IOGPUFamily przy użyciu nieprawidłowo sformowanych argumentów DriverKit |

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Aktualizacje zabezpieczeń Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – podsumowanie podatności CVE-2024-27799 w IOHIDFamily](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Aktualizacje zabezpieczeń Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — rozszerzenia systemowe](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
