# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Podstawowe informacje

I/O Kit to otwartoźródłowy, zorientowany obiektowo **framework sterowników urządzeń** w jądrze XNU, obsługujący **dynamicznie ładowane sterowniki urządzeń**. Umożliwia dodawanie modułowego kodu do jądra w trakcie działania systemu, obsługując różnorodny sprzęt.

Sterowniki IOKit zasadniczo **eksportują funkcje z poziomu jądra**. **Typy** parametrów tych funkcji są **zdefiniowane z góry** i podlegają weryfikacji. Ponadto, podobnie jak XPC, IOKit jest po prostu kolejną warstwą **nad komunikatami Mach**.

**Kod jądra XNU IOKit** został udostępniony jako open source przez Apple w [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Ponadto komponenty IOKit w przestrzeni użytkownika również są dostępne jako open source [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Jednak **żadne sterowniki IOKit** nie są dostępne jako open source. Mimo to od czasu do czasu wydanie sterownika może zawierać symbole, które ułatwiają jego debugowanie. Sprawdź tutaj, jak [**pobrać rozszerzenia sterownika z oprogramowania układowego**](macos-kernel-extensions.md#download).

Został napisany w języku **C++**. Zdemanglowane symbole C++ można uzyskać za pomocą:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Funkcje **udostępniane** przez IOKit mogą przeprowadzać **dodatkowe kontrole bezpieczeństwa** , gdy klient próbuje wywołać funkcję. Należy jednak pamiętać, że aplikacje są zwykle **ograniczone** przez **piaskownicę** w zakresie funkcji IOKit, z którymi mogą wchodzić w interakcję.

## <span class="translation-source-anchor" id="drivers"></span>Sterowniki

W macOS znajdują się w:

- **`/System/Library/Extensions`**
  - Pliki KEXT wbudowane w system operacyjny OS X.
- **`/Library/Extensions`**
  - Pliki KEXT instalowane przez oprogramowanie innych firm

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

Sterowniki wymienione do numeru 9 są **załadowane pod adresem 0**. Oznacza to, że nie są to prawdziwe sterowniki, lecz **część jądra, której nie można wyładować**.

Aby znaleźć konkretne rozszerzenia, można użyć:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Aby załadować i wyładować rozszerzenia jądra, wykonaj:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## <span class="translation-source-anchor" id="ioregistry"></span>Rejestr IO

**IORegistry** to kluczowy element frameworka IOKit w macOS i iOS, pełniący funkcję bazy danych odwzorowującej konfigurację i stan sprzętu systemu. Jest to **hierarchiczny zbiór obiektów reprezentujących cały sprzęt i sterowniki** załadowane w systemie oraz zachodzące między nimi relacje.

Dostęp do IORegistry można uzyskać za pomocą narzędzia CLI **`ioreg`** , aby przeglądać ją w konsoli (szczególnie przydatne w iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Możesz pobrać `IORegistryExplorer` z dodatkowych narzędzi Xcode dostępnych w witrynie [Apple Developer Downloads](https://developer.apple.com/download/all/) i przeglądać rejestr IORegistry systemu macOS za pomocą interfejsu graficznego.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

W IORegistryExplorer „płaszczyzny” służą do porządkowania i wyświetlania relacji między różnymi obiektami w IORegistry. Każda płaszczyzna reprezentuje określony typ relacji lub konkretny widok konfiguracji sprzętu i sterowników systemu. Oto niektóre z typowych płaszczyzn, które możesz napotkać w IORegistryExplorer:

1. **Płaszczyzna IOService**: To najbardziej ogólna płaszczyzna, wyświetlająca obiekty usług reprezentujące sterowniki i węzły (kanały komunikacyjne między sterownikami). Pokazuje relacje dostawca–klient między tymi obiektami.
2. **Płaszczyzna IODeviceTree**: Ta płaszczyzna przedstawia fizyczne połączenia między urządzeniami podłączonymi do systemu. Często służy do wizualizacji hierarchii urządzeń połączonych za pośrednictwem magistral takich jak USB czy PCI.
3. **Płaszczyzna IOPower**: Wyświetla obiekty i ich relacje w kontekście zarządzania energią. Może pokazywać, które obiekty wpływają na stan zasilania innych, co jest przydatne przy diagnozowaniu problemów związanych z zasilaniem.
4. **Płaszczyzna IOUSB**: Skupia się na urządzeniach USB i ich relacjach, pokazując hierarchię koncentratorów USB i podłączonych urządzeń.
5. **Płaszczyzna IOAudio**: Ta płaszczyzna służy do przedstawiania urządzeń audio i ich relacji w systemie.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Przykład kodu komunikacji ze sterownikiem

Poniższy kod łączy się z usługą IOKit `YourServiceNameHere` i wywołuje selektor 0:

- Najpierw wywołuje **`IOServiceMatching`** i **`IOServiceGetMatchingServices`** , aby uzyskać usługę.
- Następnie nawiązuje połączenie, wywołując **`IOServiceOpen`**.
- Na końcu wywołuje funkcję za pomocą **`IOConnectCallScalarMethod`** , wskazując selektor 0 (selektor to numer przypisany funkcji, którą chcesz wywołać).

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

Istnieją **inne** funkcje, których można używać do wywoływania funkcji IOKit, oprócz **`IOConnectCallScalarMethod`** , takie jak **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Analiza wsteczna punktu wejścia sterownika

Możesz je uzyskać na przykład z [**obrazu oprogramowania układowego (ipsw)**](macos-kernel-extensions.md#download). Następnie załaduj go do ulubionego dekompilatora.

Możesz rozpocząć dekompilację funkcji **`externalMethod`** , ponieważ jest to funkcja sterownika, która odbiera wywołanie i wywołuje właściwą funkcję:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

To niezgrabne, zdemanglowane wywołanie oznacza:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Zwróć uwagę, że w poprzedniej definicji pominięto parametr **`self`** ; poprawna definicja wyglądałaby tak:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Właściwą definicję można znaleźć w [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Mając te informacje, możesz użyć Ctrl+Right → `Edit function signature` i ustawić znane typy:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Nowy zdekompilowany kod będzie wyglądał tak:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

W kolejnym kroku musimy zdefiniować strukturę **`IOExternalMethodDispatch2022`** . Jest to oprogramowanie open source dostępne w [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176); możesz zdefiniować strukturę w ten sposób:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Teraz, śledząc `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, możesz zobaczyć wiele danych:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Zmień typ danych na **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

po zmianie:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

A ponieważ teraz mamy tam **tablicę 7 elementów** (sprawdź końcowy zdekompilowany kod), kliknij, aby utworzyć tablicę 7 elementów:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Po utworzeniu tablicy widać wszystkie eksportowane funkcje:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Jeśli pamiętasz, aby **wywołać** funkcję **eksportowaną** z przestrzeni użytkownika, nie musimy wywoływać jej nazwy, lecz **numer selektora**. Tutaj widać, że selektor **0** odpowiada funkcji **`initializeDecoder`**, selektor **1** odpowiada **`startDecoder`**, a selektor **2** — **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Najnowsze wektory ataku na IOKit (2023–2025)

- **Przechwytywanie naciśnięć klawiszy przez IOHIDFamily** – CVE-2024-27799 (14.5) wykazała, że klient `IOHIDSystem` z nadmiernie permissive uprawnieniami mógł przechwytywać zdarzenia HID nawet przy włączonym bezpiecznym wprowadzaniu danych; upewnij się, że procedury obsługi `externalMethod` weryfikują uprawnienia, zamiast sprawdzać wyłącznie typ klienta użytkownika.<sup>[[2]](#references)</sup>
- **Uszkodzenie pamięci w IOGPUFamily** – CVE-2024-44197 i CVE-2025-24257 naprawiły zapisy poza zakresem, do których mogły doprowadzić aplikacje w piaskownicy, przekazując nieprawidłowo sformatowane dane o zmiennej długości klientom GPU; typowym błędem są niewystarczające kontrole zakresu argumentów `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Monitorowanie naciśnięć klawiszy w starszych systemach** – CVE-2023-42891 (14.2) potwierdziła, że klienci użytkownika HID nadal mogą służyć do ucieczki z piaskownicy; testuj fuzzingiem każdy sterownik udostępniający kolejki klawiatury/zdarzeń.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Szybka analiza i wskazówki dotyczące fuzzingu

- Wylicz wszystkie metody zewnętrzne klienta użytkownika z poziomu przestrzeni użytkownika, aby przygotować dane dla fuzzera:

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

- Podczas analizy wstecznej zwróć uwagę na liczbę elementów `IOExternalMethodDispatch2022`. Częstym wzorcem błędów w niedawnych CVE jest niezgodność między `structureInputSize`/`structureOutputSize` a rzeczywistą długością `copyin`, prowadząca do dostępu poza zakresem sterty w `IOConnectCallStructMethod`.
- Możliwość dotarcia z piaskownicy nadal zależy od uprawnień. Zanim poświęcisz czas na cel, sprawdź, czy klient jest dostępny dla aplikacji innej firmy:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- W przypadku błędów GPU/iomfb często wystarczy przekazać zbyt duże tablice przez `IOConnectCallMethod`, aby wywołać błąd kontroli zakresu. Minimalny program testowy (selektor X) wywołujący pomylenie rozmiarów:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — sterowniki działające w przestrzeni użytkownika

### <span class="translation-source-anchor" id="driverkit-basics"></span>Podstawy DriverKit

**DriverKit** to wprowadzony w macOS 10.15 zamiennik rozszerzeń jądra (kextów) firmy Apple, działający w przestrzeni użytkownika. Pliki binarne DriverKit (pakiety `.dext`) działają jako procesy w przestrzeni użytkownika, ale komunikują się bezpośrednio z jądrem za pośrednictwem uprzywilejowanego interfejsu IOKit.<sup>[[4]](#references)</sup>

Rozszerzenia DriverKit zarządzają sprzętem:
- Kontrolery i urządzenia **USB**
- Urządzenia **Thunderbolt** / PCIe
- Urządzenia **HID** (klawiatury, myszy, kontrolery do gier)
- Sprzęt **audio**
- Interfejsy **sieciowe**
- Urządzenia **szeregowe** i **pamięci masowej**

W przeciwieństwie do kextów (które wymagały uruchamiania systemu z wyłączonym SIP lub notaryzacji) rozszerzenia DriverKit są instalowane za pośrednictwem `SystemExtensions.framework` i wymagają jedynie **jednorazowej zgody użytkownika**.<sup>[[5]](#references)</sup>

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
> Pliki binarne DriverKit mają **bezpośredni kanał komunikacji z jądrem**. Wysyłanie przez ten kanał nieprawidłowo sformowanych komunikatów może wywołać luki w zabezpieczeniach jądra. Każdy sterownik rejestruje określone klasy klienta użytkownika, a nieprawidłowo sformowane wywołania `IOConnectCallMethod` mogą doprowadzić do uszkodzenia pamięci jądra.

**Powierzchnia ataku:**
1. **Fuzzing komunikatów jądra IOKit** — Każdy klient użytkownika DriverKit udostępnia selektory, które można wywoływać z przestrzeni użytkownika. Nieprawidłowe argumenty mogą wywołać błędy jądra.
2. **Podszywanie się pod urządzenia USB** — Zainfekowany plik binarny USB DriverKit może zgłaszać profil złośliwego urządzenia USB (np. emulować klawiaturę w celu wstrzyknięcia danych HID).
3. **Ataki DMA** — Rozszerzenia DriverKit dla PCIe/Thunderbolt mogą uzyskać dostęp DMA do pamięci fizycznej.
4. **Trwałość** — Po zainstalowaniu jako rozszerzenia systemowe pliki binarne DriverKit działają nadal po ponownym uruchomieniu i aktualizacji aplikacji.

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>Luki CVE w DriverKit

| CVE | Opis |
|---|---|
| CVE-2022-26766 | Luka w stosie USB DriverKit — wykonanie kodu jądra |
| CVE-2021-30838 | Błędna interpretacja typu klienta użytkownika IOKit w sterownikach graficznych |
| CVE-2024-44197 | Zapis poza zakresem w IOGPUFamily za pośrednictwem nieprawidłowo sformowanych argumentów DriverKit |

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Aktualizacje zabezpieczeń Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – omówienie IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Aktualizacje zabezpieczeń Apple – macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Rozszerzenia systemowe](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
