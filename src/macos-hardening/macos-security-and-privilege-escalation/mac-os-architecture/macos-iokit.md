# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Das I/O Kit ist ein quelloffenes, objektorientiertes **Framework für Gerätetreiber** im XNU-Kernel, das **dynamisch geladene Gerätetreiber** verwaltet. Es ermöglicht, dem Kernel zur Laufzeit modularen Code hinzuzufügen, und unterstützt so unterschiedliche Hardware.

IOKit-Treiber **exportieren Funktionen aus dem Kernel**. Die **Typen** der Funktionsparameter sind **vordefiniert** und werden überprüft. Außerdem ist IOKit, ähnlich wie XPC, lediglich eine weitere Schicht **auf Mach-Nachrichten**.

Der **IOKit-XNU-Kernel-Code** wird von Apple unter [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit) als Open Source veröffentlicht. Auch die IOKit-Komponenten im User Space sind unter [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser) als Open Source verfügbar.

Allerdings sind **keine IOKit-Treiber** quelloffen. Gelegentlich kann eine Treiberversion dennoch Symbole enthalten, die das Debuggen erleichtern. Hier erfährst du, wie du [**die Treibererweiterungen aus der Firmware extrahierst**](macos-kernel-extensions.md#download)**.**

IOKit ist in **C++** geschrieben. Du kannst die Namensdekoration von C++-Symbolen mit Folgendem auflösen:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Von IOKit **bereitgestellte Funktionen** können **zusätzliche Sicherheitsprüfungen** durchführen, wenn ein Client versucht, eine Funktion aufzurufen. Beachten Sie jedoch, dass Apps durch die **Sandbox** normalerweise darauf **beschränkt** sind, mit welchen IOKit-Funktionen sie interagieren können.

## <span class="translation-source-anchor" id="drivers"></span>Treiber

Unter macOS befinden sie sich an folgenden Speicherorten:

- **`/System/Library/Extensions`**
  - KEXT-Dateien, die in das Betriebssystem OS X integriert sind.
- **`/Library/Extensions`**
  - KEXT-Dateien, die von Drittanbietersoftware installiert wurden.

Unter iOS befinden sie sich an folgendem Speicherort:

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

Bis einschließlich Nummer 9 sind die aufgeführten Treiber **an Adresse 0 geladen**. Das bedeutet, dass es sich dabei nicht um echte Treiber handelt, sondern dass sie **Teil des Kernels sind und nicht entladen werden können**.

Um bestimmte Erweiterungen zu finden, können Sie Folgendes verwenden:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Um Kernel-Erweiterungen zu laden und zu entladen, gehen Sie wie folgt vor:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

Die **IORegistry** ist ein wichtiger Bestandteil des IOKit-Frameworks in macOS und iOS und dient als Datenbank, die die Hardwarekonfiguration und den Zustand des Systems abbildet. Sie ist eine **hierarchische Sammlung von Objekten, die sämtliche auf dem System geladenen Hardwarekomponenten und Treiber repräsentieren** und deren Beziehungen zueinander darstellt.

Mit dem CLI-Tool **`ioreg`** können Sie die IORegistry abrufen und in der Konsole untersuchen (besonders nützlich für iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Du kannst **`IORegistryExplorer`** aus den **Xcode Additional Tools** von [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) herunterladen und die **macOS IORegistry** über eine **grafische** Oberfläche untersuchen.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

In IORegistryExplorer werden „Planes“ verwendet, um die Beziehungen zwischen verschiedenen Objekten in der IORegistry zu organisieren und darzustellen. Jede Plane steht für einen bestimmten Beziehungstyp oder eine bestimmte Ansicht der Hardware- und Treiberkonfiguration des Systems. Hier sind einige der gängigen Planes, auf die du in IORegistryExplorer stoßen könntest:

1. **IOService-Plane**: Dies ist die allgemeinste Plane. Sie zeigt die Service-Objekte an, die Treiber und Nubs (Kommunikationskanäle zwischen Treibern) repräsentieren. Sie zeigt die Provider-Client-Beziehungen zwischen diesen Objekten.
2. **IODeviceTree-Plane**: Diese Plane stellt die physischen Verbindungen zwischen Geräten dar, so wie sie an das System angeschlossen sind. Sie wird häufig verwendet, um die Hierarchie von Geräten zu visualisieren, die über Busse wie USB oder PCI verbunden sind.
3. **IOPower-Plane**: Zeigt Objekte und ihre Beziehungen im Hinblick auf die Energieverwaltung an. Sie kann zeigen, welche Objekte den Energiezustand anderer beeinflussen, was bei der Fehlersuche bei Problemen mit der Energieverwaltung hilfreich ist.
4. **IOUSB-Plane**: Diese Plane konzentriert sich speziell auf USB-Geräte und ihre Beziehungen und zeigt die Hierarchie von USB-Hubs und angeschlossenen Geräten.
5. **IOAudio-Plane**: Diese Plane dient dazu, Audiogeräte und ihre Beziehungen innerhalb des Systems darzustellen.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Codebeispiel für die Kommunikation mit einem Treiber

Der folgende Code verbindet sich mit dem IOKit-Service `YourServiceNameHere` und ruft Selektor 0 auf:

- Zuerst ruft er **`IOServiceMatching`** und **`IOServiceGetMatchingServices`** auf, um den Service abzurufen.
- Anschließend stellt er durch den Aufruf von **`IOServiceOpen`** eine Verbindung her.
- Schließlich ruft er mit **`IOConnectCallScalarMethod`** eine Funktion auf und gibt dabei Selektor 0 an (der Selektor ist die Nummer, die der Funktion zugewiesen wurde, die du aufrufen möchtest).

<details>
<summary>Beispiel für einen Aufruf eines Treiberselektors aus dem Userspace</summary>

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

Es gibt **weitere** Funktionen, mit denen sich IOKit-Funktionen aufrufen lassen, neben **`IOConnectCallScalarMethod`** beispielsweise **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`** ...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Einstiegspunkt des Treibers analysieren

Diese könnten Sie beispielsweise aus einem [**Firmware-Image (ipsw)**](macos-kernel-extensions.md#download) beziehen. Laden Sie es anschließend in den Decompiler Ihrer Wahl.

Sie könnten zunächst die Funktion **`externalMethod`** dekompilieren, da diese Treiberfunktion den Aufruf entgegennimmt und die passende Funktion aufruft:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Dieser schreckliche Aufruf bedeutet nach dem Demangling:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Beachten Sie, dass in der vorherigen Definition der Parameter **`self`** fehlt; die korrekte Definition wäre:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Tatsächlich findest du die eigentliche Definition unter [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Mit diesen Informationen kannst du Ctrl+Right -> `Edit function signature` neu schreiben und die bekannten Typen festlegen:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Der neu dekompilierte Code sieht dann so aus:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Für den nächsten Schritt muss die Struktur **`IOExternalMethodDispatch2022`** definiert sein. Sie ist Open Source und unter [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) verfügbar. Du kannst sie so definieren:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Wenn du nun `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` folgst, siehst du viele Daten:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Ändere den Datentyp zu **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

Nach der Änderung:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Da sich dort, wie wir jetzt wissen, ein **Array mit 7 Elementen** befindet (siehe den endgültigen dekompilierten Code), klicke, um ein Array mit 7 Elementen zu erstellen:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Nachdem das Array erstellt wurde, kannst du alle exportierten Funktionen sehen:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Wie du dich vielleicht erinnerst, müssen wir zum **Aufrufen** einer **exportierten** Funktion aus dem User Space nicht den Namen der Funktion angeben, sondern die **Selektornummer**. Hier siehst du, dass Selektor **0** zur Funktion **`initializeDecoder`** gehört, Selektor **1** zu **`startDecoder`** und Selektor **2** zu **`initializeEncoder`** ...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Aktuelle IOKit-Angriffsfläche (2023–2025)

- **Erfassung von Tastatureingaben über IOHIDFamily** – CVE-2024-27799 (14.5) zeigte, dass ein Client mit zu weitreichenden Berechtigungen für `IOHIDSystem` HID-Ereignisse selbst bei aktivierter sicherer Eingabe abgreifen konnte; stelle sicher, dass `externalMethod`-Handler Entitlements prüfen, statt sich nur auf den User-Client-Typ zu verlassen.<sup>[[2]](#references)</sup>
- **Speicherbeschädigung in IOGPUFamily** – CVE-2024-44197 und CVE-2025-24257 behoben OOB-Schreibzugriffe, die von Sandbox-Apps aus erreichbar waren, wenn diese fehlerhafte Daten variabler Länge an GPU-User-Clients übergaben; die übliche Fehlerursache sind unzureichende Bounds-Checks für `IOConnectCallStructMethod`-Argumente.<sup>[[1]](#references)</sup>
- **Ältere Überwachung von Tastatureingaben** – CVE-2023-42891 (14.2) bestätigte, dass HID-User-Clients weiterhin ein Vektor für Sandbox-Escapes sind; teste jeden Treiber per Fuzzing, der Tastatur- oder Ereigniswarteschlangen bereitstellt.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Tipps zur schnellen Triage und zum Fuzzing

- Ermittle alle externen Methoden eines User-Clients aus dem Userland, um einen Fuzzer mit Ausgangsdaten zu versorgen:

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

- Achte beim Reverse Engineering auf die Anzahl der `IOExternalMethodDispatch2022`-Elemente. Ein häufiges Fehlermuster in neueren CVEs sind widersprüchliche `structureInputSize`/`structureOutputSize`-Werte im Vergleich zur tatsächlichen Länge von `copyin`, was zu einem Heap-OOB in `IOConnectCallStructMethod` führt.
- Ob ein Ziel aus der Sandbox erreichbar ist, hängt weiterhin von den Entitlements ab. Bevor du Zeit in ein Ziel investierst, prüfe, ob der Zugriff für eine Drittanbieter-App erlaubt ist:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Bei GPU-/iomfb-Bugs reicht es oft aus, übergroße Arrays über `IOConnectCallMethod` zu übergeben, um fehlerhafte Grenzprüfungen auszulösen. Minimaler Test-Harness (Selector X), um eine Größenverwechslung auszulösen:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Treiber im Benutzerraum

### <span class="translation-source-anchor" id="driverkit-basics"></span>Grundlagen von DriverKit

**DriverKit** ist Apples Ersatz für Kernel-Erweiterungen (kexts) im Benutzerraum und wurde mit macOS 10.15 eingeführt. DriverKit-Binärdateien (`.dext`-Bundles) laufen als Prozesse im Benutzerraum, kommunizieren aber über eine privilegierte IOKit-Schnittstelle direkt mit dem Kernel.<sup>[[4]](#references)</sup>

DriverKit-Erweiterungen verwalten Hardware:
- **USB**-Controller und -Geräte
- **Thunderbolt**- / PCIe-Geräte
- **HID** (Tastaturen, Mäuse, Gamecontroller)
- **Audio**-Hardware
- **Netzwerk**schnittstellen
- **Serielle** Geräte und **Blockspeicher**geräte

Anders als kexts (die einen Start mit deaktivierter SIP oder eine Notarisierung erforderten) werden DriverKit-Erweiterungen über `SystemExtensions.framework` installiert und benötigen nur eine **einmalige Zustimmung des Benutzers**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Erkennung und Auflistung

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

### <span class="translation-source-anchor" id="security-implications"></span>Sicherheitsauswirkungen

> [!WARNING]
> DriverKit-Binärdateien haben einen **direkten Kommunikationskanal zum Kernel**. Fehlerhaft formatierte Nachrichten über diesen Kanal können Kernel-Schwachstellen auslösen. Jeder Treiber registriert bestimmte User-Client-Klassen, und fehlerhafte `IOConnectCallMethod`-Aufrufe können den Kernel-Speicher beschädigen.

**Angriffsfläche:**
1. **Fuzzing von Kernel-IOKit-Nachrichten** — Jeder DriverKit-User-Client stellt Selektoren bereit, die aus dem User Space aufgerufen werden können. Fehlerhafte Argumente können Kernel-Fehler auslösen.
2. **USB-Geräte-Spoofing** — Eine kompromittierte USB-DriverKit-Binärdatei kann ein bösartiges USB-Geräteprofil bereitstellen (z. B. eine Tastatur für HID-Injection emulieren).
3. **DMA-Angriffe** — PCIe-/Thunderbolt-DriverKit-Erweiterungen haben potenziell per DMA Zugriff auf den physischen Speicher.
4. **Persistenz** — Nach der Installation als Systemerweiterung bleiben DriverKit-Binärdateien auch nach Neustarts und App-Updates bestehen.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing von DriverKit-IOKit-User-Clients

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

### DriverKit-CVEs

| CVE | Beschreibung |
|---|---|
| CVE-2022-26766 | Schwachstelle im DriverKit-USB-Stack — Ausführung von Code im Kernel |
| CVE-2021-30838 | Typverwechslung bei IOKit-User-Clients in Grafiktreibern |
| CVE-2024-44197 | OOB-Schreibzugriff in IOGPUFamily durch fehlerhafte DriverKit-Argumente |

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Apple-Sicherheitsupdates – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Zusammenfassung zu IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple-Sicherheitsupdates - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Systemerweiterungen](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
