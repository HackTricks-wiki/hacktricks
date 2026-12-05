# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

Das I/O Kit ist ein objektorientiertes Open-Source-**Framework für Gerätetreiber** im XNU-Kernel und verarbeitet **dynamisch geladene Gerätetreiber**. Es ermöglicht, dem Kernel zur Laufzeit modularen Code hinzuzufügen, und unterstützt so vielfältige Hardware.

IOKit-Treiber **exportieren im Wesentlichen Funktionen aus dem Kernel**. Die **Parametertypen** dieser Funktionen sind **vordefiniert** und werden überprüft. Außerdem ist IOKit, ähnlich wie XPC, einfach eine weitere Ebene **über Mach-Nachrichten**.

Der **IOKit-XNU-Kernelcode** wurde von Apple als Open Source veröffentlicht unter [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Außerdem sind auch die IOKit-Komponenten im User Space Open Source: [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Allerdings ist **kein IOKit-Treiber** Open Source. Gelegentlich wird jedoch eine Treiberversion mit Symbolen veröffentlicht, die das Debuggen erleichtern. Hier erfährst du, wie du [**die Treibererweiterungen aus der Firmware erhältst**](macos-kernel-extensions.md#download).

Der Code ist in **C++** geschrieben. Mit folgendem Befehl kannst du demanglete C++-Symbole abrufen:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit-**exportierte Funktionen** können **zusätzliche Sicherheitsprüfungen** durchführen, wenn ein Client versucht, eine Funktion aufzurufen. Beachte jedoch, dass Apps durch die **Sandbox** normalerweise darauf **beschränkt** sind, mit welchen IOKit-Funktionen sie interagieren können.

## <span class="translation-source-anchor" id="drivers"></span>Treiber

Unter macOS befinden sie sich hier:

- **`/System/Library/Extensions`**
  - In das Betriebssystem OS X integrierte KEXT-Dateien.
- **`/Library/Extensions`**
  - Von Drittanbietersoftware installierte KEXT-Dateien

Unter iOS befinden sie sich hier:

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

Um bestimmte Erweiterungen zu finden, kannst du Folgendes verwenden:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Kernel-Erweiterungen lädst und entlädst du mit:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

Die **IORegistry** ist ein wichtiger Bestandteil des IOKit-Frameworks in macOS und iOS. Sie dient als Datenbank zur Darstellung der Hardwarekonfiguration und des Systemzustands. Sie ist eine **hierarchische Sammlung von Objekten, die die gesamte Hardware und die auf dem System geladenen Treiber sowie deren Beziehungen untereinander darstellen** .

Mit dem CLI-Tool **`ioreg`** kannst du die IORegistry abrufen und in der Konsole untersuchen (besonders nützlich für iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Du kannst **`IORegistryExplorer`** aus den **Xcode Additional Tools** unter [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) herunterladen und die **macOS-IORegistry** über eine **grafische** Oberfläche untersuchen.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

In IORegistryExplorer dienen „Ebenen“ dazu, die Beziehungen zwischen verschiedenen Objekten in der IORegistry zu ordnen und darzustellen. Jede Ebene stellt eine bestimmte Art von Beziehung oder eine bestimmte Ansicht der Hardware- und Treiberkonfiguration des Systems dar. Hier sind einige der gängigen Ebenen, denen Sie in IORegistryExplorer begegnen können:

1. **IOService-Ebene**: Dies ist die allgemeinste Ebene. Sie zeigt die Dienstobjekte an, die Treiber und Nubs (Kommunikationskanäle zwischen Treibern) darstellen. Sie zeigt die Provider-Client-Beziehungen zwischen diesen Objekten.
2. **IODeviceTree-Ebene**: Diese Ebene stellt die physischen Verbindungen zwischen Geräten dar, so wie sie an das System angeschlossen sind. Sie wird häufig verwendet, um die Hierarchie der über Busse wie USB oder PCI verbundenen Geräte zu visualisieren.
3. **IOPower-Ebene**: Zeigt Objekte und ihre Beziehungen im Hinblick auf die Energieverwaltung an. Sie kann zeigen, welche Objekte den Energiezustand anderer beeinflussen, was bei der Fehlersuche im Zusammenhang mit der Energieversorgung nützlich ist.
4. **IOUSB-Ebene**: Diese Ebene konzentriert sich speziell auf USB-Geräte und ihre Beziehungen und zeigt die Hierarchie der USB-Hubs und angeschlossenen Geräte.
5. **IOAudio-Ebene**: Diese Ebene dient der Darstellung von Audiogeräten und ihren Beziehungen innerhalb des Systems.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Beispiel für Treiber-Kommunikationscode

Der folgende Code stellt eine Verbindung zum IOKit-Dienst `YourServiceNameHere` her und ruft Selektor 0 auf:

- Zunächst ruft er **`IOServiceMatching`** und **`IOServiceGetMatchingServices`** auf, um den Dienst abzurufen.
- Anschließend stellt er durch den Aufruf von **`IOServiceOpen`** eine Verbindung her.
- Schließlich ruft er mit **`IOConnectCallScalarMethod`** eine Funktion auf und gibt dabei den Selektor 0 an (der Selektor ist die Nummer, die der aufzurufenden Funktion zugewiesen ist).

<details>
<summary>Beispiel für einen Aufruf eines Treiber-Selektors aus dem User-Space</summary>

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

Es gibt **weitere** Funktionen, mit denen sich IOKit-Funktionen aufrufen lassen, neben **`IOConnectCallScalarMethod`** , zum Beispiel **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Den Einstiegspunkt eines Treibers rückentwickeln

Sie könnten diese beispielsweise aus einem [**Firmware-Image (ipsw)**](macos-kernel-extensions.md#download) beziehen. Laden Sie es anschließend in Ihren bevorzugten Decompiler.

Sie könnten mit dem Dekompilieren der Funktion **`externalMethod`** beginnen, da dies die Treiberfunktion ist, die den Aufruf empfängt und die richtige Funktion aufruft:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Dieser schreckliche demanglete Aufruf bedeutet:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Beachten Sie, dass in der vorherigen Definition der Parameter **`self`** fehlt. Die korrekte Definition wäre:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Tatsächlich können Sie die echte Definition hier finden: [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Mit diesen Informationen können Sie über Strg+Rechtsklick -> `Edit function signature` die bekannten Typen festlegen:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Der neu dekompilierte Code sieht dann so aus:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Für den nächsten Schritt muss die Struktur **`IOExternalMethodDispatch2022`** definiert sein. Sie ist als Open-Source-Code unter [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) verfügbar; Sie können sie definieren:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Wenn Sie nun `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` folgen, sehen Sie eine Menge Daten:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Ändere den Datentyp in **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

nach der Änderung:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Da wir jetzt darin ein **Array mit 7 Elementen** haben (siehe den endgültig dekompilierten Code), klicke, um ein Array mit 7 Elementen zu erstellen:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Nachdem das Array erstellt wurde, siehst du alle exportierten Funktionen:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Wenn du dich erinnerst: Um eine **exportierte** Funktion aus dem Userspace **aufzurufen** , müssen wir nicht den Namen der Funktion aufrufen, sondern die **Selektornummer**. Hier siehst du, dass der Selektor **0** der Funktion **`initializeDecoder`** entspricht, der Selektor **1** **`startDecoder`** entspricht und der Selektor **2** **`initializeEncoder`** entspricht …

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Aktuelle IOKit-Angriffsfläche (2023–2025)

- **Tastatureingaben über IOHIDFamily abfangen** – CVE-2024-27799 (14.5) zeigte, dass ein freizügig konfigurierter `IOHIDSystem`-Client selbst bei aktivierter sicherer Eingabe HID-Ereignisse abgreifen konnte. Stelle sicher, dass `externalMethod`-Handler Berechtigungen erzwingen und sich nicht nur auf den User-Client-Typ verlassen.<sup>[[2]](#references)</sup>
- **Speicherbeschädigung in IOGPUFamily** – CVE-2024-44197 und CVE-2025-24257 behoben OOB-Schreibzugriffe, die aus Sandbox-Apps erreichbar waren, wenn diese fehlerhafte Daten variabler Länge an GPU-User-Clients übermittelten. Häufig liegt der Fehler in unzureichenden Bereichsprüfungen für Argumente von `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Ältere Methoden zur Tastaturüberwachung** – CVE-2023-42891 (14.2) bestätigte, dass HID-User-Clients weiterhin einen Vektor zum Entkommen aus der Sandbox darstellen. Führe Fuzzing für alle Treiber durch, die Tastatur- oder Ereigniswarteschlangen bereitstellen.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Tipps für schnelles Triage und Fuzzing

- Enumeriere alle externen Methoden eines User-Clients aus dem Userspace, um einen Fuzzer damit zu initialisieren:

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

- Achte beim Reverse Engineering auf die Anzahl der `IOExternalMethodDispatch2022`-Einträge. Ein häufiges Fehlermuster in aktuellen CVEs ist die Inkonsistenz zwischen `structureInputSize`/`structureOutputSize` und der tatsächlichen `copyin`-Länge, die zu einem Heap-OOB bei `IOConnectCallStructMethod` führt.
- Ob ein Ziel aus der Sandbox erreichbar ist, hängt weiterhin von Berechtigungen ab. Prüfe, ob der Client von einer Drittanbieter-App aus verwendet werden darf, bevor du Zeit in ein Ziel investierst:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Bei Fehlern in GPU/iomfb reicht es oft aus, über `IOConnectCallMethod` übergroße Arrays zu übergeben, um fehlerhafte Bereichsprüfungen auszulösen. Minimales Harness (Selektor X), um eine Größenverwechslung auszulösen:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Treiber im Userspace

### <span class="translation-source-anchor" id="driverkit-basics"></span>Grundlagen von DriverKit

**DriverKit** ist Apples Ersatz für Kernel-Erweiterungen (Kexts) im Userspace und wurde mit macOS 10.15 eingeführt. DriverKit-Binärdateien (`.dext`-Bundles) laufen als Prozesse im Userspace, kommunizieren jedoch über eine privilegierte IOKit-Schnittstelle direkt mit dem Kernel.<sup>[[4]](#references)</sup>

DriverKit-Erweiterungen verwalten folgende Hardware:
- **USB** -Controller und -Geräte
- **Thunderbolt** - / PCIe-Geräte
- **HID** (Tastaturen, Mäuse, Gamecontroller)
- **Audio** -Hardware
- **Netzwerkschnittstellen**
- **Serielle** und **Blockspeicher** -Geräte

Im Gegensatz zu Kexts (für die ein Start mit deaktiviertem SIP oder eine Beglaubigung erforderlich war) werden DriverKit-Erweiterungen über `SystemExtensions.framework` installiert und erfordern lediglich eine **einmalige Benutzerfreigabe**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Erkennung und Aufzählung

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
> DriverKit-Binärdateien verfügen über einen **direkten Kommunikationskanal zum Kernel**. Das Senden fehlerhafter Nachrichten über diesen Kanal kann Kernel-Schwachstellen auslösen. Jeder Treiber registriert bestimmte User-Client-Klassen, und fehlerhafte Aufrufe von `IOConnectCallMethod` können zu einer Beschädigung des Kernel-Speichers führen.

**Angriffsfläche:**
1. **Fuzzing von Kernel-IOKit-Nachrichten** — Jeder DriverKit-User-Client stellt Selektoren bereit, die aus dem Userspace aufgerufen werden können. Fehlerhafte Argumente lösen Kernel-Fehler aus.
2. **USB-Geräte-Spoofing** — Eine kompromittierte USB-DriverKit-Binärdatei kann ein bösartiges USB-Geräteprofil präsentieren (z. B. eine Tastatur zur HID-Injektion emulieren).
3. **DMA-Angriffe** — PCIe-/Thunderbolt-DriverKit-Erweiterungen können potenziell per DMA auf den physischen Speicher zugreifen.
4. **Persistenz** — Nach der Installation als Systemerweiterung bleiben DriverKit-Binärdateien über Neustarts und App-Updates hinweg bestehen.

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
| CVE-2022-26766 | Schwachstelle im DriverKit-USB-Stack — Kernel-Codeausführung |
| CVE-2021-30838 | Typverwechslung bei IOKit-User-Clients in Grafiktreibern |
| CVE-2024-44197 | IOGPUFamily-OOB-Schreibzugriff durch fehlerhafte DriverKit-Argumente |

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Sicherheitsupdates von Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Zusammenfassung zu IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Sicherheitsupdates von Apple – macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer – DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Systemerweiterungen](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
