# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

Die I/O Kit is ’n oopbron-, objekgeoriënteerde **toestelbestuurderraamwerk** in die XNU-kern, wat **dinamies gelaaide toestelbestuurders** hanteer. Dit laat toe dat modulêre kode intyds by die kern gevoeg word en ondersteun uiteenlopende hardeware.

IOKit-bestuurders sal basies **funksies uit die kern uitvoer**. Die parameter-**tipes** vir hierdie funksies is **vooraf gedefinieer** en word geverifieer. Verder is IOKit, soortgelyk aan XPC, net nog ’n laag **bo-op Mach-boodskappe**.

**IOKit XNU-kernkode** is deur Apple as oopbron beskikbaar gestel by [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Verder is die IOKit-komponente in gebruikersruimte ook as oopbron beskikbaar [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Geen **IOKit-bestuurders** is egter as oopbron beskikbaar nie. Van tyd tot tyd kan ’n vrystelling van ’n bestuurder nietemin simbole insluit wat dit makliker maak om die bestuurder te ontfout. Kyk hier hoe om [**die bestuurderuitbreidings uit die fermware te kry**](macos-kernel-extensions.md#download).

Dit is in **C++** geskryf. Jy kan ontmangelde C++-simbole kry met:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit-**blootgestelde funksies** kan **bykomende sekuriteitskontroles** uitvoer wanneer ’n kliënt ’n funksie probeer aanroep, maar let daarop dat die **toepassings** gewoonlik deur die **sandput** beperk word ten opsigte van die IOKit-funksies waarmee hulle kan kommunikeer.

## <span class="translation-source-anchor" id="drivers"></span>Drywers

In macOS is hulle geleë in:

- **`/System/Library/Extensions`**
  - KEXT-lêers wat in die OS X-bedryfstelsel ingebou is.
- **`/Library/Extensions`**
  - KEXT-lêers wat deur derdeparty-sagteware geïnstalleer is

In iOS is hulle geleë in:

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

Tot en met nommer 9 is die gelyste bestuurders **by adres 0 gelaai**. Dit beteken dat hulle nie werklike bestuurders is nie, maar **deel van die kern is en nie afgelaai kan word nie**.

Om spesifieke uitbreidings te vind, kan jy gebruik:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Doen die volgende om kernuitbreidings te laai en af te laai:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

Die **IORegistry** is ’n belangrike deel van die IOKit-raamwerk in macOS en iOS. Dit dien as ’n databasis wat die stelsel se hardewarekonfigurasie en -toestand voorstel. Dit is ’n **hiërargiese versameling voorwerpe wat al die hardeware en bestuurders** wat op die stelsel gelaai is, asook hul onderlinge verhoudings, voorstel.

Jy kan die IORegistry met die opdragreëlprogram **`ioreg`** kry om dit vanaf die konsole te ondersoek (veral nuttig vir iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Jy kan **`IORegistryExplorer`** aflaai vanaf **Xcode Additional Tools** by [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) en die **macOS IORegistry** deur middel van ’n **grafiese** koppelvlak ondersoek.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

In IORegistryExplorer word “vlakke” gebruik om die verhoudings tussen verskillende voorwerpe in die IORegistry te organiseer en weer te gee. Elke vlak verteenwoordig ’n spesifieke soort verhouding of ’n bepaalde aansig van die stelsel se hardeware- en bestuurderkonfigurasie. Hier is ’n paar van die algemene vlakke wat jy moontlik in IORegistryExplorer sal teëkom:

1. **IOService-vlak**: Dit is die mees algemene vlak en vertoon diensobjekte wat drywers en nubs (kommunikasiekanale tussen drywers) verteenwoordig. Dit wys die verskaffer-kliënt-verhoudings tussen hierdie objekte.
2. **IODeviceTree-vlak**: Hierdie vlak verteenwoordig die fisiese verbindings tussen toestelle soos hulle aan die stelsel gekoppel word. Dit word dikwels gebruik om die hiërargie van toestelle wat via busse soos USB of PCI gekoppel is, te visualiseer.
3. **IOPower-vlak**: Vertoon objekte en hul verhoudings in terme van kragbestuur. Dit kan wys watter objekte die kragtoestand van ander beïnvloed, wat nuttig is om kragverwante probleme te ontfout.
4. **IOUSB-vlak**: Gefokus spesifiek op USB-toestelle en hul verhoudings, en wys die hiërargie van USB-hubs en gekoppelde toestelle.
5. **IOAudio-vlak**: Hierdie vlak word gebruik om oudiotoestelle en hul verhoudings binne die stelsel voor te stel.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Voorbeeld van drywerkommunikasiekode

Die volgende kode koppel aan die IOKit-diens `YourServiceNameHere` en roep selektor 0 aan:

- Dit roep eers **`IOServiceMatching`** en **`IOServiceGetMatchingServices`** aan om die diens te verkry.
- Daarna bewerkstellig dit ’n verbinding deur **`IOServiceOpen`** aan te roep.
- Uiteindelik roep dit ’n funksie aan met **`IOConnectCallScalarMethod`** om selektor 0 aan te dui (die selektor is die nommer wat aan die funksie wat jy wil aanroep, toegeken is).

<details>
<summary>Voorbeeld van ’n gebruikersruimte-aanroep na ’n drywerselektor</summary>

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

Daar is **ander** funksies wat gebruik kan word om IOKit-funksies aan te roep, behalwe **`IOConnectCallScalarMethod`** , soos **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Om die drywer se toegangspunt omgekeerd te ontleed

Jy kan dit byvoorbeeld uit ’n [**firmwarebeeld (ipsw)**](macos-kernel-extensions.md#download) verkry. Laai dit dan in jou voorkeur-dekompileerder.

Jy kan begin deur die **`externalMethod`** -funksie te dekompileer, aangesien dit die drywerfunksie is wat die aanroep ontvang en die korrekte funksie aanroep:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Daardie verskriklike ontwarde aanroep beteken:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Let daarop dat die **`self`** -parameter in die vorige definisie ontbreek; die korrekte definisie sou wees:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Eintlik kan jy die werklike definisie hier vind: [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Met hierdie inligting kan jy Ctrl+Right → `Edit function signature` herskryf en die bekende tipes instel:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Die nuut gedekompreleerde kode sal soos volg lyk:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Vir die volgende stap moet ons die **`IOExternalMethodDispatch2022`** -struktuur gedefinieer hê. Dit is oopbron in [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176); jy kan dit definieer:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

As jy nou die `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` volg, kan jy heelwat data sien:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Verander die Data Type na **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

ná die verandering:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

En aangesien ons nou daarin is, het ons ’n **skikking van 7 elemente** (kyk na die finale gedekompileerde kode); klik om ’n skikking van 7 elemente te skep:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Nadat die skikking geskep is, kan jy al die uitgevoerde funksies sien:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> As jy onthou, hoef ons nie die naam van die funksie aan te roep om ’n **uitgevoerde** funksie vanuit gebruikersruimte **aan te roep** nie, maar wel die **selektornommer**. Hier kan jy sien dat selektor **0** die funksie **`initializeDecoder`** is, selektor **1** **`startDecoder`** is, selektor **2** **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Onlangse IOKit-aanvalsoppervlak (2023–2025)

- **Sleutelregistrasie via IOHIDFamily** – CVE-2024-27799 (14.5) het getoon dat ’n permissiewe `IOHIDSystem`-kliënt HID-gebeurtenisse kon onderskep, selfs met veilige invoer; maak seker dat `externalMethod`-hanteerders regte afdwing, eerder as om net op die gebruikerkliënttipe staat te maak.<sup>[[2]](#references)</sup>
- **Geheuekorrupsie in IOGPUFamily** – CVE-2024-44197 en CVE-2025-24257 het OOB-skryfbewerkings reggestel wat vanaf sandbox-toepassings bereikbaar was wanneer hulle verkeerd geformateerde data van veranderlike lengte aan GPU-gebruikerkliënte stuur; ’n algemene fout is onvoldoende grensbeheer rondom `IOConnectCallStructMethod`-argumente.<sup>[[1]](#references)</sup>
- **Monitering van sleutelregistrasie in ouer weergawes** – CVE-2023-42891 (14.2) het bevestig dat HID-gebruikerkliënte steeds ’n manier is om uit ’n sandbox te ontsnap; fuzz enige drywer wat sleutelbord-/gebeurtenisrye beskikbaar stel.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Vinnige wenke vir triage en fuzzing

- Lys al die eksterne metodes vir ’n gebruikerkliënt vanuit gebruikersruimte om ’n fuzzer op te stel:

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

- Let tydens omgekeerde ingenieurswese op die `IOExternalMethodDispatch2022`-tellings. ’n Algemene foutpatroon in onlangse CVE’s is dat `structureInputSize`/`structureOutputSize` nie ooreenstem met die werklike `copyin`-lengte nie, wat lei tot heap-OOB in `IOConnectCallStructMethod`.
- Of iets vanuit ’n sandbox bereikbaar is, hang steeds van regte af. Voordat jy tyd aan ’n teiken bestee, kyk of die kliënt vanuit ’n derdeparty-toepassing toegelaat word:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Vir GPU-/iomfb-foute is dit dikwels genoeg om oorgroot skikkings deur `IOConnectCallMethod` te stuur om foutiewe grensbeheer te veroorsaak. Minimale toetsprogram (selektor X) om grootteverwarring te veroorsaak:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — drywers in gebruikersruimte

### <span class="translation-source-anchor" id="driverkit-basics"></span>Grondbeginsels van DriverKit

**DriverKit** is Apple se plaasvervanger in gebruikersruimte vir kernuitbreidings (kexts), wat in macOS 10.15 bekendgestel is. DriverKit-binêre lêers (`.dext`-bondels) loop as prosesse in gebruikersruimte, maar kommunikeer direk met die kern deur ’n bevoorregte IOKit-koppelvlak.<sup>[[4]](#references)</sup>

DriverKit-uitbreidings bestuur hardeware:
- **USB** -beheerders en -toestelle
- **Thunderbolt** - / PCIe-toestelle
- **HID** (sleutelborde, muise, spelbeheerders)
- **Oudio** -hardeware
- **Netwerk** -koppelvlakke
- **Reeks-** en **blokberging** -toestelle

Anders as kexts (wat ’n selflaai met SIP gedeaktiveer of notariseer vereis het), word DriverKit-uitbreidings via `SystemExtensions.framework` geïnstalleer en vereis dit slegs **eenmalige gebruikergoedkeuring**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Ontdekking en enumerasie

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

### <span class="translation-source-anchor" id="security-implications"></span>Sekuriteitsimplikasies

> [!WARNING]
> DriverKit-binêres het ’n **direkte kommunikasiekanaal met die kern**. Die stuur van verkeerd geformateerde boodskappe deur hierdie kanaal kan kwesbaarhede in die kern aktiveer. Elke drywer registreer spesifieke gebruikerklientklasse, en verkeerd geformateerde `IOConnectCallMethod`-aanroepe kan geheuekorrupsie in die kern veroorsaak.

**Aanvaloppervlak:**
1. **Fuzz-toetsing van IOKit-kernboodskappe** — Elke DriverKit-gebruikersklient stel selektors beskikbaar wat vanuit gebruikersruimte aangeroep kan word. Verkeerd geformateerde argumente aktiveer kernfoute.
2. **USB-toestelvervalsing** — ’n Gekompromitteerde USB DriverKit-binêre kan ’n kwaadwillige USB-toestelprofiel voorhou (bv. ’n sleutelbord naboots vir HID-inspuiting).
3. **DMA-aanvalle** — PCIe-/Thunderbolt-DriverKit-uitbreidings kan moontlik via DMA toegang tot fisiese geheue kry.
4. **Volharding** — Sodra dit as ’n stelseluitbreiding geïnstalleer is, bly DriverKit-binêres behoue ná herbegins en programopdaterings.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzz-toetsing van DriverKit IOKit-gebruikerskliente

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

### DriverKit-CVE’s

| CVE | Beskrywing |
|---|---|
| CVE-2022-26766 | Kwesbaarheid in DriverKit se USB-stapel — kode-uitvoering in die kern |
| CVE-2021-30838 | IOKit-gebruikersklienttipeverwarring in grafiese drywers |
| CVE-2024-44197 | IOGPUFamily-buitegrensskrywing via verkeerd geformateerde DriverKit-argumente |

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Apple-sekuriteitsopdaterings – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Opsomming van IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple-sekuriteitsopdaterings - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple-ontwikkelaar — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple-ontwikkelaar — Stelseluitbreidings](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
