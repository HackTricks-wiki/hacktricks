# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

I/O Kit je okvir otvorenog koda, orijentisan na objekte, za **upravljačke programe uređaja** u XNU kernelu, koji obrađuje **dinamički učitane upravljačke programe uređaja**. Omogućava dodavanje modularnog koda kernelu u hodu, čime se podržava raznovrstan hardver.

IOKit drajveri će u osnovi **izvoziti funkcije iz kernela**. **Tipovi** parametara ovih funkcija su **unapred definisani** i proveravaju se. Štaviše, slično kao XPC, IOKit je samo još jedan sloj **povrh Mach poruka**.

**IOKit kod XNU kernela** Apple je objavio kao otvoreni kod na [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Štaviše, IOKit komponente u korisničkom prostoru takođe su objavljene kao otvoreni kod [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Međutim, **nijedan IOKit upravljački program** nije objavljen kao otvoreni kod. Ipak, s vremena na vreme uz izdanje upravljačkog programa mogu se dobiti simboli koji olakšavaju njegovo otklanjanje grešaka. Ovde pogledajte kako da [**preuzmete ekstenzije upravljačkih programa iz firmvera**](macos-kernel-extensions.md#download).

Napisan je u jeziku **C++**. Demanglovane C++ simbole možete dobiti pomoću:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit **izložene funkcije** mogu da obavljaju **dodatne bezbednosne provere** kada klijent pokuša da pozove funkciju, ali imajte na umu da su aplikacije obično **ograničene** **sandboxom** u pogledu IOKit funkcija s kojima mogu da komuniciraju.

## <span class="translation-source-anchor" id="drivers"></span>Upravljački programi

U macOS-u se nalaze na:

- **`/System/Library/Extensions`**
  - KEXT датотеке уграђене у оперативни систем OS X.
- **`/Library/Extensions`**
  - KEXT датотеке које инсталира софтвер независних произвођача

U iOS-u se nalaze na:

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

Do broja 9, navedeni upravljački programi su **učitani na adresu 0**. To znači da oni nisu pravi upravljački programi, već su **deo kernela i ne mogu se ukloniti**.

Da biste pronašli određene ekstenzije, možete da koristite:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Za učitavanje i uklanjanje ekstenzija kernela uradite sledeće:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** je ključni deo okvira IOKit u macOS-u i iOS-u, koji služi kao baza podataka za prikaz hardverske konfiguracije i stanja sistema. To je **hijerarhijska kolekcija objekata koji predstavljaju sav hardver i upravljačke programe** učitane u sistem, kao i njihove međusobne odnose.

IORegistry možete da preuzmete pomoću CLI alata **`ioreg`** i pregledate ga iz konzole (što je naročito korisno za iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Možete da preuzmete **`IORegistryExplorer`** iz **Xcode Additional Tools** sa [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) i pregledate **macOS IORegistry** kroz **grafički** interfejs.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

U IORegistryExplorer-u se „ravni“ koriste za organizovanje i prikaz odnosa između različitih objekata u IORegistry-ju. Svaka ravan predstavlja određenu vrstu odnosa ili poseban prikaz hardverske konfiguracije i konfiguracije upravljačkih programa sistema. Ево неких уобичајених равни на које можете наићи у IORegistryExplorer-у:

1. **Раван IOService**: Ово је најопштија раван, која приказује сервисне објекте који представљају управљачке програме и чворове (комуникационе канале између управљачких програма). Приказује односе добављача и клијената између ових објеката.
2. **Раван IODeviceTree**: Ова раван представља физичке везе између уређаја онако како су повезани са системом. Често се користи за визуелизацију хијерархије уређаја повезаних преко магистрала као што су USB или PCI.
3. **Раван IOPower**: Приказује објекте и њихове односе у погледу управљања напајањем. Може да покаже који објекти утичу на стање напајања других, што је корисно за отклањање проблема у вези са напајањем.
4. **Раван IOUSB**: Посебно се односи на USB уређаје и њихове односе, приказујући хијерархију USB чворишта и повезаних уређаја.
5. **Раван IOAudio**: Ова раван служи за приказивање аудио уређаја и њихових односа у систему.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Пример кода за комуникацију са управљачким програмом

Следећи код се повезује са IOKit услугом `YourServiceNameHere` и позива селектор 0:

- Прво позива **`IOServiceMatching`** и **`IOServiceGetMatchingServices`** да би добио услугу.
- Затим успоставља везу позивом **`IOServiceOpen`**.
- На крају позива функцију помоћу **`IOConnectCallScalarMethod`** , наводећи селектор 0 (селектор је број који је додељен функцији коју желите да позовете).

<details>
<summary>Пример позива селектора управљачког програма из корисничког простора</summary>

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

Постоје и **друге** функције које се могу користити за позивање IOKit функција, поред **`IOConnectCallScalarMethod`** , као што је **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Обрнути инжењеринг улазне тачке управљачког програма

На пример, можете их добити из [**слике фирмвера (ipsw)**](macos-kernel-extensions.md#download). Затим је учитајте у декомпајлер по свом избору.

Можете почети декомпајлирањем функције **`externalMethod`** , јер је то функција управљачког програма која ће примити позив и позвати одговарајућу функцију:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Овај ужасан демангловани позив значи:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Обратите пажњу да у претходној дефиницији недостаје параметар **`self`** ; исправна дефиниција би била:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Заправо, праву дефиницију можете пронаћи у [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

На основу ових информација можете притиснути Ctrl+Right -> `Edit function signature` и подесити познате типове:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Нови декомпајлирани код ће изгледати овако:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

За следећи корак треба да дефинишемо структуру **`IOExternalMethodDispatch2022`** . Отвореног је кода у [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176); можете је дефинисати овако:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Сада, пратећи `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, можете видети много података:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Promenite tip podataka u **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

nakon promene:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

A sada, pošto smo tu, imamo **niz od 7 elemenata** (pogledajte konačni dekompilirani kod). Kliknite da biste napravili niz od 7 elemenata:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Kada napravite niz, videćete sve izvezene funkcije:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ako se sećate, da bismo **pozvali** **izvezenu** funkciju iz korisničkog prostora, ne moramo da pozivamo ime funkcije, već **broj selektora**. Ovde možete videti da je selektor **0** funkcija **`initializeDecoder`**, selektor **1** je **`startDecoder`**, a selektor **2** je **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Nedavne napadne površine u IOKit-u (2023–2025)

- **Hvatanje pritisaka tastera putem IOHIDFamily** – CVE-2024-27799 (14.5) pokazao je da permisivni klijent `IOHIDSystem` može da presreće HID događaje čak i kada je bezbedan unos uključen; postarajte se da obrađivači `externalMethod` proveravaju ovlašćenja, a ne samo tip korisničkog klijenta.<sup>[[2]](#references)</sup>
- **Oštećenje memorije u IOGPUFamily** – CVE-2024-44197 i CVE-2025-24257 ispravili su pisanja van granica (OOB) do kojih su mogle da dovedu izolovane aplikacije prosleđivanjem neispravno oblikovanih podataka promenljive dužine GPU korisničkim klijentima; uobičajeni uzrok greške su loše provere granica argumenata za `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Nasleđeno praćenje pritisaka tastera** – CVE-2023-42891 (14.2) potvrdio je da HID korisnički klijenti i dalje predstavljaju vektor za bekstvo iz izolovanog okruženja; testirajte fuzzerom svaki upravljački program koji izlaže redove događaja tastature.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Brza trijaža i saveti za fuzzing

- Nabrojte sve spoljne metode za korisnički klijent iz korisničkog prostora da biste pripremili početne podatke za fuzzer:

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

- Prilikom reverznog inženjeringa obratite pažnju na broj elemenata u `IOExternalMethodDispatch2022`. Čest obrazac greške u nedavnim CVE-ovima jeste neusaglašenost vrednosti `structureInputSize`/`structureOutputSize` sa stvarnom dužinom `copyin`, što dovodi do pristupa memoriji na hipu van granica u `IOConnectCallStructMethod`.
- Mogućnost pristupa iz izolovanog okruženja i dalje zavisi od ovlašćenja. Pre nego što uložite vreme u cilj, proverite da li klijent može da se koristi iz aplikacije treće strane:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Kod grešaka u GPU/iomfb-u, često je dovoljno proslediti prevelike nizove kroz `IOConnectCallMethod` da bi došlo do neispravne provere granica. Minimalni testni program (selektor X) za izazivanje zabune oko veličine:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — upravljački programi u korisničkom prostoru

### <span class="translation-source-anchor" id="driverkit-basics"></span>Osnove DriverKit-a

**DriverKit** je Apple-ova zamena za ekstenzije jezgra (kexts) koja radi u korisničkom prostoru, uvedena u macOS-u 10.15. Binarne datoteke DriverKit-a (paketi `.dext`) rade kao procesi u korisničkom prostoru, ali komuniciraju direktno sa jezgrom putem privilegovanog IOKit interfejsa.<sup>[[4]](#references)</sup>

Ekstenzije DriverKit-a upravljaju hardverom:
- **USB** kontroleri i uređaji
- **Thunderbolt** / PCIe uređaji
- **HID** uređaji (tastature, miševi, kontroleri za igre)
- **Audio** hardver
- **Mrežni** interfejsi
- **Serijski** i **blokovski uređaji za skladištenje**

Za razliku od kext-ova (koji su zahtevali pokretanje sistema sa isključenim SIP-om ili notarizaciju), DriverKit proširenja se instaliraju pomoću `SystemExtensions.framework` i zahtevaju samo **jednokratno odobrenje korisnika**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Otkrivanje i enumeracija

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

### <span class="translation-source-anchor" id="security-implications"></span>Безбедносне последице

> [!WARNING]
> DriverKit binarni fajlovi imaju **direktan kanal komunikacije sa jezgrom**. Slanje neispravnih poruka kroz ovaj kanal može da aktivira ranjivosti jezgra. Svaki drajver registruje određene klase korisničkog klijenta, a neispravni pozivi `IOConnectCallMethod` mogu da izazovu oštećenje memorije jezgra.

**Površina napada:**
1. **Faziranje IOKit poruka jezgra** — Svaki DriverKit korisnički klijent izlaže selektore koji mogu da se pozivaju iz korisničkog prostora. Neispravni argumenti aktiviraju greške jezgra.
2. **Lažiranje USB uređaja** — Kompromitovani USB DriverKit binarni fajl može da predstavi zlonamerni profil USB uređaja (npr. da emulira tastaturu radi HID injekcije).
3. **DMA napadi** — DriverKit proširenja za PCIe/Thunderbolt mogu imati DMA pristup fizičkoj memoriji.
4. **Postojanost** — Kada se jednom instaliraju kao sistemsko proširenje, DriverKit binarni fajlovi opstaju nakon ponovnog pokretanja sistema i ažuriranja aplikacija.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Faziranje IOKit korisničkih klijenata u DriverKit-u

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE ranjivosti u DriverKit-u

| CVE | Opis |
|---|---|
| CVE-2022-26766 | Ranjivost u USB steku DriverKit-a — izvršavanje koda u jezgru |
| CVE-2021-30838 | Zabuna oko tipa korisničkog klijenta IOKit-a u grafičkim drajverima |
| CVE-2024-44197 | OOB upis u IOGPUFamily preko neispravnih DriverKit argumenata |

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Apple bezbednosna ažuriranja – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – sažetak CVE-2024-27799 za IOHIDFamily](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple bezbednosna ažuriranja - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Sistemska proširenja](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
