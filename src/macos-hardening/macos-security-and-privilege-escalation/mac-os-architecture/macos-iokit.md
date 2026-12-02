# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Osnovne informacije

I/O Kit je okvir otvorenog koda za **drajvere uređaja**, zasnovan na objektno orijentisanom pristupu, u XNU kernelu, koji upravlja **drajverima uređaja koji se dinamički učitavaju**. Omogućava dodavanje modularnog koda u kernel tokom rada i podržava raznovrstan hardver.

IOKit drajveri u suštini **izlažu funkcije iz kernela**. **Tipovi** parametara tih funkcija su **unapred definisani** i proveravaju se. Pored toga, slično XPC-u, IOKit je samo još jedan sloj **povrh Mach poruka**.

**IOKit kod XNU kernela** Apple objavljuje kao otvoreni kod na adresi [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Pored toga, IOKit komponente u korisničkom prostoru takođe su otvorenog koda: [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Međutim, **nijedan IOKit drajver** nije otvorenog koda. Ipak, povremeno se objavi izdanje drajvera sa simbolima koji olakšavaju njegovo otklanjanje grešaka. Pogledajte kako da [**preuzmete ekstenzije drajvera iz firmvera ovde**](macos-kernel-extensions.md#download)**.**

Napisan je u **C++** jeziku. Demanglovane C++ simbole možete dobiti pomoću:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit-ove **izložene funkcije** mogu da sprovode **dodatne bezbednosne provere** kada klijent pokuša da pozove funkciju, ali imajte na umu da su aplikacije obično **ograničene** **sandbox-om** u pogledu toga sa kojim IOKit funkcijama mogu da stupaju u interakciju.

## <span class="translation-source-anchor" id="drivers"></span>Drajveri

U macOS-u se nalaze na sledećim lokacijama:

- **`/System/Library/Extensions`**
  - KEXT datoteke ugrađene u operativni sistem OS X.
- **`/Library/Extensions`**
  - KEXT datoteke koje instalira softver trećih strana

U iOS-u se nalaze na sledećoj lokaciji:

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

Do broja 9 navedeni drajveri su **učitani na adresi 0**. To znači da nisu pravi drajveri, već su **deo kernela i ne mogu se ukloniti iz memorije**.

Da biste pronašli određene ekstenzije, možete koristiti:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Za učitavanje i uklanjanje kernel ekstenzija uradite sledeće:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** je ključni deo IOKit frameworka u macOS-u i iOS-u koji služi kao baza podataka za prikaz konfiguracije i stanja hardvera sistema. To je **hijerarhijska kolekcija objekata koji predstavljaju sav hardver i drajvere** učitane u sistem, kao i njihove međusobne odnose.

IORegistry možete pregledati iz konzole pomoću CLI alata **`ioreg`** (što je posebno korisno za iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

**`IORegistryExplorer`** možete preuzeti iz paketa **Xcode Additional Tools** sa adrese [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) i pregledati **macOS IORegistry** kroz **grafički** interfejs.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

U IORegistryExplorer-u, „ravni” se koriste za organizovanje i prikazivanje odnosa između različitih objekata u IORegistry-ju. Svaka ravan predstavlja određenu vrstu odnosa ili poseban pogled na hardver sistema i konfiguraciju drajvera. Evo nekih uobičajenih ravni na koje možete naići u IORegistryExplorer-u:

1. **IOService ravan**: Ovo je najopštija ravan, koja prikazuje servisne objekte koji predstavljaju drajvere i nubove (komunikacione kanale između drajvera). Prikazuje odnose pružalac–klijent između tih objekata.
2. **IODeviceTree ravan**: Ova ravan predstavlja fizičke veze između uređaja priključenih na sistem. Često se koristi za prikaz hijerarhije uređaja povezanih preko magistrala kao što su USB ili PCI.
3. **IOPower ravan**: Prikazuje objekte i njihove odnose u pogledu upravljanja napajanjem. Može da pokaže koji objekti utiču na stanje napajanja drugih objekata, što je korisno za otklanjanje problema povezanih sa napajanjem.
4. **IOUSB ravan**: Posebno je usredsređena na USB uređaje i njihove odnose, prikazujući hijerarhiju USB čvorišta i povezanih uređaja.
5. **IOAudio ravan**: Ova ravan služi za predstavljanje audio-uređaja i njihovih odnosa unutar sistema.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Primer koda za komunikaciju sa drajverom

Sledeći kod se povezuje sa IOKit servisom `YourServiceNameHere` i poziva selektor 0:

- Najpre poziva **`IOServiceMatching`** i **`IOServiceGetMatchingServices`** da bi dobio servis.
- Zatim uspostavlja vezu pozivanjem **`IOServiceOpen`**.
- Na kraju poziva funkciju pomoću **`IOConnectCallScalarMethod`**, uz navođenje selektora 0 (selektor je broj dodeljen funkciji koju želite da pozovete).

<details>
<summary>Primer pozivanja selektora drajvera iz korisničkog prostora</summary>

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

Postoje **druge** funkcije koje se, pored **`IOConnectCallScalarMethod`**, mogu koristiti za pozivanje IOKit funkcija, kao što su **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Analiza ulazne tačke drajvera

Možete ih dobiti, na primer, iz [**slike firmvera (ipsw)**](macos-kernel-extensions.md#download). Zatim je učitajte u svoj omiljeni dekompajler.

Možete početi dekompajliranjem funkcije **`externalMethod`**, jer je to funkcija drajvera koja prima poziv i poziva odgovarajuću funkciju:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Taj grozan poziv, nakon demanglovanja, znači:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Imajte na umu da u prethodnoj definiciji nedostaje parametar **`self`**, a ispravna definicija bi bila:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Zapravo, pravu definiciju možete pronaći na [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Pomoću ovih informacija možete ponovo napisati Ctrl+Right -> `Edit function signature` i postaviti poznate tipove:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Novi dekompajlirani kod izgledaće ovako:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Za sledeći korak potrebno je da definišemo strukturu **`IOExternalMethodDispatch2022`**. Njen izvorni kod je javno dostupan na [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176), pa je možete definisati:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Sada, ako pratite `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, videćete mnogo podataka:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Promenite tip podataka na **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

nakon promene:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

A pošto sada znamo da se tu nalazi **niz od 7 elemenata** (pogledajte konačni dekompajlirani kod), kliknite da napravite niz od 7 elemenata:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Kada napravite niz, možete videti sve izvezene funkcije:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ako se sećate, da bismo **pozvali** **izvezenu** funkciju iz korisničkog prostora, ne treba nam ime funkcije, već **broj selektora**. Ovde možete videti da selektoru **0** odgovara funkcija **`initializeDecoder`**, selektoru **1** funkcija **`startDecoder`**, a selektoru **2** funkcija **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Novije napadne površine u IOKit-u (2023–2025)

- **Beleženje pritisaka tastera preko IOHIDFamily** – CVE-2024-27799 (14.5) pokazao je da je klijent `IOHIDSystem` sa previše širokim dozvolama mogao da preuzima HID događaje čak i kada je bezbedan unos bio uključen; postarajte se da obrađivači `externalMethod` proveravaju ovlašćenja, umesto da se oslanjaju samo na tip korisničkog klijenta.<sup>[[2]](#references)</sup>
- **Oštećenje memorije u IOGPUFamily** – CVE-2024-44197 i CVE-2025-24257 ispravili su upise van granica bafera do kojih su aplikacije u sandbox-u mogle da dođu prosleđivanjem neispravnih podataka promenljive dužine GPU korisničkim klijentima; uobičajeni uzrok je nedovoljna provera granica argumenata za `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Ranije poznato praćenje pritisaka tastera** – CVE-2023-42891 (14.2) potvrdio je da HID korisnički klijenti i dalje omogućavaju izlazak iz sandbox-a; testirajte fuzzingom svaki drajver koji izlaže redove događaja tastature.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Saveti za brzu trijažu i fuzzing

- Iz korisničkog prostora popišite sve spoljne metode korisničkog klijenta da biste pripremili ulazne podatke za fuzzer:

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

- Pri analizi unazad, obratite pažnju na brojače u `IOExternalMethodDispatch2022`. Čest obrazac greške u novijim CVE-ovima jeste neslaganje između `structureInputSize`/`structureOutputSize` i stvarne dužine za `copyin`, što dovodi do prekoračenja granica heap memorije u `IOConnectCallStructMethod`.
- Dostupnost iz sandbox-a i dalje zavisi od entitlements. Pre nego što potrošite vreme na cilj, proverite da li je klijentu dozvoljen pristup iz aplikacije treće strane:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Za bagove u GPU/iomfb-u, prosleđivanje prevelikih nizova kroz `IOConnectCallMethod` često je dovoljno da izazove pogrešnu proveru granica. Minimalni testni program (selektor X) za izazivanje zabune oko veličine:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Drajveri u korisničkom prostoru

### <span class="translation-source-anchor" id="driverkit-basics"></span>Osnove DriverKit-a

**DriverKit** je Apple-ova zamena za kernel ekstenzije (kexts) koja radi u korisničkom prostoru, uvedena u macOS 10.15. DriverKit binarne datoteke (`.dext` paketi) rade kao procesi u korisničkom prostoru, ali direktno komuniciraju sa kernelom preko privilegovanog IOKit interfejsa.<sup>[[4]](#references)</sup>

DriverKit ekstenzije upravljaju hardverom:
- **USB** kontrolerima i uređajima
- **Thunderbolt** / PCIe uređajima
- **HID** uređajima (tastaturama, miševima, kontrolerima za igre)
- **Audio** hardverom
- **Networking** interfejsima
- **Serial** uređajima i uređajima za **Block Storage**

Za razliku od kexts ekstenzija (koje su zahtevale pokretanje sistema sa onemogućenim SIP-om ili notarizaciju), DriverKit ekstenzije se instaliraju preko `SystemExtensions.framework` i zahtevaju samo **jednokratno odobrenje korisnika**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Otkrivanje i popisivanje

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

### <span class="translation-source-anchor" id="security-implications"></span>Bezbednosne implikacije

> [!WARNING]
> DriverKit binarne datoteke imaju **direktan komunikacioni kanal sa jezgrom**. Slanje neispravnih poruka kroz ovaj kanal može da aktivira ranjivosti jezgra. Svaki drajver registruje određene klase korisničkih klijenata, a neispravni pozivi `IOConnectCallMethod` mogu da izazovu oštećenje memorije jezgra.

**Površina napada:**
1. **Fuzzing IOKit poruka upućenih jezgru** — Svaki DriverKit korisnički klijent izlaže selektore koji se mogu pozivati iz korisničkog prostora. Neispravni argumenti aktiviraju greške u jezgru.
2. **Lažno predstavljanje USB uređaja** — Kompromitovana USB DriverKit binarna datoteka može da predstavi zlonamerni profil USB uređaja (npr. da emulira tastaturu radi HID injekcije).
3. **DMA napadi** — PCIe/Thunderbolt DriverKit ekstenzije potencijalno imaju DMA pristup fizičkoj memoriji.
4. **Postojanost** — Kada se instaliraju kao sistemske ekstenzije, DriverKit binarne datoteke ostaju prisutne nakon ponovnog pokretanja sistema i ažuriranja aplikacija.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing DriverKit IOKit korisničkih klijenata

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>DriverKit CVE ranjivosti

| CVE | Opis |
|---|---|
| CVE-2022-26766 | Ranjivost u DriverKit USB steku — izvršavanje koda u kernelu |
| CVE-2021-30838 | Zabuna oko tipa IOKit korisničkog klijenta u grafičkim drajverima |
| CVE-2024-44197 | Upis van granica u IOGPUFamily pomoću neispravnih DriverKit argumenata |

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Apple bezbednosna ažuriranja – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – sažetak za IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple bezbednosna ažuriranja - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — sistemske ekstenzije](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
