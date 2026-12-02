# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

I/O Kit ni **mfumo wa viendeshi vya vifaa** ulio wazi, unaolenga vitu, ndani ya kernel ya XNU, unaoshughulikia **viendeshi vya vifaa vinavyopakiwa kwa nguvu**. Huruhusu msimbo wa moduli kuongezwa kwenye kernel wakati wowote, na hivyo kusaidia aina mbalimbali za vifaa.

Viendeshi vya IOKit kimsingi **husafirisha vitendaji kutoka kwenye kernel**. **Aina** za vigezo vya vitendaji hivi **zimefafanuliwa mapema** na huthibitishwa. Zaidi ya hayo, kama ilivyo kwa XPC, IOKit ni safu nyingine tu **juu ya ujumbe wa Mach**.

**Msimbo wa kernel ya XNU wa IOKit** umewekwa wazi na Apple kwenye [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Zaidi ya hayo, vipengele vya IOKit vya nafasi ya mtumiaji pia vimewekwa wazi kwenye [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Hata hivyo, **hakuna viendeshi vya IOKit** vilivyo wazi. Hata hivyo, mara kwa mara toleo la kiendeshi linaweza kujumuisha alama zinazorahisisha kukitatua. Angalia jinsi ya [**kupata viendelezi vya kiendeshi kutoka kwenye firmware hapa**](macos-kernel-extensions.md#download)**.**

Imeandikwa kwa **C++**. Unaweza kupata alama za C++ zilizofafanuliwa kwa kuondoa uharibifu wa majina kwa kutumia:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> **Functions zilizo wazi za IOKit** zinaweza kufanya **ukaguzi wa ziada wa usalama** mteja anapojaribu kuita function, lakini kumbuka kwamba kwa kawaida programu **huzuiwa** na **sandbox** kuingiliana na functions zipi za IOKit.

## <span class="translation-source-anchor" id="drivers"></span>Viendeshi

Katika macOS vinapatikana kwenye:

- **`/System/Library/Extensions`**
  - Faili za KEXT zilizojumuishwa kwenye mfumo endeshi wa OS X.
- **`/Library/Extensions`**
  - Faili za KEXT zilizosakinishwa na programu za wahusika wengine

Katika iOS vinapatikana kwenye:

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

Hadi nambari 9, viendeshi vilivyoorodheshwa **hupakiwa kwenye anwani 0**. Hii inamaanisha kwamba si viendeshi halisi bali ni **sehemu ya kernel na haviwezi kupakuliwa**.

Ili kupata viendelezi mahususi, unaweza kutumia:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Ili kupakia na kupakua viendelezi vya kernel, fanya:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** ni sehemu muhimu ya mfumo wa IOKit katika macOS na iOS, inayotumika kama hifadhidata ya kuwakilisha usanidi na hali ya maunzi ya mfumo. Ni **mkusanyiko wa vitu wenye muundo wa ngazi unaowakilisha maunzi na viendeshi vyote** vilivyopakiwa kwenye mfumo, pamoja na uhusiano wao.

Unaweza kupata IORegistry kwa kutumia CLI **`ioreg`** ili kuikagua kutoka kwenye koni (ni muhimu sana kwa iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Unaweza kupakua **`IORegistryExplorer`** kutoka **Xcode Additional Tools** katika [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) na kukagua **macOS IORegistry** kupitia kiolesura cha **kielelezo**.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

Katika IORegistryExplorer, “tabaka” hutumiwa kupanga na kuonyesha uhusiano kati ya vitu tofauti katika IORegistry. Kila tabaka huwakilisha aina mahususi ya uhusiano au mwonekano fulani wa usanidi wa maunzi na viendeshi vya mfumo. Hapa kuna baadhi ya tabaka za kawaida unazoweza kukutana nazo katika IORegistryExplorer:

1. **IOService Plane**: Hili ndilo tabaka la jumla zaidi, linaloonyesha vitu vya huduma vinavyowakilisha viendeshi na nubs (njia za mawasiliano kati ya viendeshi). Linaonyesha uhusiano wa mtoa huduma na mteja kati ya vitu hivi.
2. **IODeviceTree Plane**: Tabaka hili huwakilisha miunganisho ya kimwili kati ya vifaa vinapounganishwa kwenye mfumo. Mara nyingi hutumiwa kuonyesha kwa taswira mpangilio wa vifaa vilivyounganishwa kupitia mabasi kama USB au PCI.
3. **IOPower Plane**: Huonyesha vitu na uhusiano wake kuhusiana na usimamizi wa nishati. Linaweza kuonyesha ni vitu gani vinavyoathiri hali ya nishati ya vingine, jambo linalofaa kwa utatuzi wa matatizo yanayohusiana na nishati.
4. **IOUSB Plane**: Hujikita mahsusi kwenye vifaa vya USB na uhusiano wake, na huonyesha mpangilio wa vitovu vya USB na vifaa vilivyounganishwa.
5. **IOAudio Plane**: Tabaka hili hutumika kuwakilisha vifaa vya sauti na uhusiano wake ndani ya mfumo.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Mfano wa Msimbo wa Mawasiliano na Kiendeshi

Msimbo ufuatao huunganisha na huduma ya IOKit `YourServiceNameHere` na kuita selector 0:

- Kwanza huitaa **`IOServiceMatching`** na **`IOServiceGetMatchingServices`** ili kupata huduma.
- Kisha huanzisha muunganisho kwa kuita **`IOServiceOpen`**.
- Mwishowe huitaa chaguo la kukokotoa kwa kutumia **`IOConnectCallScalarMethod`**, ikibainisha selector 0 (selector ni nambari iliyokabidhiwa kwa chaguo la kukokotoa unalotaka kuita).

<details>
<summary>Mfano wa mwito wa nafasi ya mtumiaji kwa selector ya kiendeshi</summary>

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

Kuna functions **nyingine** zinazoweza kutumika kuita functions za IOKit mbali na **`IOConnectCallScalarMethod`**, kama vile **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Kuchanganua entrypoint ya driver

Unaweza kupata hizi, kwa mfano, kutoka kwenye [**picha ya firmware (ipsw)**](macos-kernel-extensions.md#download). Kisha, ipakie kwenye decompiler unayoipenda.

Unaweza kuanza kwa ku-decompile function ya **`externalMethod`**, kwa kuwa hii ndiyo function ya driver itakayopokea mwito na kuita function sahihi:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Mwito huo uliovurugwa vibaya unamaanisha:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Kumbuka kwamba katika ufafanuzi uliotangulia kigezo cha **`self`** kimeachwa; ufafanuzi sahihi ungekuwa:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Kwa kweli, unaweza kupata ufafanuzi halisi katika [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Kwa maelezo haya unaweza kuandika upya Ctrl+Right -> `Edit function signature` na kuweka aina zinazojulikana:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Msimbo mpya uliodecompile utakuwa hivi:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Kwa hatua inayofuata tunahitaji kuwa tumefafanua struct ya **`IOExternalMethodDispatch2022`**. Ni open source katika [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176), unaweza kuifafanua:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Sasa, ukifuata `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` unaweza kuona data nyingi:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Badilisha Aina ya Data iwe **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

baada ya mabadiliko:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Na kwa kuwa sasa tunajua kuwa humo tuna **array ya vipengele 7** (angalia msimbo wa mwisho uliodecompile), bofya ili kuunda array ya vipengele 7:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Baada ya array kuundwa unaweza kuona functions zote zilizosafirishwa:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ukikumbuka, ili **kuita** function **iliyosafirishwa** kutoka user space hatuhitaji kuita jina la function, bali **nambari ya selector**. Hapa unaweza kuona kuwa selector **0** ni function **`initializeDecoder`**, selector **1** ni **`startDecoder`**, selector **2** ni **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Uso wa hivi karibuni wa mashambulizi ya IOKit (2023–2025)

- **Kunasa mibofyo ya vitufe kupitia IOHIDFamily** – CVE-2024-27799 (14.5) ilionyesha kuwa client ya `IOHIDSystem` yenye ruhusa pana inaweza kunasa matukio ya HID hata wakati ingizo salama limewashwa; hakikisha kuwa handlers za `externalMethod` zinatekeleza masharti ya entitlements badala ya kutegemea aina ya user-client pekee.<sup>[[2]](#references)</sup>
- **Uharibifu wa kumbukumbu wa IOGPUFamily** – CVE-2024-44197 na CVE-2025-24257 zilirekebisha uandishi wa nje ya mipaka (OOB) unaoweza kufikiwa na programu zilizo kwenye sandbox zinazotuma data ya urefu tofauti iliyoharibika kwa GPU user clients; hitilafu ya kawaida ni ukaguzi duni wa mipaka ya hoja za `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Ufuatiliaji wa zamani wa mibofyo ya vitufe** – CVE-2023-42891 (14.2) ilithibitisha kuwa HID user clients bado ni njia ya kutoroka sandbox; fanya fuzzing ya driver yoyote inayotoa foleni za kibodi/matukio.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Vidokezo vya uchunguzi wa haraka na fuzzing

- Orodhesha methods zote za nje za user client kutoka userland ili kuanzisha fuzzer:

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

- Unapofanya reverse engineering, zingatia hesabu za `IOExternalMethodDispatch2022`. Muundo wa kawaida wa hitilafu katika CVE za hivi karibuni ni kutolingana kwa `structureInputSize`/`structureOutputSize` na urefu halisi wa `copyin`, na kusababisha heap OOB katika `IOConnectCallStructMethod`.
- Ufikikaji kutoka sandbox bado hutegemea entitlements. Kabla ya kutumia muda kuchunguza lengwa, angalia kama mteja anaruhusiwa kutoka kwenye programu ya mtu mwingine:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Kwa hitilafu za GPU/iomfb, kupitisha safu kubwa kupita kiasi kupitia `IOConnectCallMethod` mara nyingi kunatosha kusababisha ukaguzi usio sahihi wa mipaka. Harness ndogo (selector X) ya kusababisha mkanganyiko wa ukubwa:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Viendeshi vya Nafasi ya Mtumiaji

### <span class="translation-source-anchor" id="driverkit-basics"></span>Misingi ya DriverKit

**DriverKit** ni mbadala wa Apple wa nafasi ya mtumiaji wa viendelezi vya kernel (kexts), ulioanzishwa katika macOS 10.15. Binaries za DriverKit (vifurushi vya `.dext`) huendeshwa kama michakato ya nafasi ya mtumiaji lakini huwasiliana moja kwa moja na kernel kupitia kiolesura cha IOKit chenye upendeleo.<sup>[[4]](#references)</sup>

Viendelezi vya DriverKit hudhibiti maunzi:
- Vidhibiti na vifaa vya **USB**
- Vifaa vya **Thunderbolt** / PCIe
- **HID** (kibodi, panya, vidhibiti vya michezo)
- Maunzi ya **Sauti**
- Miingiliano ya **Mitandao**
- Vifaa vya **Serial** na **Hifadhi ya Vizuizi**

Tofauti na kexts (ambazo zilihitaji kuwasha mfumo huku SIP ikiwa imezimwa au uthibitishaji wa notarization), viendelezi vya DriverKit husakinishwa kupitia `SystemExtensions.framework` na huhitaji tu **idhini ya mtumiaji ya mara moja**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Ugunduzi na Uorodheshaji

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

### <span class="translation-source-anchor" id="security-implications"></span>Athari za Usalama

> [!WARNING]
> Binaries za DriverKit zina **njia ya mawasiliano ya moja kwa moja na kernel**. Kutuma ujumbe wenye muundo usio sahihi kupitia njia hii kunaweza kusababisha udhaifu wa kernel. Kila driver husajili madarasa mahususi ya user-client, na miito ya `IOConnectCallMethod` yenye muundo usio sahihi inaweza kusababisha uharibifu wa kumbukumbu ya kernel.

**Eneo la mashambulizi:**
1. **Fuzzing ya ujumbe wa Kernel IOKit** — Kila user-client ya DriverKit hufichua selectors zinazoweza kuitwa kutoka user space. Hoja zenye muundo usio sahihi husababisha hitilafu za kernel.
2. **Kughushi kifaa cha USB** — Binary ya DriverKit ya USB iliyoathiriwa inaweza kuwasilisha wasifu hasidi wa kifaa cha USB (kwa mfano, kuiga kibodi kwa ajili ya sindikizo la HID).
3. **Mashambulizi ya DMA** — Viendelezi vya DriverKit vya PCIe/Thunderbolt vinaweza kuwa na ufikiaji wa DMA kwenye kumbukumbu halisi.
4. **Uendelevu** — Baada ya kusakinishwa kama kiendelezi cha mfumo, binaries za DriverKit hubaki hata baada ya kuwasha upya na kusasisha programu.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing ya IOKit User-Client ya DriverKit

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE za DriverKit

| CVE | Maelezo |
|---|---|
| CVE-2022-26766 | Udhaifu katika stack ya USB ya DriverKit — utekelezaji wa msimbo wa kernel |
| CVE-2021-30838 | Mkanganyiko wa aina ya user-client katika IOKit kwenye viendeshi vya michoro |
| CVE-2024-44197 | Uandishi wa OOB katika IOGPUFamily kupitia hoja za DriverKit zilizoharibika |

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Masasisho ya Usalama ya Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Muhtasari wa IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Masasisho ya Usalama ya Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Viendelezi vya Mfumo](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
