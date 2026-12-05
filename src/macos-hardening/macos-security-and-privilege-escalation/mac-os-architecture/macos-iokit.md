# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Taarifa za Msingi

I/O Kit ni mfumo huria wa **madereva ya vifaa** unaozingatia vitu katika kernel ya XNU, unaoshughulikia **madereva ya vifaa yanayopakiwa kwa nguvu**. Huruhusu msimbo wa moduli kuongezwa kwenye kernel papo hapo, na kusaidia maunzi mbalimbali.

Madereva ya IOKit kwa kawaida **hutoa vitendaji kutoka kwenye kernel**. **Aina** za vigezo vya vitendaji hivi **hufafanuliwa mapema** na kuthibitishwa. Zaidi ya hayo, kama ilivyo kwa XPC, IOKit ni tabaka lingine tu **juu ya ujumbe wa Mach**.

**Msimbo wa kernel ya XNU wa IOKit** umewekwa wazi kama programu huria na Apple katika [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Zaidi ya hayo, vipengele vya IOKit vya nafasi ya mtumiaji pia vimewekwa wazi kama programu huria [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Hata hivyo, **hakuna madereva ya IOKit** yaliyo programu huria. Hata hivyo, mara kwa mara toleo la dereva linaweza kuja na alama zinazorahisisha utatuzi wake. Angalia jinsi ya [**kupata viendelezi vya madereva kutoka kwenye programu dhibiti hapa**](macos-kernel-extensions.md#download).

Imeandikwa kwa **C++**. Unaweza kupata alama za C++ zilizofafanuliwa upya kwa kutumia:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Vitendaji **vinavyofichuliwa** na IOKit vinaweza kufanya **ukaguzi wa ziada wa usalama** mteja anapojaribu kuita kitendaji, lakini kumbuka kuwa programu kwa kawaida **huzuiwa** na **sandbox** katika vitendaji vya IOKit ambavyo zinaweza kuingiliana navyo.

## <span class="translation-source-anchor" id="drivers"></span>Viendeshi

Katika macOS vinapatikana katika:

- **`/System/Library/Extensions`**
  - Faili za KEXT zilizojumuishwa ndani ya mfumo endeshi wa OS X.
- **`/Library/Extensions`**
  - Faili za KEXT zilizosakinishwa na programu za wahusika wengine

Katika iOS vinapatikana katika:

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

Hadi nambari 9, madereva yaliyoorodheshwa **yamepakiwa kwenye anwani 0**. Hii inamaanisha kuwa hayo si madereva halisi, bali ni **sehemu ya kernel na hayawezi kupakuliwa**.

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

**IORegistry** ni sehemu muhimu ya mfumo wa IOKit katika macOS na iOS, inayotumika kama hifadhidata ya kuwakilisha usanidi na hali ya maunzi ya mfumo. Ni **mkusanyiko wa vitu vilivyopangwa kihierarkia vinavyowakilisha maunzi na madereva yote** yaliyopakiwa kwenye mfumo, pamoja na uhusiano wake.

Unaweza kupata IORegistry kwa kutumia zana ya mstari wa amri **`ioreg`** ili kuichunguza kupitia koni (ni muhimu hasa kwa iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Unaweza kupakua **`IORegistryExplorer`** kutoka **Xcode Additional Tools** kwenye [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) na kuchunguza **IORegistry ya macOS** kupitia kiolesura cha **michoro** .

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

Katika IORegistryExplorer, “planes” hutumiwa kupanga na kuonyesha uhusiano kati ya vitu tofauti katika IORegistry. Kila plane huwakilisha aina mahususi ya uhusiano au mwonekano fulani wa usanidi wa maunzi na madereva ya mfumo. Hizi hapa ni baadhi ya ndege za kawaida unazoweza kukutana nazo katika IORegistryExplorer:

1. **Ndege ya IOService**: Hii ndiyo ndege ya jumla zaidi, inayoonyesha vipengee vya huduma vinavyowakilisha viendeshi na nubu (njia za mawasiliano kati ya viendeshi). Inaonyesha uhusiano wa mtoa huduma na mteja kati ya vipengee hivi.
2. **Ndege ya IODeviceTree**: Ndege hii inawakilisha miunganisho halisi kati ya vifaa vinapounganishwa kwenye mfumo. Mara nyingi hutumiwa kuonyesha kwa taswira mpangilio wa vifaa vilivyounganishwa kupitia mabasi kama USB au PCI.
3. **Ndege ya IOPower**: Huonyesha vipengee na uhusiano wake katika masuala ya usimamizi wa nishati. Inaweza kuonyesha ni vipengee vipi vinavyoathiri hali ya nishati ya vingine, jambo linalofaa kwa utatuzi wa matatizo yanayohusiana na nishati.
4. **Ndege ya IOUSB**: Hulenga hasa vifaa vya USB na uhusiano wake, ikionyesha mpangilio wa vitovu vya USB na vifaa vilivyounganishwa.
5. **Ndege ya IOAudio**: Ndege hii hutumika kuwakilisha vifaa vya sauti na uhusiano wake ndani ya mfumo.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Mfano wa Msimbo wa Mawasiliano ya Kiendeshi

Msimbo ufuatao huunganisha kwenye huduma ya IOKit `YourServiceNameHere` na kuita kiteuzi 0:

- Kwanza huita **`IOServiceMatching`** na **`IOServiceGetMatchingServices`** ili kupata huduma.
- Kisha huanzisha muunganisho kwa kuita **`IOServiceOpen`**.
- Hatimaye huita chaguo la kukokotoa kwa kutumia **`IOConnectCallScalarMethod`** , ikibainisha kiteuzi 0 (kiteuzi ni nambari iliyokabidhiwa kwa chaguo la kukokotoa unalotaka kuita).

<details>
<summary>Mfano wa simu kutoka nafasi ya mtumiaji kwenda kwa kiteuzi cha kiendeshi</summary>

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

Kuna chaguo za kukokotoa **nyingine** zinazoweza kutumika kuita chaguo za kukokotoa za IOKit, kando na **`IOConnectCallScalarMethod`** , kama vile **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Kubadili Uhandisi wa Kiingilio cha Kiendeshi

Unaweza kupata hizi, kwa mfano, kutoka kwenye [**picha ya programu dhibiti (ipsw)**](macos-kernel-extensions.md#download). Kisha ipakie kwenye kitenganishi msimbo unachokipenda.

Unaweza kuanza kwa kutenganisha msimbo wa chaguo la kukokotoa la **`externalMethod`** , kwa kuwa hili ndilo chaguo la kukokotoa la kiendeshi litakalopokea simu na kuita chaguo sahihi la kukokotoa:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Simu hiyo mbaya isiyosomeka ina maana:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Ona kwamba katika ufafanuzi uliotangulia, kigezo cha **`self`** hakipo; ufafanuzi sahihi ungekuwa:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Kwa hakika, unaweza kupata ufafanuzi halisi katika [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Ukitumia taarifa hii, unaweza kuandika upya kwa kubonyeza Ctrl+Right -> `Edit function signature` na kuweka aina zinazojulikana:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Msimbo mpya uliotenganishwa utaonekana hivi:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Kwa hatua inayofuata, tunahitaji kuwa tumefafanua muundo wa **`IOExternalMethodDispatch2022`** . Ni programu huria katika [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176); unaweza kuufafanua:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Sasa, ukifuatilia `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, unaweza kuona data nyingi:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Badilisha Aina ya Data kuwa **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

baada ya mabadiliko:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Na sasa kwa kuwa tuko humo, tuna **mpangilio wenye vipengele 7** (angalia msimbo wa mwisho uliotolewa), bofya ili kuunda mpangilio wenye vipengele 7:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Baada ya mpangilio kuundwa, unaweza kuona vitendaji vyote vilivyosafirishwa:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Ukikumbuka, ili **kuita** kitendaji **kilichosafirishwa** kutoka kwenye nafasi ya mtumiaji, hatuhitaji kuita jina la kitendaji, bali **nambari ya kiteuzi**. Hapa unaweza kuona kwamba kiteuzi **0** ni kitendaji **`initializeDecoder`**, kiteuzi **1** ni **`startDecoder`**, kiteuzi **2** ni **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Sehemu ya mashambulizi ya hivi karibuni ya IOKit (2023–2025)

- **Kunaswa kwa mibofyo ya vitufe kupitia IOHIDFamily** – CVE-2024-27799 (14.5) ilionyesha kuwa kiteja cha `IOHIDSystem` chenye ruhusa pana kinaweza kunasa matukio ya HID hata wakati ingizo salama limewashwa; hakikisha vidhibiti vya `externalMethod` vinathibitisha haki badala ya kutegemea tu aina ya kiteja cha mtumiaji.<sup>[[2]](#references)</sup>
- **Uharibifu wa kumbukumbu katika IOGPUFamily** – CVE-2024-44197 na CVE-2025-24257 zilirekebisha uandishi nje ya mipaka unaoweza kufikiwa na programu zilizo kwenye sandbox zinazotuma data yenye urefu badilifu iliyoharibika kwa kiteja cha GPU cha mtumiaji; hitilafu ya kawaida ni ukaguzi duni wa mipaka ya hoja za `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Ufuatiliaji wa zamani wa mibofyo ya vitufe** – CVE-2023-42891 (14.2) ilithibitisha kuwa viteja vya HID vya mtumiaji bado ni njia ya kutoroka kwenye sandbox; fanya majaribio ya fuzzing kwenye viendeshi vyovyote vinavyotoa foleni za kibodi/matukio.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Vidokezo vya haraka vya uchunguzi na fuzzing

- Orodhesha mbinu zote za nje za kiteja cha mtumiaji kutoka kwenye userland ili kuandaa fuzzer:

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

- Unapofanya uhandisi wa kurudi nyuma, zingatia idadi za `IOExternalMethodDispatch2022`. Muundo wa kawaida wa hitilafu katika CVE za hivi karibuni ni kutolingana kwa `structureInputSize`/`structureOutputSize` na urefu halisi wa `copyin`, kunakosababisha ufikiaji nje ya mipaka ya heap katika `IOConnectCallStructMethod`.
- Ufikikaji kutoka kwenye sandbox bado hutegemea haki. Kabla ya kutumia muda kuchunguza lengwa, angalia kama kiteja kinaruhusiwa kutoka kwenye programu ya mtu mwingine:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Kwa hitilafu za GPU/iomfb, mara nyingi kupitisha mipangilio mikubwa kupita kiasi kupitia `IOConnectCallMethod` kunatosha kusababisha ukaguzi mbaya wa mipaka. Harness ndogo (kiteuzi X) ya kusababisha mkanganyiko wa ukubwa:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Viendeshi vya Nafasi ya Mtumiaji

### <span class="translation-source-anchor" id="driverkit-basics"></span>Misingi ya DriverKit

**DriverKit** ni mbadala wa Apple wa viendelezi vya kernel (kexts) vinavyofanya kazi kwenye nafasi ya mtumiaji, iliyoanzishwa katika macOS 10.15. Binari za DriverKit (vifurushi vya `.dext`) huendeshwa kama michakato ya nafasi ya mtumiaji lakini huwasiliana moja kwa moja na kernel kupitia kiolesura cha IOKit chenye upendeleo.<sup>[[4]](#references)</sup>

Viendelezi vya DriverKit hudhibiti maunzi:
- Vidhibiti na vifaa vya **USB**
- Vifaa vya **Thunderbolt** / PCIe
- **HID** (kibodi, panya, vidhibiti vya michezo)
- Maunzi ya **sauti**
- violesura vya **mtandao**
- Vifaa vya **Serial** na **Hifadhi ya Kizuizi**

Tofauti na kexts (zilizohitaji kuwasha mfumo SIP ikiwa imezimwa au kupata uthibitishaji), viendelezi vya DriverKit husakinishwa kupitia `SystemExtensions.framework` na huhitaji tu **idhini ya mtumiaji mara moja**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Ugunduzi na Uhesabuji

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
> Binaries za DriverKit zina **njia ya moja kwa moja ya mawasiliano na kernel**. Kutuma ujumbe usio sahihi kupitia njia hii kunaweza kusababisha udhaifu wa kernel. Kila kiendeshi husajili aina mahususi za user-client, na miito isiyo sahihi ya `IOConnectCallMethod` inaweza kusababisha uharibifu wa kumbukumbu ya kernel.

**Eneo la mashambulizi:**
1. **Ujaribishaji wa ujumbe wa Kernel IOKit** — Kila user-client ya DriverKit hutoa selectors zinazoweza kuitwa kutoka nafasi ya mtumiaji. Hoja zisizo sahihi husababisha hitilafu za kernel.
2. **Kughushi kifaa cha USB** — Binary ya USB DriverKit iliyoathiriwa inaweza kuwasilisha wasifu hasidi wa kifaa cha USB (kwa mfano, kuiga kibodi ili kuingiza amri kupitia HID).
3. **Mashambulizi ya DMA** — Viendelezi vya DriverKit vya PCIe/Thunderbolt vinaweza kupata ufikiaji wa DMA kwenye kumbukumbu halisi.
4. **Kudumu** — Mara tu zinaposakinishwa kama viendelezi vya mfumo, binaries za DriverKit hudumu baada ya kuwasha upya na masasisho ya programu.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Ujaribishaji wa IOKit User-Client wa DriverKit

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
| CVE-2022-26766 | Udhaifu wa safu ya USB ya DriverKit — utekelezaji wa msimbo wa kernel |
| CVE-2021-30838 | Mkanganyiko wa aina ya IOKit user-client katika viendeshi vya michoro |
| CVE-2024-44197 | Uandishi wa nje ya mipaka (OOB) wa IOGPUFamily kupitia hoja zisizo sahihi za DriverKit |

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Taarifa za Usalama za Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Muhtasari wa IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Taarifa za Usalama za Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Msanidi Programu wa Apple — Viendelezi vya Mfumo](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
