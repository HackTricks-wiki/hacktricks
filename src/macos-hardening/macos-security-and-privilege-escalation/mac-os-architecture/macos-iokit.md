# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

I/O Kit è un **framework per driver di dispositivo** open source e orientato agli oggetti nel kernel XNU che gestisce **driver di dispositivo caricati dinamicamente**. Consente di aggiungere codice modulare al kernel al volo, supportando diversi tipi di hardware.

I driver IOKit, in sostanza, **espongono funzioni del kernel**. I **tipi** dei parametri di queste funzioni sono **predefiniti** e vengono verificati. Inoltre, analogamente a XPC, IOKit è solo un altro livello **sopra i messaggi Mach**.

Il **codice di IOKit nel kernel XNU** è reso open source da Apple all'indirizzo [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Anche i componenti IOKit nello spazio utente sono open source: [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Tuttavia, **nessun driver IOKit** è open source. Di tanto in tanto, però, una versione di un driver può includere simboli che ne facilitano il debug. Scopri come [**ottenere le estensioni dei driver dal firmware qui**](macos-kernel-extensions.md#download)**.**

È scritto in **C++**. Puoi ottenere i simboli C++ demangled con:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Le **funzioni esposte** di IOKit potrebbero eseguire **controlli di sicurezza aggiuntivi** quando un client tenta di chiamare una funzione, ma tieni presente che le app sono solitamente **limitate** dalla **sandbox** nelle funzioni di IOKit con cui possono interagire.

## <span class="translation-source-anchor" id="drivers"></span>Driver

In macOS si trovano in:

- **`/System/Library/Extensions`**
  - File KEXT integrati nel sistema operativo OS X.
- **`/Library/Extensions`**
  - File KEXT installati da software di terze parti

In iOS si trovano in:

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

Fino al numero 9, i driver elencati sono **caricati all’indirizzo 0**. Questo significa che non sono veri e propri driver, ma **fanno parte del kernel e non possono essere scaricati**.

Per trovare estensioni specifiche, puoi usare:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Per caricare e scaricare le estensioni del kernel, esegui:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

L’**IORegistry** è una componente fondamentale del framework IOKit in macOS e iOS, che funge da database per rappresentare la configurazione e lo stato dell’hardware del sistema. È una **raccolta gerarchica di oggetti che rappresentano tutto l’hardware e i driver** caricati nel sistema, nonché le relazioni tra di essi.

Puoi ottenere l’IORegistry usando lo strumento da riga di comando **`ioreg`** per esaminarlo dalla console (particolarmente utile per iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Potresti scaricare **`IORegistryExplorer`** da **Xcode Additional Tools** all’indirizzo [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) ed esaminare il **macOS IORegistry** tramite un’interfaccia **grafica**.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

In IORegistryExplorer, i «plane» vengono usati per organizzare e mostrare le relazioni tra i diversi oggetti nell’IORegistry. Ogni plane rappresenta un tipo specifico di relazione o una particolare vista della configurazione dell’hardware e dei driver del sistema. Ecco alcuni dei plane più comuni che potresti incontrare in IORegistryExplorer:

1. **IOService Plane**: è il plane più generale e mostra gli oggetti di servizio che rappresentano driver e nub (canali di comunicazione tra driver). Mostra le relazioni provider-client tra questi oggetti.
2. **IODeviceTree Plane**: questo plane rappresenta le connessioni fisiche tra i dispositivi collegati al sistema. Viene spesso usato per visualizzare la gerarchia dei dispositivi connessi tramite bus come USB o PCI.
3. **IOPower Plane**: mostra gli oggetti e le loro relazioni in termini di gestione dell’alimentazione. Può mostrare quali oggetti influiscono sullo stato di alimentazione di altri, ed è utile per il debug dei problemi legati all’alimentazione.
4. **IOUSB Plane**: è dedicato specificamente ai dispositivi USB e alle loro relazioni e mostra la gerarchia degli hub USB e dei dispositivi connessi.
5. **IOAudio Plane**: questo plane rappresenta i dispositivi audio e le loro relazioni all’interno del sistema.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Esempio di codice per la comunicazione con un driver

Il codice seguente si connette al servizio IOKit `YourServiceNameHere` e chiama il selettore 0:

- Per prima cosa chiama **`IOServiceMatching`** e **`IOServiceGetMatchingServices`** per ottenere il servizio.
- Poi stabilisce una connessione chiamando **`IOServiceOpen`**.
- Infine chiama una funzione con **`IOConnectCallScalarMethod`**, indicando il selettore 0 (il selettore è il numero assegnato alla funzione che si desidera chiamare).

<details>
<summary>Esempio di chiamata dallo spazio utente a un selettore di un driver</summary>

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

Esistono **altre** funzioni che possono essere usate per chiamare le funzioni di IOKit oltre a **`IOConnectCallScalarMethod`**, come **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Analisi inversa dell'entrypoint del driver

Potresti ottenerle, per esempio, da un'[**immagine del firmware (ipsw)**](macos-kernel-extensions.md#download). Poi caricala nel tuo decompilatore preferito.

Potresti iniziare a decompilare la funzione **`externalMethod`**, poiché è la funzione del driver che riceverà la chiamata e invocherà la funzione corretta:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Quella terribile chiamata, dopo il demangling, significa:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Nota che nella definizione precedente manca il parametro **`self`**; la definizione corretta sarebbe:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

In realtà, puoi trovare la definizione effettiva in [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Con queste informazioni puoi riscrivere Ctrl+Right -> `Edit function signature` e impostare i tipi noti:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Il nuovo codice decompilato avrà questo aspetto:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Per il passaggio successivo dobbiamo aver definito la struct **`IOExternalMethodDispatch2022`**. È open source in [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176), puoi definirla così:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Ora, seguendo `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, puoi vedere molti dati:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Cambia il tipo di dati in **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

dopo la modifica:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

E poiché ora sappiamo che lì c'è un **array di 7 elementi** (controlla il codice decompilato finale), fai clic per creare un array di 7 elementi:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Dopo aver creato l'array, puoi vedere tutte le funzioni esportate:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Se ricordi, per **chiamare** una funzione **esportata** dallo spazio utente non dobbiamo usare il nome della funzione, ma il **numero del selettore**. Qui puoi vedere che il selettore **0** corrisponde alla funzione **`initializeDecoder`**, il selettore **1** a **`startDecoder`**, il selettore **2** a **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Superficie di attacco recente di IOKit (2023–2025)

- **Acquisizione delle sequenze di tasti tramite IOHIDFamily** – CVE-2024-27799 (14.5) ha mostrato che un client `IOHIDSystem` con autorizzazioni troppo permissive poteva acquisire eventi HID anche con l'input sicuro attivo; assicurati che gli handler `externalMethod` verifichino gli entitlement anziché soltanto il tipo di user client.<sup>[[2]](#references)</sup>
- **Corruzione della memoria in IOGPUFamily** – CVE-2024-44197 e CVE-2025-24257 hanno corretto scritture fuori dai limiti raggiungibili da app in sandbox che passano dati a lunghezza variabile malformati agli user client della GPU; il problema abituale è un controllo inadeguato dei limiti degli argomenti `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Monitoraggio legacy delle sequenze di tasti** – CVE-2023-42891 (14.2) ha confermato che gli user client HID restano un vettore di evasione dalla sandbox; sottoponi a fuzzing qualsiasi driver che esponga code di eventi o della tastiera.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Suggerimenti per il triage rapido e il fuzzing

- Enumera tutti i metodi esterni di uno user client dallo spazio utente per fornire i dati iniziali a un fuzzer:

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

- Durante il reverse engineering, presta attenzione ai conteggi di `IOExternalMethodDispatch2022`. Un bug ricorrente nelle CVE recenti è la discrepanza tra `structureInputSize`/`structureOutputSize` e la lunghezza effettiva di `copyin`, che causa accessi OOB nell’heap in `IOConnectCallStructMethod`.
- La raggiungibilità dalla sandbox dipende comunque dagli entitlement. Prima di dedicare tempo a un obiettivo, verifica se un’app di terze parti può accedere al client:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Per i bug di GPU/iomfb, passare array di dimensioni eccessive tramite `IOConnectCallMethod` è spesso sufficiente a causare controlli dei limiti errati. Harness minimo (selettore X) per innescare una confusione sulle dimensioni:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Driver in spazio utente

### <span class="translation-source-anchor" id="driverkit-basics"></span>Nozioni di base su DriverKit

**DriverKit** è il sostituto in spazio utente delle estensioni del kernel (kext) introdotto da Apple in macOS 10.15. I binari DriverKit (bundle `.dext`) vengono eseguiti come processi in spazio utente, ma comunicano direttamente con il kernel tramite un'interfaccia IOKit privilegiata.<sup>[[4]](#references)</sup>

Le estensioni DriverKit gestiscono l'hardware:
- Controller e dispositivi **USB**
- Dispositivi **Thunderbolt** / PCIe
- Dispositivi **HID** (tastiere, mouse, controller di gioco)
- Hardware **Audio**
- Interfacce di **rete**
- Dispositivi **seriali** e di **archiviazione a blocchi**

A differenza delle kext (che richiedevano l'avvio con SIP disabilitato o la notarizzazione), le estensioni DriverKit vengono installate tramite `SystemExtensions.framework` e richiedono soltanto **un'approvazione iniziale dell'utente**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Individuazione ed enumerazione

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

### <span class="translation-source-anchor" id="security-implications"></span>Implicazioni per la sicurezza

> [!WARNING]
> I binari DriverKit dispongono di un **canale di comunicazione diretto con il kernel**. L'invio di messaggi malformati attraverso questo canale può attivare vulnerabilità del kernel. Ogni driver registra specifiche classi user-client e le chiamate `IOConnectCallMethod` malformate possono causare la corruzione della memoria del kernel.

**Superficie di attacco:**
1. **Fuzzing dei messaggi IOKit del kernel** — Ogni user-client DriverKit espone selettori richiamabili dallo spazio utente. Argomenti malformati possono innescare bug nel kernel.
2. **Spoofing dei dispositivi USB** — Un binario DriverKit per USB compromesso può presentare un profilo di dispositivo USB dannoso (ad esempio, emulare una tastiera per l'iniezione HID).
3. **Attacchi DMA** — Le estensioni DriverKit PCIe/Thunderbolt possono potenzialmente accedere alla memoria fisica tramite DMA.
4. **Persistenza** — Una volta installati come estensioni di sistema, i binari DriverKit rimangono presenti dopo i riavvii e gli aggiornamenti delle app.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing degli user-client IOKit di DriverKit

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE di DriverKit

| CVE | Descrizione |
|---|---|
| CVE-2022-26766 | Vulnerabilità dello stack USB di DriverKit — esecuzione di codice nel kernel |
| CVE-2021-30838 | Confusione di tipo nei client utente di IOKit nei driver grafici |
| CVE-2024-44197 | Scrittura fuori dai limiti in IOGPUFamily tramite argomenti DriverKit malformati |

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Aggiornamenti di sicurezza Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Riepilogo di IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Aggiornamenti di sicurezza Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Estensioni di sistema](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
