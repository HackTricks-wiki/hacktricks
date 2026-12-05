# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

I/O Kit, XNU çekirdeğinde bulunan ve **aygıt sürücüsü çerçevesi** sağlayan, açık kaynaklı ve nesne yönelimli bir yapıdır; **dinamik olarak yüklenen aygıt sürücülerini** yönetir. Çeşitli donanımları destekleyerek çekirdeğe anında modüler kod eklenmesine olanak tanır.

IOKit sürücüleri temelde **çekirdekten işlevleri dışa aktarır**. Bu işlevlerin parametre **türleri** **önceden tanımlanmıştır** ve doğrulanır. Ayrıca XPC'ye benzer şekilde IOKit, **Mach iletilerinin üzerinde** yer alan başka bir katmandan ibarettir.

**IOKit XNU çekirdek kodu** Apple tarafından [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit) açık kaynak olarak sunulmuştur. Ayrıca kullanıcı alanındaki IOKit bileşenleri de açık kaynaklıdır [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Ancak **hiçbir IOKit sürücüsü** açık kaynaklı değildir. Yine de zaman zaman, hata ayıklamayı kolaylaştıran sembollerle birlikte bir sürüm yayımlanabilir. Donanım yazılımından sürücü uzantılarını [**buradan nasıl alacağınızı öğrenin**](macos-kernel-extensions.md#download).

**C++** ile yazılmıştır. C++ sembollerinin adlarını çözmek için şunu kullanabilirsiniz:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit **dışa aktarılan işlevleri** , bir istemci işlev çağırmaya çalıştığında **ek güvenlik denetimleri** gerçekleştirebilir. Ancak uygulamaların, etkileşime girebilecekleri IOKit işlevleri konusunda **korumalı alan** tarafından genellikle **kısıtlandığını** unutmayın.

## <span class="translation-source-anchor" id="drivers"></span>Sürücüler

macOS'te şu konumda bulunurlar:

- **`/System/Library/Extensions`**
  - OS X işletim sistemine yerleşik KEXT dosyaları.
- **`/Library/Extensions`**
  - Üçüncü taraf yazılımlar tarafından yüklenen KEXT dosyaları

iOS'te şu konumda bulunurlar:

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

9 numaraya kadar listelenen sürücüler **0 adresine yüklenir**. Bu, bunların gerçek sürücüler olmadığı, **çekirdeğin bir parçası oldukları ve kaldırılamadıkları** anlamına gelir.

Belirli uzantıları bulmak için şunu kullanabilirsiniz:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Çekirdek uzantılarını yüklemek ve kaldırmak için şunu yapın:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry** , macOS ve iOS'teki IOKit çerçevesinin önemli bir parçasıdır ve sistemin donanım yapılandırmasını ve durumunu temsil eden bir veritabanı işlevi görür. Sisteme yüklenmiş tüm donanım ve sürücüleri, ayrıca bunların birbirleriyle olan ilişkilerini temsil eden **hiyerarşik bir nesne koleksiyonudur** .

IORegistry'yi konsoldan incelemek için **`ioreg`** komut satırı aracını kullanabilirsiniz (özellikle iOS için kullanışlıdır).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

**`IORegistryExplorer`** uygulamasını [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) adresindeki **Xcode Ek Araçları** bölümünden indirip **macOS IORegistry'yi** **grafiksel** bir arayüz üzerinden inceleyebilirsiniz.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

IORegistryExplorer'da "düzlemler", IORegistry'deki farklı nesneler arasındaki ilişkileri düzenlemek ve görüntülemek için kullanılır. Her düzlem, belirli bir ilişki türünü veya sistemin donanım ve sürücü yapılandırmasının belirli bir görünümünü temsil eder. IORegistryExplorer'da karşılaşabileceğiniz yaygın düzlemlerden bazıları şunlardır:

1. **IOService Plane**: Bu, sürücüleri ve nub'ları (sürücüler arasındaki iletişim kanallarını) temsil eden hizmet nesnelerini gösteren en genel düzlemdir. Bu nesneler arasındaki sağlayıcı-istemci ilişkilerini gösterir.
2. **IODeviceTree Plane**: Bu düzlem, aygıtların sisteme bağlanma şekline göre aralarındaki fiziksel bağlantıları temsil eder. Genellikle USB veya PCI gibi veri yolları üzerinden bağlanan aygıtların hiyerarşisini görselleştirmek için kullanılır.
3. **IOPower Plane**: Nesneleri ve aralarındaki ilişkileri güç yönetimi açısından gösterir. Hangi nesnelerin diğerlerinin güç durumunu etkilediğini gösterebilir; bu da güçle ilgili sorunların hata ayıklamasında yararlıdır.
4. **IOUSB Plane**: Özellikle USB aygıtlarına ve bunların ilişkilerine odaklanır; USB hub'larının ve bağlı aygıtların hiyerarşisini gösterir.
5. **IOAudio Plane**: Bu düzlem, sistemdeki ses aygıtlarını ve bunların ilişkilerini temsil eder.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Sürücü İletişim Kodu Örneği

Aşağıdaki kod, IOKit hizmeti `YourServiceNameHere` ile bağlantı kurar ve 0 numaralı seçiciyi çağırır:

- Önce hizmeti almak için **`IOServiceMatching`** ve **`IOServiceGetMatchingServices`** işlevlerini çağırır.
- Ardından **`IOServiceOpen`** işlevini çağırarak bir bağlantı kurar.
- Son olarak, 0 numaralı seçiciyi belirterek **`IOConnectCallScalarMethod`** işlevini çağırır (seçici, çağırmak istediğiniz işleve atanmış numaradır).

<details>
<summary>Bir sürücü seçicisine kullanıcı alanından yapılan çağrı örneği</summary>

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

**Diğer** işlevler de **`IOConnectCallScalarMethod`** dışında IOKit işlevlerini çağırmak için kullanılabilir; örneğin **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Sürücü giriş noktasını tersine mühendislikle inceleme

Bunları örneğin bir [**aygıt yazılımı imajından (ipsw)**](macos-kernel-extensions.md#download) edinebilirsiniz. Ardından bunu tercih ettiğiniz tersine derleyiciye yükleyin.

Sürücü işlevi olarak çağrıyı alıp doğru işlevi çağıracağından, **`externalMethod`** işlevini tersine derleyerek işe başlayabilirsiniz:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Bu korkunç, adı çözümlenmiş çağrı şu anlama gelir:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Önceki tanımda **`self`** parametresinin eksik olduğuna dikkat edin; doğru tanım şöyle olur:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Gerçek tanımı [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388) içinde bulabilirsiniz:

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Bu bilgilerle Ctrl+Right -> `Edit function signature` yoluyla yeniden yazıp bilinen türleri ayarlayabilirsiniz:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Tersine derlenmiş yeni kod şöyle görünür:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Sonraki adım için **`IOExternalMethodDispatch2022`** yapısını tanımlamış olmamız gerekir. Bu yapı [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) içinde açık kaynaklıdır; tanımını kendiniz yapabilirsiniz:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Şimdi `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` ifadesini izleyerek çok sayıda veri görebilirsiniz:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Veri Türü'nü **`IOExternalMethodDispatch2022:`** olarak değiştirin

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

değişiklikten sonra:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Ve şimdi orada **7 öğelik bir dizi** bulunduğuna göre (son derlenmiş kodu kontrol edin), 7 öğelik bir dizi oluşturmak için tıklayın:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Dizi oluşturulduktan sonra dışa aktarılan tüm işlevleri görebilirsiniz:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Hatırlarsanız, kullanıcı alanından **dışa aktarılan** bir işlevi **çağırmak** için işlevin adını değil, **seçici numarasını** çağırmamız gerekir. Burada **0** seçicisinin **`initializeDecoder`** işlevi olduğunu görebilirsiniz, **1** seçicisi **`startDecoder`**, **2** seçicisi ise **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Yakın dönemdeki IOKit saldırı yüzeyi (2023–2025)

- **IOHIDFamily üzerinden tuş kaydı** – CVE-2024-27799 (14.5), izinleri gevşek bir `IOHIDSystem` istemcisinin güvenli giriş etkin olsa bile HID olaylarını yakalayabildiğini gösterdi; `externalMethod` işleyicilerinin yalnızca kullanıcı istemcisi türünü değil, yetkilendirme izinlerini de denetlediğinden emin olun.<sup>[[2]](#references)</sup>
- **IOGPUFamily bellek bozulması** – CVE-2024-44197 ve CVE-2025-24257, korumalı alan uygulamalarından erişilebilen ve GPU kullanıcı istemcilerine hatalı değişken uzunluklu veri iletilmesiyle tetiklenen sınır dışı yazma sorunlarını giderdi; yaygın hata, `IOConnectCallStructMethod` bağımsız değişkenlerine ilişkin sınır denetiminin yetersiz olmasıdır.<sup>[[1]](#references)</sup>
- **Eski tip tuş izleme** – CVE-2023-42891 (14.2), HID kullanıcı istemcilerinin korumalı alanı aşmak için hâlâ kullanılabildiğini doğruladı; klavye/olay kuyruklarını kullanıma açan tüm sürücülerde fuzz testi yapın.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Hızlı ön inceleme ve fuzz testi ipuçları

- Bir fuzz test aracına başlangıç verisi sağlamak için kullanıcı alanından bir kullanıcı istemcisinin tüm dış yöntemlerini listeleyin:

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

- Tersine mühendislik yaparken `IOExternalMethodDispatch2022` sayılarına dikkat edin. Yakın tarihli CVE'lerde yaygın bir hata örüntüsü, `structureInputSize`/`structureOutputSize` değerlerinin gerçek `copyin` uzunluğuyla tutarsız olması ve bunun `IOConnectCallStructMethod` içinde yığın belleğinde sınır dışı erişime yol açmasıdır.
- Korumalı alandan erişilebilirlik hâlâ yetkilendirme izinlerine bağlıdır. Bir hedef üzerinde zaman harcamadan önce istemciye üçüncü taraf bir uygulamadan izin verilip verilmediğini kontrol edin:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- GPU/iomfb hatalarında `IOConnectCallMethod` üzerinden aşırı büyük diziler göndermek, çoğu zaman hatalı sınır denetimini tetiklemek için yeterlidir. Boyut karışıklığını tetiklemek için basit bir düzenek (seçici X):

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Kullanıcı Alanı Sürücüleri

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKit'in Temelleri

**DriverKit** , macOS 10.15'te kullanıma sunulan ve Apple'ın çekirdek uzantılarının (kext'ler) yerine kullanıcı alanında çalışan çözümüdür. DriverKit ikili dosyaları (`.dext` paketleri) kullanıcı alanı süreçleri olarak çalışır, ancak ayrıcalıklı bir IOKit arayüzü üzerinden çekirdekle doğrudan iletişim kurar.<sup>[[4]](#references)</sup>

DriverKit uzantıları donanımları yönetir:
- **USB** denetleyicileri ve aygıtları
- **Thunderbolt** / PCIe aygıtları
- **HID** (klavyeler, fareler, oyun kumandaları)
- **Ses** donanımı
- **Ağ** arayüzleri
- **Seri** ve **Blok Depolama** aygıtları

Kext'lerin (SIP devre dışı bırakılmış bir önyükleme veya noter onayı gerektiren) aksine DriverKit uzantıları `SystemExtensions.framework` aracılığıyla yüklenir ve yalnızca **bir defalık kullanıcı onayı** gerektirir.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Keşif ve Numaralandırma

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

### <span class="translation-source-anchor" id="security-implications"></span>Güvenlik Etkileri

> [!WARNING]
> DriverKit ikililerinin **çekirdekle doğrudan bir iletişim kanalı** vardır. Bu kanal üzerinden hatalı biçimlendirilmiş iletiler göndermek, çekirdek güvenlik açıklarını tetikleyebilir. Her sürücü belirli kullanıcı istemcisi sınıflarını kaydeder ve hatalı biçimlendirilmiş `IOConnectCallMethod` çağrıları çekirdek belleğinin bozulmasına neden olabilir.

**Saldırı yüzeyi:**
1. **Çekirdek IOKit ileti fuzzing'i** — Her DriverKit kullanıcı istemcisi, kullanıcı alanından çağrılabilen seçiciler sunar. Hatalı bağımsız değişkenler çekirdek hatalarını tetikler.
2. **USB aygıtı taklidi** — Güvenliği ihlal edilmiş bir USB DriverKit ikilisi, kötü amaçlı bir USB aygıtı profili sunabilir (ör. HID enjeksiyonu için klavye taklidi yapabilir).
3. **DMA saldırıları** — PCIe/Thunderbolt DriverKit uzantıları, fiziksel belleğe olası DMA erişimine sahiptir.
4. **Kalıcılık** — Sistem uzantısı olarak yüklendikten sonra DriverKit ikilileri yeniden başlatmalardan ve uygulama güncellemelerinden etkilenmeden kalır.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>DriverKit IOKit Kullanıcı İstemcisi Fuzzing'i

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>DriverKit CVE'leri

| CVE | Açıklama |
|---|---|
| CVE-2022-26766 | DriverKit USB yığını güvenlik açığı — çekirdek kodu yürütme |
| CVE-2021-30838 | Grafik sürücülerinde IOKit kullanıcı istemcisi tür karışıklığı |
| CVE-2024-44197 | Hatalı biçimlendirilmiş DriverKit bağımsız değişkenleriyle IOGPUFamily OOB yazma işlemi |

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple Güvenlik Güncellemeleri – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – IOHIDFamily CVE-2024-27799 özeti](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple Güvenlik Güncellemeleri - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Sistem Uzantıları](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
