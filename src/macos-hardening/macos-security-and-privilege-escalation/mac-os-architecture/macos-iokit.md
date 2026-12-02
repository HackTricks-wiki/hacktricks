# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

I/O Kit, XNU çekirdeğinde **dinamik olarak yüklenen aygıt sürücülerini** yöneten, açık kaynaklı ve nesne yönelimli bir **aygıt sürücüsü çerçevesidir**. Çeşitli donanımları desteklemek için modüler kodun çalışırken çekirdeğe eklenmesini sağlar.

IOKit sürücüleri temel olarak **çekirdekten işlevleri dışa aktarır**. Bu işlevlerin parametre **türleri** **önceden tanımlanmıştır** ve doğrulanır. Ayrıca IOKit, XPC gibi, **Mach mesajlarının üzerinde** yer alan başka bir katmandır.

**IOKit XNU çekirdek kodu**, Apple tarafından [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit) adresinde açık kaynaklı olarak yayımlanmıştır. Kullanıcı alanındaki IOKit bileşenleri de [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser) adresinde açık kaynaklıdır.

Ancak **hiçbir IOKit sürücüsü** açık kaynaklı değildir. Yine de zaman zaman bir sürücünün yayımlanan sürümü, hata ayıklamayı kolaylaştıran semboller içerebilir. [**Sürücü uzantılarını firmware'den nasıl edineceğinize buradan bakın**](macos-kernel-extensions.md#download)**.**

**C++** ile yazılmıştır. C++ sembollerini demangle edilmiş hâlde şu şekilde elde edebilirsiniz:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Bir istemci bir işlevi çağırmaya çalıştığında IOKit'in **dışa açılmış işlevleri** **ek güvenlik kontrolleri** gerçekleştirebilir; ancak uygulamaların etkileşim kurabilecekleri IOKit işlevleri açısından genellikle **sandbox** tarafından **sınırlandırıldığını** unutmayın.

## <span class="translation-source-anchor" id="drivers"></span>Sürücüler

macOS'te şu konumlarda bulunurlar:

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

9 numaraya kadar listelenen sürücüler **0 adresine yüklenmiştir**. Bu, bunların gerçek sürücüler olmadığı, **çekirdeğin bir parçası oldukları ve yüklemelerinin kaldırılamayacağı** anlamına gelir.

Belirli uzantıları bulmak için şunu kullanabilirsiniz:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Kernel uzantılarını yüklemek ve kaldırmak için şunları yapın:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry**, macOS ve iOS'teki IOKit framework'ünün önemli bir parçasıdır ve sistemin donanım yapılandırmasını ve durumunu temsil eden bir veritabanı görevi görür. Sistemde yüklü olan **tüm donanım ve sürücüleri temsil eden nesnelerin hiyerarşik bir koleksiyonudur**; bu nesneler arasındaki ilişkileri de gösterir.

IORegistry'yi konsoldan incelemek için **`ioreg`** komut satırı aracını kullanabilirsiniz (özellikle iOS için kullanışlıdır).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

**`IORegistryExplorer`** aracını [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) adresindeki **Xcode Additional Tools** bölümünden indirebilir ve **macOS IORegistry** yapısını **grafiksel** bir arayüz üzerinden inceleyebilirsiniz.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

IORegistryExplorer'da farklı nesneler arasındaki ilişkileri düzenlemek ve görüntülemek için "düzlemler" kullanılır. Her düzlem, belirli bir ilişki türünü veya sistemin donanım ve sürücü yapılandırmasının belirli bir görünümünü temsil eder. IORegistryExplorer'da karşılaşabileceğiniz yaygın düzlemlerden bazıları şunlardır:

1. **IOService Plane**: Bu, sürücüleri ve nub'ları (sürücüler arasındaki iletişim kanalları) temsil eden servis nesnelerini gösteren en genel düzlemdir. Bu nesneler arasındaki sağlayıcı-istemci ilişkilerini gösterir.
2. **IODeviceTree Plane**: Bu düzlem, sisteme bağlı cihazlar arasındaki fiziksel bağlantıları temsil eder. USB veya PCI gibi veri yolları üzerinden bağlanan cihazların hiyerarşisini görselleştirmek için sıkça kullanılır.
3. **IOPower Plane**: Nesneleri ve aralarındaki ilişkileri güç yönetimi açısından gösterir. Hangi nesnelerin diğerlerinin güç durumunu etkilediğini gösterebilir; bu da güçle ilgili sorunları ayıklamak için yararlıdır.
4. **IOUSB Plane**: Özellikle USB cihazlarına ve aralarındaki ilişkilere odaklanarak USB hub'larının ve bağlı cihazların hiyerarşisini gösterir.
5. **IOAudio Plane**: Bu düzlem, ses cihazlarını ve sistem içindeki ilişkilerini temsil etmek içindir.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Sürücü İletişimi Kod Örneği

Aşağıdaki kod, `YourServiceNameHere` IOKit servisine bağlanır ve seçici 0'ı çağırır:

- Önce servisi elde etmek için **`IOServiceMatching`** ve **`IOServiceGetMatchingServices`** çağrılır.
- Ardından **`IOServiceOpen`** çağrılarak bir bağlantı kurulur.
- Son olarak **`IOConnectCallScalarMethod`** ile seçici 0 belirtilerek bir fonksiyon çağrılır (seçici, çağırmak istediğiniz fonksiyona atanmış numaradır).

<details>
<summary>Kullanıcı alanından bir sürücü seçicisine örnek çağrı</summary>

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

**`IOConnectCallScalarMethod`** dışında, IOKit fonksiyonlarını çağırmak için kullanılabilecek **başka** fonksiyonlar da vardır; örneğin **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Sürücü giriş noktasını tersine mühendislikle inceleme

Bunları, örneğin bir [**firmware görüntüsünden (ipsw)**](macos-kernel-extensions.md#download) elde edebilirsiniz. Ardından, tercih ettiğiniz decompiler'a yükleyin.

Çağrıyı alıp doğru fonksiyonu çağıran sürücü fonksiyonu olduğu için **`externalMethod`** fonksiyonunu decompile ederek başlayabilirsiniz:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Adı demangle edildiğinde o berbat çağrı şu anlama gelir:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Önceki tanımda **`self`** parametresinin eksik olduğuna dikkat edin; doğru tanım şöyle olurdu:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Aslında gerçek tanımı [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388) adresinde bulabilirsiniz:

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Bu bilgilerle Ctrl+Right -> `Edit function signature` yolunu kullanarak fonksiyon imzasını yeniden yazabilir ve bilinen türleri ayarlayabilirsiniz:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Yeni decompile edilmiş kod şöyle görünecek:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Sonraki adım için **`IOExternalMethodDispatch2022`** yapısını tanımlamamız gerekiyor. Bu yapı [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176) adresinde açık kaynak olarak bulunuyor; şöyle tanımlayabilirsiniz:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Şimdi `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray` öğesini takip ettiğinizde çok sayıda veri görebilirsiniz:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Veri Türünü **`IOExternalMethodDispatch2022:`** olarak değiştirin:

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

Değişiklikten sonra:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Burada **7 elemanlı bir dizi** bulunduğunu bildiğimiz için (son decompile edilmiş kodu kontrol edin), 7 elemanlı bir dizi oluşturmak üzere tıklayın:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Dizi oluşturulduktan sonra dışa aktarılan tüm fonksiyonları görebilirsiniz:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Hatırlarsanız, kullanıcı alanından **dışa aktarılan** bir fonksiyonu **çağırmak** için fonksiyonun adını değil, **selector numarasını** kullanmamız gerekir. Burada **0** numaralı selector'ın **`initializeDecoder`** fonksiyonuna, **1** numaralı selector'ın **`startDecoder`** fonksiyonuna, **2** numaralı selector'ın ise **`initializeEncoder`** fonksiyonuna karşılık geldiğini görebilirsiniz...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Güncel IOKit saldırı yüzeyi (2023–2025)

- **IOHIDFamily üzerinden tuş vuruşlarını yakalama** – CVE-2024-27799 (14.5), izinleri fazla geniş olan bir `IOHIDSystem` istemcisinin, güvenli giriş etkin olsa bile HID olaylarını yakalayabildiğini gösterdi; `externalMethod` işleyicilerinin yalnızca user-client türünü kontrol etmek yerine entitlement'ları denetlediğinden emin olun.<sup>[[2]](#references)</sup>
- **IOGPUFamily bellek bozulması** – CVE-2024-44197 ve CVE-2025-24257, GPU user-client'larına hatalı biçimlendirilmiş değişken uzunluklu veriler gönderen sandbox içindeki uygulamaların tetikleyebildiği sınır dışı yazma hatalarını giderdi; tipik hata, `IOConnectCallStructMethod` argümanları için yetersiz sınır denetimidir.<sup>[[1]](#references)</sup>
- **Eski yöntemlerle tuş vuruşlarını izleme** – CVE-2023-42891 (14.2), HID user-client'larının sandbox'tan kaçış için hâlâ bir yol olduğunu doğruladı; klavye/olay kuyrukları sunan tüm sürücülere fuzz testi uygulayın.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Hızlı ön inceleme ve fuzz testi ipuçları

- Bir fuzzer'a başlangıç girdisi sağlamak için bir user-client'ın tüm harici yöntemlerini kullanıcı alanından listeleyin:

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

- Tersine mühendislik yaparken `IOExternalMethodDispatch2022` sayımlarına dikkat edin. Son dönemdeki CVE’lerde yaygın bir hata örüntüsü, `structureInputSize`/`structureOutputSize` değerleriyle gerçek `copyin` uzunluğunun uyuşmamasıdır; bu da `IOConnectCallStructMethod` içinde heap üzerinde sınır dışı erişime yol açar.
- Sandbox içinden erişilebilirlik hâlâ entitlement’lara bağlıdır. Bir hedefe zaman ayırmadan önce, üçüncü taraf bir uygulamanın bu client’a erişmesine izin verilip verilmediğini kontrol edin:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- GPU/iomfb hatalarında, `IOConnectCallMethod` üzerinden aşırı büyük diziler geçirmek çoğu zaman hatalı sınır denetimlerini tetiklemek için yeterlidir. Boyut karmaşasını tetiklemek için minimal bir test düzeneği (selector X):

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Kullanıcı Alanı Sürücüleri

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKit Temelleri

**DriverKit**, Apple'ın macOS 10.15 ile kullanıma sunduğu, çekirdek uzantılarının (kext) yerini alan kullanıcı alanı çözümüdür. DriverKit ikili dosyaları (`.dext` paketleri) kullanıcı alanı süreçleri olarak çalışır, ancak ayrıcalıklı bir IOKit arayüzü üzerinden çekirdekle doğrudan iletişim kurar.<sup>[[4]](#references)</sup>

DriverKit uzantıları şu donanımları yönetir:
- **USB** denetleyicileri ve aygıtları
- **Thunderbolt** / PCIe aygıtları
- **HID** (klavyeler, fareler, oyun kumandaları)
- **Ses** donanımları
- **Ağ** arayüzleri
- **Seri** ve **Blok Depolama** aygıtları

Kext'lerin aksine (kext'ler için SIP devre dışı bırakılarak önyükleme yapılması veya noter onayı gerekiyordu), DriverKit uzantıları `SystemExtensions.framework` aracılığıyla yüklenir ve yalnızca **bir defalık kullanıcı onayı** gerektirir.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Keşif ve Listeleme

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
> DriverKit ikili dosyalarının **çekirdekle doğrudan iletişim kanalı** vardır. Bu kanal üzerinden bozuk biçimli mesajlar göndermek çekirdek güvenlik açıklarını tetikleyebilir. Her sürücü belirli user-client sınıflarını kaydeder ve bozuk biçimli `IOConnectCallMethod` çağrıları çekirdek belleğinde bozulmaya neden olabilir.

**Saldırı yüzeyi:**
1. **Çekirdek IOKit mesajlarına fuzzing uygulanması** — Her DriverKit user-client'ı, kullanıcı alanından çağrılabilen selector'lar sunar. Bozuk biçimli argümanlar çekirdek hatalarını tetikler.
2. **USB aygıtı kimliğine bürünme** — Ele geçirilmiş bir USB DriverKit ikili dosyası, kötü amaçlı bir USB aygıt profili sunabilir (ör. HID enjeksiyonu için bir klavyeyi taklit edebilir).
3. **DMA saldırıları** — PCIe/Thunderbolt DriverKit uzantıları, fiziksel belleğe DMA erişimi sağlayabilir.
4. **Kalıcılık** — DriverKit ikili dosyaları, sistem uzantısı olarak yüklendikten sonra yeniden başlatmalarda ve uygulama güncellemelerinde varlığını sürdürür.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>DriverKit IOKit User-Client Fuzzing Uygulaması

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
| CVE-2022-26766 | DriverKit USB yığınındaki güvenlik açığı — kernel düzeyinde kod yürütme |
| CVE-2021-30838 | Grafik sürücülerindeki IOKit user-client tür karışıklığı |
| CVE-2024-44197 | Hatalı biçimlendirilmiş DriverKit argümanları aracılığıyla IOGPUFamily'de sınır dışı yazma |

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple Güvenlik Güncellemeleri – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – IOHIDFamily CVE-2024-27799 özeti](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple Güvenlik Güncellemeleri - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Sistem Uzantıları](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
