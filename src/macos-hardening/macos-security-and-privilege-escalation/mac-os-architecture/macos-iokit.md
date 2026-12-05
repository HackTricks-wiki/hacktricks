# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

I/O Kit은 XNU 커널의 오픈 소스 객체 지향 **장치 드라이버 프레임워크**로, **동적으로 로드되는 장치 드라이버**를 처리합니다. 이를 통해 커널에 모듈식 코드를 즉시 추가할 수 있어 다양한 하드웨어를 지원합니다.

IOKit 드라이버는 기본적으로 **커널의 함수를 내보냅니다**. 이러한 함수 매개변수의 **유형**은 **미리 정의**되어 있으며 검증됩니다. 또한 XPC와 마찬가지로 IOKit은 **Mach 메시지 위에 구축된** 또 하나의 계층일 뿐입니다.

Apple은 [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit)에서 **IOKit XNU 커널 코드**를 오픈 소스로 공개합니다. 또한 사용자 공간의 IOKit 구성 요소도 오픈 소스로 공개되어 있습니다 [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

하지만 **IOKit 드라이버는 오픈 소스로 공개되어 있지 않습니다** . 그래도 때때로 드라이버 릴리스에 디버깅을 쉽게 해 주는 심볼이 포함되기도 합니다. [**펌웨어에서 드라이버 확장 프로그램을 가져오는 방법은 여기에서**](macos-kernel-extensions.md#download) 확인하세요.

**C++** 로 작성되어 있습니다. 다음을 사용하면 이름이 디맹글링된 C++ 심볼을 얻을 수 있습니다:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> IOKit의 **노출된 함수**는 클라이언트가 함수를 호출할 때 **추가 보안 검사를 수행**할 수 있지만, 앱은 일반적으로 상호작용할 수 있는 IOKit 함수가 **샌드박스**에 의해 **제한**된다는 점에 유의하세요.

## <span class="translation-source-anchor" id="drivers"></span>드라이버

macOS에서는 다음 위치에 있습니다:

- **`/System/Library/Extensions`**
  - OS X 운영 체제에 기본으로 포함된 KEXT 파일입니다.
- **`/Library/Extensions`**
  - 타사 소프트웨어가 설치한 KEXT 파일입니다.

iOS에서는 다음 위치에 있습니다:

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

목록의 9번까지 드라이버는 **주소 0에 로드**됩니다. 즉, 실제 드라이버가 아니라 **커널의 일부이며 언로드할 수 없습니다**.

특정 확장 프로그램을 찾으려면 다음을 사용할 수 있습니다:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

커널 확장 프로그램을 로드하거나 언로드하려면 다음을 실행하세요:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

**IORegistry**는 macOS와 iOS의 IOKit 프레임워크에서 핵심적인 부분으로, 시스템의 하드웨어 구성과 상태를 나타내는 데이터베이스 역할을 합니다. 시스템에 로드된 **모든 하드웨어와 드라이버 및 이들 간의 관계를 나타내는 계층적 객체 모음**입니다.

콘솔에서 **`ioreg`** CLI를 사용해 IORegistry를 확인할 수 있습니다(iOS에서 특히 유용합니다).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Xcode Additional Tools에서 [Apple Developer Downloads](https://developer.apple.com/download/all/)를 통해 `IORegistryExplorer`를 다운로드하면 그래픽 인터페이스로 macOS IORegistry를 살펴볼 수 있습니다.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

IORegistryExplorer에서 "플레인"은 IORegistry 내 여러 객체 간의 관계를 구성하고 표시하는 데 사용됩니다. 각 플레인은 특정 유형의 관계 또는 시스템의 하드웨어 및 드라이버 구성을 보여 주는 특정 보기를 나타냅니다. IORegistryExplorer에서 흔히 볼 수 있는 플레인은 다음과 같습니다:

1. **IOService Plane**: 가장 일반적인 평면으로, 드라이버와 넙(드라이버 간 통신 채널)을 나타내는 서비스 객체를 표시합니다. 이러한 객체 간의 제공자-클라이언트 관계를 보여 줍니다.
2. **IODeviceTree Plane**: 이 평면은 장치가 시스템에 연결될 때 장치 간의 물리적 연결을 나타냅니다. USB나 PCI 같은 버스를 통해 연결된 장치의 계층 구조를 시각화하는 데 자주 사용됩니다.
3. **IOPower Plane**: 전원 관리 측면에서 객체와 객체 간의 관계를 표시합니다. 어떤 객체가 다른 객체의 전원 상태에 영향을 주는지 보여 주므로 전원 관련 문제를 디버깅하는 데 유용합니다.
4. **IOUSB Plane**: USB 장치와 장치 간의 관계에 초점을 맞춰 USB 허브와 연결된 장치의 계층 구조를 보여 줍니다.
5. **IOAudio Plane**: 시스템 내 오디오 장치와 장치 간의 관계를 나타내는 평면입니다.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>드라이버 통신 코드 예제

다음 코드는 IOKit 서비스 `YourServiceNameHere`에 연결하고 셀렉터 0을 호출합니다.

- 먼저 **`IOServiceMatching`** 과 **`IOServiceGetMatchingServices`** 를 호출하여 서비스를 가져옵니다.
- 그런 다음 **`IOServiceOpen`** 을 호출하여 연결을 설정합니다.
- 마지막으로 **`IOConnectCallScalarMethod`** 를 사용하여 함수를 호출하며, 셀렉터 0을 지정합니다(셀렉터는 호출하려는 함수에 할당된 번호입니다).

<details>
<summary>드라이버 셀렉터를 호출하는 사용자 공간 호출 예제</summary>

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

**다른** 함수를 사용해 **`IOConnectCallScalarMethod`** 외에도 IOKit 함수를 호출할 수 있습니다. 예를 들면 **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>드라이버 진입점 리버싱

예를 들어 [**펌웨어 이미지(ipsw)**](macos-kernel-extensions.md#download)에서 이를 가져올 수 있습니다. 그런 다음 원하는 디컴파일러에 불러오세요.

드라이버 함수인 **`externalMethod`** 는 호출을 받아 적절한 함수를 호출하므로, 이 함수부터 디컴파일하면 됩니다.

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

저 끔찍한 디맹글링된 호출은 다음을 의미합니다.

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

이전 정의에는 **`self`** 매개변수가 빠져 있습니다. 올바른 정의는 다음과 같습니다.

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

실제 정의는 [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388)에서 찾을 수 있습니다.

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

이 정보를 바탕으로 Ctrl+오른쪽 화살표 -> `Edit function signature`를 실행하고 알려진 형식을 설정할 수 있습니다.

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

새로 디컴파일된 코드는 다음과 같습니다.

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

다음 단계에서는 **`IOExternalMethodDispatch2022`** 구조체를 정의해야 합니다. 이 구조체는 [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176)에서 오픈 소스로 제공되므로 직접 정의할 수 있습니다.

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

이제 `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`를 따라가면 많은 데이터를 확인할 수 있습니다.

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

데이터 유형을 **`IOExternalMethodDispatch2022:`** 로 변경합니다.

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

변경 후:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

그리고 이제 여기에 **요소가 7개인 배열**이 있습니다(최종 디컴파일된 코드 확인). 클릭하여 요소가 7개인 배열을 만드세요:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

배열을 만들고 나면 내보낸 함수를 모두 볼 수 있습니다:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> 기억하시겠지만, 사용자 공간에서 **내보낸** 함수를 **호출**할 때 함수 이름을 호출할 필요 없이 **선택자 번호**를 사용하면 됩니다. 여기서 선택자 **0**은 함수 **`initializeDecoder`** 이고, 선택자 **1**은 **`startDecoder`** 이며, 선택자 **2**는 **`initializeEncoder`** 입니다...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>최근 IOKit 공격 표면(2023–2025)

- **IOHIDFamily를 통한 키 입력 캡처** – CVE-2024-27799(14.5)는 권한 검사가 느슨한 `IOHIDSystem` 클라이언트가 보안 입력이 활성화된 경우에도 HID 이벤트를 가로챌 수 있음을 보여 주었습니다. `externalMethod` 핸들러가 사용자 클라이언트 유형만 검사하지 말고 권한을 확인하도록 하세요.<sup>[[2]](#references)</sup>
- **IOGPUFamily 메모리 손상** – CVE-2024-44197 및 CVE-2025-24257은 샌드박스 앱이 잘못된 가변 길이 데이터를 GPU 사용자 클라이언트에 전달할 때 발생할 수 있는 OOB 쓰기를 수정했습니다. 흔한 버그는 `IOConnectCallStructMethod` 인수의 경계 검사가 부실한 것입니다.<sup>[[1]](#references)</sup>
- **레거시 키 입력 모니터링** – CVE-2023-42891(14.2)은 HID 사용자 클라이언트가 여전히 샌드박스 탈출 경로임을 확인했습니다. 키보드/이벤트 큐를 노출하는 드라이버를 퍼징하세요.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>빠른 분류 및 퍼징 팁

- 퍼저의 시드로 사용할 수 있도록 사용자 공간에서 사용자 클라이언트의 모든 외부 메서드를 열거하세요:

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

- 리버스 엔지니어링 시 `IOExternalMethodDispatch2022` 개수에 주의하세요. 최근 CVE에서 흔히 나타나는 버그 패턴은 `structureInputSize`/`structureOutputSize`와 실제 `copyin` 길이가 일치하지 않아 `IOConnectCallStructMethod`에서 힙 OOB가 발생하는 것입니다.
- 샌드박스에서 접근할 수 있는지는 여전히 권한에 달려 있습니다. 대상 분석에 시간을 들이기 전에 서드파티 앱에서 클라이언트를 사용할 수 있는지 확인하세요:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- GPU/iomfb 버그의 경우 `IOConnectCallMethod`를 통해 크기가 지나치게 큰 배열을 전달하는 것만으로도 경계 검사 오류가 발생하는 경우가 많습니다. 크기 혼동을 유발하는 최소 하네스(선택자 X):

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — 사용자 공간 드라이버

### <span class="translation-source-anchor" id="driverkit-basics"></span>DriverKit 기본 사항

**DriverKit**은 macOS 10.15에서 도입된, 커널 확장(kext)을 대체하는 Apple의 사용자 공간 기술입니다. DriverKit 바이너리(`.dext` 번들)는 사용자 공간 프로세스로 실행되지만 권한이 있는 IOKit 인터페이스를 통해 커널과 직접 통신합니다.<sup>[[4]](#references)</sup>

DriverKit 확장 프로그램은 다음 하드웨어를 관리합니다:
- **USB** 컨트롤러 및 장치
- **Thunderbolt** / PCIe 장치
- **HID** (키보드, 마우스, 게임 컨트롤러)
- **오디오** 하드웨어
- **네트워킹** 인터페이스
- **직렬** 및 **블록 스토리지** 장치

kext와 달리(SIP를 비활성화한 상태로 부팅하거나 공증을 받아야 했음), DriverKit 확장 프로그램은 `SystemExtensions.framework`를 통해 설치되며 **사용자 승인 1회**만 필요합니다.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>검색 및 열거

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

### <span class="translation-source-anchor" id="security-implications"></span>보안상 시사점

> [!WARNING]
> DriverKit 바이너리는 **커널과 직접 통신하는 채널**을 갖습니다. 이 채널을 통해 잘못된 형식의 메시지를 보내면 커널 취약점이 발생할 수 있습니다. 각 드라이버는 특정 사용자 클라이언트 클래스를 등록하며, 잘못된 형식의 `IOConnectCallMethod` 호출은 커널 메모리 손상을 일으킬 수 있습니다.

**공격 표면:**
1. **커널 IOKit 메시지 퍼징** — 각 DriverKit 사용자 클라이언트는 사용자 공간에서 호출할 수 있는 셀렉터를 제공합니다. 잘못된 인수는 커널 버그를 유발합니다.
2. **USB 장치 스푸핑** — 침해된 USB DriverKit 바이너리는 악성 USB 장치 프로필을 표시할 수 있습니다(예: HID 인젝션을 위해 키보드로 가장).
3. **DMA 공격** — PCIe/Thunderbolt DriverKit 확장 프로그램은 물리 메모리에 DMA로 접근할 가능성이 있습니다.
4. **지속성** — 시스템 확장 프로그램으로 설치되면 DriverKit 바이너리는 재부팅 및 앱 업데이트 후에도 유지됩니다.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>DriverKit IOKit 사용자 클라이언트 퍼징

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

### <span class="translation-source-anchor" id="driverkit-cves"></span>DriverKit CVE

| CVE | 설명 |
|---|---|
| CVE-2022-26766 | DriverKit USB 스택 취약점 — 커널 코드 실행 |
| CVE-2021-30838 | 그래픽 드라이버의 IOKit 사용자 클라이언트 형식 혼동 |
| CVE-2024-44197 | 잘못된 형식의 DriverKit 인수를 통한 IOGPUFamily 범위 외 쓰기 |

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Apple 보안 업데이트 – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – IOHIDFamily CVE-2024-27799 요약](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Apple 보안 업데이트 - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple 개발자 — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple 개발자 — 시스템 확장](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
