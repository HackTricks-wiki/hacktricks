# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>macOS 커널 확장 및 커널 캐시

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

커널 확장(Kext)은 **패키지**이며 **`.kext`** 확장자를 가집니다. **macOS 커널 공간에 직접 로드**되어 기본 운영 체제에 추가 기능을 제공합니다.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>지원 중단 상태 및 DriverKit / 시스템 확장  
**macOS Catalina(10.15)** 부터 Apple은 대부분의 레거시 KPI를 *지원 중단 예정*으로 표시하고 **시스템 확장 및 DriverKit** 프레임워크를 도입했습니다. 이 프레임워크는 **사용자 공간**에서 실행됩니다. **macOS Big Sur(11)** 부터 운영 체제는 컴퓨터가 **보안 축소** 모드로 시동되지 않는 한 지원 중단된 KPI에 의존하는 타사 kext의 *로드를 거부*합니다. Apple Silicon에서 kext를 활성화하려면 다음 단계도 필요합니다:

1. **복구 모드**로 재시동 → *시동 보안 유틸리티*.
2. **보안 축소**를 선택하고 **“확인된 개발자의 커널 확장에 대한 사용자 관리 허용”** 을 체크합니다.
3. 재시동한 다음 **시스템 설정 → 개인정보 보호 및 보안**에서 kext를 승인합니다.

DriverKit/시스템 확장으로 작성된 사용자 영역 드라이버는 **공격 표면을 크게 줄입니다** . 충돌이나 메모리 손상이 커널 공간이 아닌 샌드박스 처리된 프로세스에 국한되기 때문입니다.<sup>[[1]](#references)</sup>  

> 📝 macOS Sequoia(15)부터 Apple은 여러 레거시 네트워킹 및 USB KPI를 완전히 제거했습니다. 공급업체가 향후 버전과 호환되는 유일한 방법은 시스템 확장으로 이전하는 것입니다.

### <span class="translation-source-anchor" id="requirements"></span>요구 사항

분명 커널 확장은 매우 강력하므로 **로드하기가 복잡합니다**. 커널 확장을 로드하려면 다음 **요건**을 충족해야 합니다:

- **복구 모드에 진입**할 때 커널 **확장을 로드하도록 허용해야 합니다** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- 커널 확장은 **커널 코드 서명 인증서로 서명**되어야 하며, 해당 인증서는 **Apple에서만 발급**할 수 있습니다. Apple은 회사와 인증서가 필요한 이유를 자세히 검토합니다.
- 커널 확장은 **공증**도 받아야 하며, Apple은 이를 검사해 악성 코드가 있는지 확인할 수 있습니다.
- 그런 다음 **root** 사용자만 **커널 확장을 로드**할 수 있으며, 패키지 안의 파일은 **root 소유**여야 합니다.
- 업로드 과정에서 패키지는 **보호된 비루트 위치**인 `/Library/StagedExtensions`에 준비해야 합니다(`com.apple.rootless.storage.KernelExtensionManagement` 권한 필요).
- 마지막으로 로드를 시도하면 사용자에게 [**확인 요청이 표시되며**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html), 사용자가 승인하면 로드를 위해 컴퓨터를 **재시동해야 합니다** .

### <span class="translation-source-anchor" id="loading-process"></span>로드 과정

Catalina에서는 다음과 같았습니다. 주목할 점은 **검증** 과정이 **사용자 영역**에서 이루어진다는 것입니다. 하지만 **`com.apple.private.security.kext-management`** 권한이 있는 응용 프로그램만 **커널에 확장 로드를 요청**할 수 있습니다: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. **`kextutil`** CLI가 확장 로드를 위한 **검증** 과정을 **시작합니다**
   - **`kextd`** 는 **Mach 서비스**를 사용해 요청을 보내 통신합니다.
2. **`kextd`** 는 **서명**을 비롯한 여러 항목을 확인합니다.
   - **`syspolicyd`** 와 통신하여 확장 프로그램을 **확인**하고 **로드**할 수 있는지 살펴봅니다.
3. 확장 프로그램이 이전에 로드된 적이 없으면 **`syspolicyd`** 는 **사용자**에게 **메시지를 표시**합니다.
   - **`syspolicyd`** 는 결과를 **`kextd`** 에 보고합니다.
4. 마지막으로 **`kextd`** 는 **커널에 확장 프로그램을 로드하라고 지시**할 수 있게 됩니다.

**`kextd`** 를 사용할 수 없는 경우 **`kextutil`** 이 동일한 검사를 수행할 수 있습니다.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>열거 및 관리(로드된 kext)

`kextstat`은 과거에 사용되던 도구지만, 최신 macOS 릴리스에서는 **사용이 중단되었습니다** . 최신 인터페이스는 **`kmutil`** 입니다:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

참고용으로 이전 구문도 여전히 사용할 수 있습니다:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

`kmutil inspect`를 사용하면 **커널 컬렉션(KC)의 내용을 덤프**하거나 kext가 모든 심볼 종속성을 해결하는지 확인할 수도 있습니다:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## <span class="translation-source-anchor" id="kernelcache"></span>커널 캐시

> [!CAUTION]
> 커널 확장 프로그램은 `/System/Library/Extensions/`에 있어야 하지만, 이 폴더로 이동해도 **바이너리를 찾을 수 없습니다**. 이는 **커널 캐시** 때문이며, `.kext` 하나를 리버스 엔지니어링하려면 이를 가져오는 방법을 찾아야 합니다.

**커널 캐시**는 필수 장치 **드라이버**와 **커널 확장 프로그램**을 포함한 **XNU 커널의 사전 컴파일 및 사전 링크 버전**입니다. 이 파일은 **압축된** 형식으로 저장되며 부팅 과정에서 메모리에 압축 해제됩니다. 커널 캐시는 바로 실행할 수 있는 커널과 핵심 드라이버를 준비해 두어 **부팅 시간을 단축**합니다. 따라서 부팅 시 이러한 구성 요소를 동적으로 로드하고 링크하는 데 드는 시간과 리소스가 줄어듭니다.

커널 캐시의 주요 이점은 **빠른 로드 속도**와 모든 모듈이 사전 링크되어 로드 시간이 지체되지 않는다는 점입니다. 또한 모든 모듈이 사전 링크된 후에는 KXLD를 메모리에서 제거할 수 있으므로 **XNU는 새 KEXT를 로드할 수 없습니다.**

> [!TIP]
> [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) 도구는 Apple의 AEA(Apple Encrypted Archive / AEA asset) 컨테이너, 즉 Apple이 OTA 에셋과 일부 IPSW 구성 요소에 사용하는 암호화된 컨테이너 형식을 복호화하며, 기반이 되는 .dmg/에셋 아카이브를 생성할 수 있습니다. 그런 다음 제공된 aastuff 도구를 사용해 압축을 풀 수 있습니다.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>로컬 커널 캐시
  
iOS에서는 **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** 에 있습니다. macOS에서는 다음 명령으로 찾을 수 있습니다: **`find / -name "kernelcache" 2>/dev/null`** \
제 경우에는 macOS에서 다음 위치에서 찾았습니다:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

여기에서 [**기호가 포함된 버전 14의 커널 캐시**](https://x.com/tihmstar/status/1295814618242318337?lang=en)도 찾아보세요.

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>IMG4 / BVX2(LZFSE) 압축

IMG4 파일 형식은 Apple이 iOS 및 macOS 기기에서 펌웨어를 **안전하게 저장하고 검증**하는 데 사용하는 컨테이너 형식입니다(예: **커널 캐시**). IMG4 형식에는 헤더와 여러 태그가 포함되어 있으며, 이 태그들은 실제 페이로드(커널이나 부트로더 등), 서명, 매니페스트 속성 집합을 비롯한 다양한 데이터 조각을 담습니다. 이 형식은 암호화 검증을 지원하므로, 기기는 펌웨어 구성 요소를 실행하기 전에 그 진위성과 무결성을 확인할 수 있습니다.

일반적으로 다음 구성 요소로 이루어져 있습니다:

- **페이로드(IM4P)**:
  - 대개 압축됨(LZFSE4, LZSS, …)
  - 선택적으로 암호화됨
- **매니페스트(IM4M)**:
  - 서명 포함
  - 추가 키/값 사전
- **복원 정보(IM4R)**:
  - APNonce라고도 함
  - 일부 업데이트의 재생 공격을 방지함
  - 선택 사항: 일반적으로 포함되지 않음

커널 캐시 압축 해제:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>커널 심볼 디스암블링

**`Disarm`** 을 사용하면 매처를 통해 커널 캐시의 함수를 심볼화할 수 있습니다. 이 매처는 disarm에 바이너리 내부의 함수, 인수, 패닉/로그 문자열을 인식하고 자동으로 심볼화하는 방법을 알려 주는 단순한 패턴 규칙(텍스트 행)입니다.

즉, 함수가 사용하는 문자열을 지정하면 disarm이 이를 찾아 **심볼화**합니다.

[https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html)의 **`Matchers`** 섹션에서 `xnu.matchers`를 찾을 수 있습니다. 직접 매처를 만들 수도 있습니다.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>다운로드

**IPSW(iPhone/iPad 소프트웨어)** 는 기기 복원, 업데이트, 전체 펌웨어 번들에 사용되는 Apple의 펌웨어 패키지 형식입니다. 여기에는 **커널 캐시**를 비롯한 여러 항목이 포함됩니다.

- [**KernelDebugKit GitHub**](https://github.com/dortania/KdkSupportPkg/releases)

[https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases)에서 모든 커널 디버그 키트를 찾을 수 있습니다. 다운로드해 마운트한 다음 [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html) 도구로 열고, **`.kext`** 폴더에 접근해 **추출**할 수 있습니다.

다음 명령으로 심볼을 확인합니다:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x)**,** [**ipsw.me**](https://ipsw.me/)**,** [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Apple은 때때로 **커널 캐시**를 **심볼**과 함께 배포합니다. 해당 페이지의 링크를 따라가면 심볼이 포함된 펌웨어를 다운로드할 수 있습니다. 펌웨어에는 다른 파일과 함께 **커널 캐시**가 들어 있습니다.

커널 캐시를 **추출**하려면 다음과 같이 하면 됩니다.

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

파일을 **추출**하는 또 다른 방법은 확장자를 `.ipsw`에서 `.zip`으로 변경한 다음 **압축을 푸는** 것입니다.

펌웨어를 추출하면 다음과 같은 파일을 얻을 수 있습니다: **`kernelcache.release.iphone14`**. 이 파일은 **IMG4** 형식이며, 필요한 정보를 다음과 같이 추출할 수 있습니다.

[**pyimg4**](https://github.com/m1stadev/PyIMG4)**:**

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool)**:**

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>커널 캐시 검사

커널 캐시에 심볼이 있는지 확인하려면 다음을 실행합니다.

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

이제 이를 사용해 **모든 확장 프로그램을 추출**하거나 **관심 있는 확장 프로그램 하나를** 추출할 수 있습니다.

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>최근 취약점 및 악용 기법

| 연도 | CVE | 요약 |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | **`storagekitd`** 의 로직 결함으로 인해 *루트* 공격자가 악성 파일 시스템 번들을 등록할 수 있었으며, 이 번들은 결국 **서명되지 않은 kext**를 로드해 **시스템 무결성 보호(SIP)를 우회**하고 지속성 있는 루트킷을 설치할 수 있게 했습니다. macOS 14.2 / 15.2에서 수정되었습니다. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | `com.apple.rootless.install` 권한을 가진 설치 데몬을 악용하면 임의의 설치 후 스크립트를 실행하고, SIP를 비활성화하며, 임의의 kext를 로드할 수 있었습니다. <sup>[[3]](#references)</sup> |

**레드팀을 위한 핵심 요점**

1. **Disk Arbitration, Installer 또는 Kext Management와 상호 작용하는 권한 보유 데몬을 확인하세요(`codesign -dvv /path/bin | grep entitlements`).**  
2. **SIP 우회를 악용하면 거의 항상 kext를 로드할 수 있으므로 → 커널 코드 실행이 가능합니다**.

**방어 팁**

*SIP를 활성화된 상태로 유지하고*, Apple이 아닌 바이너리에서 실행되는 `kmutil load`/`kmutil create -n aux` 호출을 모니터링하고 `/Library/Extensions`에 대한 쓰기가 있으면 알림을 보내세요. Endpoint Security 이벤트 `ES_EVENT_TYPE_NOTIFY_KEXTLOAD`를 사용하면 거의 실시간으로 확인할 수 있습니다.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>macOS 커널 및 kext 디버깅

Apple에서 권장하는 워크플로는 실행 중인 빌드에 맞는 **Kernel Debug Kit(KDK)** 를 빌드한 다음, **KDP(Kernel Debugging Protocol)** 네트워크 세션을 통해 **LLDB**를 연결하는 것입니다.

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>패닉 발생 시 한 번만 로컬 디버깅하기

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>다른 Mac에서 실시간 원격 디버깅하기

1. 대상 컴퓨터에 맞는 정확한 버전의 **KDK**를 다운로드하여 설치합니다.
2. **USB-C 또는 Thunderbolt 케이블**로 대상 Mac과 호스트 Mac을 연결합니다.
3. **대상** Mac에서:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. **호스트** Mac에서:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>특정 로드된 kext에 LLDB 연결하기

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  KDP는 **읽기 전용** 인터페이스만 제공합니다. 동적 계측을 하려면 디스크에 있는 바이너리를 패치하거나, **커널 함수 후킹** (예: `mach_override`)을 활용하거나, 전체 읽기/쓰기 권한을 얻기 위해 드라이버를 **하이퍼바이저**로 마이그레이션해야 합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [macOS용 DriverKit 보안 - Apple 플랫폼 보안 가이드](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [CVE-2024-44243 분석: 커널 확장을 통한 macOS 시스템 무결성 보호 우회 - Microsoft 보안 블로그](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Microsoft, 시스템 무결성 보호를 우회할 수 있는 새로운 macOS 취약점 Shrootless 발견 - Microsoft 보안 블로그](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
