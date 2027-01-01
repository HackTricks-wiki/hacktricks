# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>macOS 위험 권한 및 TCC 권한

{{#include ../../../banners/hacktricks-training.md}}

권한은 운영체제가 서명된 코드에 부여하는 기능과 보안 예외를 선언합니다. 아래 항목은 공격 관점의 검토에서 특히 유용한 권한을 중심으로 다룹니다.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*`는 Apple 전용 네임스페이스가 아닙니다.** macOS에서는 `com.apple.security.get-task-allow`를 포함한 공개 App Sandbox 및 Hardened Runtime 권한을 프로비저닝 프로파일 없이도 지정할 수 있습니다. 제한된 권한은 프로파일의 권한 허용 목록에 따라 승인되어야 합니다. 엔터프라이즈 서명만으로 임의의 제한된 권한이 승인되는 것은 아닙니다. 서명에 지정된 권한과 프로비저닝을 통해 승인된 권한을 구분하세요.<sup>[[15]](#references)</sup>

프로파일 검사에 대한 자세한 내용은 [AMFI 프로비저닝 프로파일](macos-amfi-applemobilefileintegrity.md#provisioning-profiles)을 참조하세요.

## <span class="translation-source-anchor" id="high"></span>높음

### `com.apple.rootless.install.heritable`

**`com.apple.rootless.install.heritable`** 권한을 사용하면 프로세스가 **SIP를 우회**할 수 있습니다. 자세한 내용은 [여기](macos-sip.md#com.apple.rootless.install.heritable)를 참조하세요.

### **`com.apple.rootless.install`**

**`com.apple.rootless.install`** 권한을 사용하면 프로세스가 **SIP를 우회**할 수 있습니다. 자세한 내용은 [여기](macos-sip.md#com.apple.rootless.install)를 참조하세요.

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (이전 이름은 `task_for_pid-allow`)**

이 권한이 있으면 프로세스는 커널을 제외한 **모든 프로세스의 작업 포트**를 가져올 수 있습니다. 자세한 내용은 [**여기**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html)를 참조하세요.

### `com.apple.security.get-task-allow`

이 권한은 **대상 측 디버깅 옵트인**입니다. 이를 통해 승인된 디버거는 Hardened Runtime이 그렇지 않으면 연결을 차단하는 경우에도 프로세스의 태스크 포트를 얻을 수 있습니다. 연결에 성공하면 대상의 보안 컨텍스트에서 메모리에 접근하고 코드를 주입할 수 있습니다. 호출자의 권한 및 샌드박스 제한은 여전히 적용됩니다. 이 권한이 모든 프로세스에 무조건적인 권한을 부여하는 것은 아닙니다.<sup>[[16]](#references)</sup>

[디버그 가능한 프로세스 탐색 및 태스크 포트 주입](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow)과 [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/)를 참조하세요.

### `com.apple.security.cs.debugger`

이 권한은 **디버거 측 권한**이지, 모든 프로세스를 디버깅할 수 있는 권한이 아닙니다. 이 권한으로 서명되지 않은 코드나 `get-task-allow`가 설정된 타사 앱처럼 조건을 충족하는 대상을 대상으로 `task_for_pid()`를 호출할 수 있습니다. Apple 문서에는 루트가 아닌 디버거에 대한 Developer Tools 권한 승인 메시지와 10시간 동안 유효한 권한 세션이 안내되어 있습니다.<sup>[[3]](#references)</sup>

연구에서는 보안 강화가 적용되지 않은 대상에 연결하는 방법과 테스트된 구성에서 `get-task-allow` 대상에 확인 메시지 없이 연결하는 방법도 입증되었습니다. **`get-task-allow`가 없다고 해서 SIP 보호를 받는 것은 아닙니다.** 실패 원인을 진단할 때 Hardened Runtime, SIP, 디버거 권한 승인을 구분하세요.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

이 권한을 사용하면 애플리케이션이 메인 실행 파일과 동일한 Team ID를 사용하거나 Apple의 서명을 받지 않은 프레임워크, 플러그인 또는 라이브러리도 **불러올 수 있으므로** , 공격자는 임의의 라이브러리 로드를 악용해 코드를 삽입할 수 있습니다. 자세한 내용은 [**여기**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)를 참조하세요.<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

이 권한은 **`com.apple.security.cs.disable-library-validation`** 과 매우 유사하지만, 라이브러리 유효성 검사를 **직접 비활성화하는** **대신** 프로세스가 런타임에 **`csops` 시스템 호출을 통해 유효성 검사를 비활성화할 수 있도록 합니다** .

권한 이름은 이를 사용하는 `csops` 작업 옆의 XNU 코드에 하드코딩되어 있습니다:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

`CS_OPS_CLEAR_LV`(`bsd/kern/kern_proc.c`)의 커널 핸들러를 보면 이 기능의 범위가 얼마나 제한적인지 명확히 알 수 있습니다:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

따라서 이 작업은 다음과 같습니다.

- **macOS에서만** 작동합니다(다른 모든 플랫폼에서는 `ENOTSUP`).
- **자기 자신에게만** 적용됩니다(`forself == 1`). 이를 사용해 다른 프로세스의 라이브러리 유효성 검사를 해제할 수는 없습니다.
- 프로세스가 실제로 **해당 권한을 보유해야** 하며, 프로세스에 `CS_INSTALLER` 플래그가 지정되어 있거나 서브시스템 루트 경로에서 실행 중이면 거부됩니다.
- 프로세스의 코드 서명 플래그에서 **`CS_REQUIRE_LV | CS_FORCED_LV`** 를 지웁니다.

XNU 주석에는 의도된 사용 사례와 이것이 공격자에게 흥미로운 이유가 함께 설명되어 있습니다:

> 이 옵션은 실행 중인 프로세스에서 라이브러리 검증을 제거하는 데 사용됩니다. 프로그램이 신뢰할 수 없는 라이브러리를 로드해야 하는 플러그인 아키텍처에서 사용됩니다. [...] 프로세스가 신뢰할 수 없는 라이브러리를 로드하고 나면, 이후 라이브러리 검증에 의존해도 효과가 없습니다.

다시 말해, **이 권한을 가진 바이너리는 모두 dylib 삽입 대상입니다**. `CS_REQUIRE_LV`를 해제한 뒤 해당 바이너리 안에서 코드를 실행하거나(또는 플러그인을 로드하도록 유도하면), 호스트 프로세스가 수행할 수 있는 모든 작업을 그대로 수행할 수 있습니다.

### `com.apple.security.cs.allow-dyld-environment-variables`

이 Hardened Runtime 예외를 사용하면 `dyld`가 `DYLD_*` 환경 변수를 읽을 수 있습니다. 이 예외는 **라이브러리 유효성 검사를 비활성화하지 않습니다**. 예상된 서명 ID가 없는 라이브러리를 주입하려면 라이브러리 유효성 검사도 비활성화해야 합니다. 이 예외는 단독으로 임의의 라이브러리를 주입하는 수단으로 사용하지 말고 `com.apple.security.cs.disable-library-validation`과 함께 평가하세요.<sup>[[5]](#references)</sup>

[권한 조합을 통한 주입 워크플로](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) 및 [DYLD 주입 제한](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries)을 참조하세요.

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` 또는 `com.apple.rootless.storage`.`TCC`

[**이 블로그에 따르면**](https://objective-see.org/blog/blog_0x4C.html) **그리고** [**이 블로그**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), 이러한 권한을 사용하면 프로세스가 **수정**할 수 있습니다. **TCC** 데이터베이스를.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Authorization 권한 **`system.install.apple-software`** 및 **`system.install.apple-software.standard-user`**

이 Authorization Services 권한은 Apple에서 제공하는 소프트웨어의 설치를 제어합니다. 이 권한을 얻을 수 있는 프로세스는 일반적인 권한 부여 절차를 우회할 수 있어 **권한 상승**에 악용될 수 있습니다.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

**커널에 커널 확장 프로그램을 로드하도록 요청**하는 데 필요한 권한입니다.

### **`com.apple.private.icloud-account-access`**

**`com.apple.private.icloud-account-access`** 권한을 사용하면 **`com.apple.iCloudHelper`** XPC 서비스와 통신할 수 있으며, 이 서비스는 **iCloud 토큰을 제공합니다**.

**iMovie**와 **Garageband**에 이 권한이 있었습니다.

해당 권한으로 **iCloud 토큰을 얻는** 익스플로잇에 대한 자세한 **정보**는 다음 발표를 참조하세요: [**#OBTS v5.0: "Mac에서 일어나는 일은 Apple의 iCloud에 남는다?"! - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: 이 권한으로 무엇을 할 수 있는지 모르겠습니다.

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**이 보고서**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)에서는 이 권한을 사용해 재부팅 후 SSV로 보호되는 콘텐츠를 업데이트할 수 있다고 언급합니다. 방법을 아신다면 PR을 보내주세요.!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**같은 보고서**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)에서는 봉인된 스냅샷을 생성해 재부팅 후 SSV로 보호되는 콘텐츠를 업데이트할 수 있다고 언급합니다. 방법을 아신다면 PR을 보내주세요.!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

이 권한은 애플리케이션이 액세스할 수 있는 **키체인** 그룹을 나열합니다:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

TCC에서 부여할 수 있는 최고 수준의 권한 중 하나인 **전체 디스크 접근** 권한을 부여합니다.

### **`kTCCServiceAppleEvents`**

앱이 일반적으로 **작업 자동화**에 사용되는 이벤트를 다른 앱으로 보낼 수 있게 합니다. 다른 앱을 제어하면 해당 앱에 부여된 권한을 악용할 수 있습니다.

예를 들어 해당 앱이 사용자에게 암호를 묻게 할 수 있습니다:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

또는 **임의의 동작**을 수행하게 할 수 있습니다.

### **`kTCCServiceEndpointSecurityClient`**

다른 권한과 더불어 **사용자의 TCC 데이터베이스에 쓰기**를 허용합니다.

### **`kTCCServiceSystemPolicySysAdminFiles`**

사용자의 **`NFSHomeDirectory`** 속성을 **변경**할 수 있게 합니다. 이로써 홈 폴더 경로가 바뀌고, 따라서 **TCC를 우회**할 수 있습니다.

### **`kTCCServiceSystemPolicyAppBundles`**

앱 번들(app.app) 내부의 파일을 수정할 수 있게 합니다. 이는 기본적으로 **허용되지 않습니다**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

_시스템 설정_ > _개인정보 보호 및 보안_ > _앱 관리_ 에서 이 접근 권한을 가진 앱을 확인할 수 있습니다.

### `kTCCServiceAccessibility`

이 프로세스는 **macOS 손쉬운 사용 기능을 악용**할 수 있습니다. 즉, 예를 들어 키 입력을 보낼 수 있습니다. 따라서 Finder와 같은 앱을 제어할 권한을 요청한 뒤, 이 권한이 필요한 대화상자를 승인할 수 있습니다.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Trustcache/CDhash 관련 권한

다운그레이드된 Apple 바이너리의 실행을 막는 Trustcache/CDhash 보호를 우회하는 데 사용할 수 있는 권한이 있습니다.

## <span class="translation-source-anchor" id="medium"></span>중간

### `com.apple.security.cs.allow-jit`

이 권한이 있으면 시스템 함수 `mmap()`에 `MAP_JIT` 플래그를 전달해 **쓰기 및 실행이 가능한 메모리를 만들** 수 있습니다. 자세한 내용은 [**여기**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)를 확인하세요.<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

이 권한이 있으면 **C 코드를 재정의하거나 패치**하고, 오랫동안 사용이 중단된 **`NSCreateObjectFileImageFromMemory`** (근본적으로 안전하지 않음)를 사용하거나 **DVDPlayback** 프레임워크를 사용할 수 있습니다. 자세한 내용은 [**여기**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)를 확인하세요.<sup>[[11]](#references)</sup>

> [!CAUTION]
> 이 권한을 포함하면 메모리 안전성이 보장되지 않는 프로그래밍 언어의 일반적인 취약점에 앱이 노출됩니다. 앱에 이 예외가 필요한지 신중하게 검토하세요.

### `com.apple.security.cs.disable-executable-page-protection`

이 권한은 실행 메모리 코드 서명 보호 기능을 비활성화하여, **일반적으로 강제 종료되는 일 없이** 디스크에 있는 앱의 실행 파일을 변경할 수 있게 합니다. 또한 `allow-unsigned-executable-memory`도 포함하지만, **라이브러리 검증은 비활성화하지 않습니다**. 실행 코드 수정과 외부 dylib 로드는 별개의 검사로 취급하세요.<sup>[[12]](#references)</sup>

> [!CAUTION]
> 실행 메모리 보호 비활성화 권한은 앱에서 근본적인 보안 보호를 제거하는 극단적인 권한입니다. 이로 인해 공격자가 탐지되지 않은 채 앱의 실행 코드를 다시 쓸 수 있습니다. 가능하면 범위가 더 좁은 권한을 사용하세요.

### `com.apple.security.cs.allow-relative-library-loads`

TODO

### `com.apple.private.nullfs_allow`

이 권한이 있으면 nullfs 파일 시스템을 마운트할 수 있습니다(기본적으로 금지됨). 도구: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

이 블로그 게시물에 따르면, 이 TCC 권한은 보통 다음과 같은 형태로 나타납니다.

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

프로세스가 **모든 TCC 권한을 요청**하도록 허용합니다.

### **`kTCCServicePostEvent`**

`CGEventPost()`를 통해 시스템 전체에서 **합성 키보드 및 마우스 이벤트를 주입**할 수 있습니다. 이 권한이 있는 프로세스는 모든 앱에서 키 입력, 마우스 클릭, 스크롤 이벤트를 시뮬레이션할 수 있어 데스크톱을 사실상 **원격 제어**할 수 있습니다.

`kTCCServiceAccessibility` 또는 `kTCCServiceListenEvent`와 함께 사용하면 특히 위험합니다. 입력을 읽는 동시에 주입할 수도 있기 때문입니다.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

시스템 전체에서 **모든 키보드 및 마우스 이벤트를 가로챌** 수 있습니다(입력 모니터링/키로깅). 프로세스는 `CGEventTap`을 등록해 모든 앱에서 입력되는 키를 캡처할 수 있으며, 여기에는 비밀번호, 신용카드 번호, 사적인 메시지도 포함됩니다.

자세한 악용 기법은 다음을 참조하세요.

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

**디스플레이 버퍼를 읽어** 모든 앱의 스크린샷을 찍고 화면을 녹화할 수 있으며, 보안 텍스트 필드도 포함됩니다. OCR과 결합하면 화면에서 비밀번호와 민감한 데이터를 자동으로 추출할 수 있습니다.

> [!WARNING]
> macOS Sonoma부터는 화면을 캡처할 때 메뉴 막대에 표시기가 계속 나타납니다. 이전 버전에서는 화면 녹화가 완전히 감지되지 않을 수 있습니다.

### **`kTCCServiceCamera`**

내장 카메라나 연결된 USB 카메라에서 **사진과 동영상을 캡처**할 수 있습니다. 카메라 권한이 있는 바이너리에 코드를 주입하면 눈에 띄지 않는 영상 감시가 가능합니다.

### **`kTCCServiceMicrophone`**

모든 입력 장치에서 **오디오를 녹음**할 수 있습니다. 마이크에 접근할 수 있는 백그라운드 데몬은 앱 창을 표시하지 않고도 주변 소리를 지속적으로 감시할 수 있습니다.

### **`kTCCServiceLocation`**

Wi-Fi 삼각 측량이나 Bluetooth 비콘을 통해 기기의 **물리적 위치**를 조회할 수 있습니다. 지속적인 모니터링을 통해 집과 직장 주소, 이동 경로, 일상 습관을 파악할 수 있습니다.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

**연락처** (이름, 이메일, 전화번호—스피어 피싱에 유용), **캘린더** (회의 일정, 참석자 목록), **사진** (개인 사진, 자격 증명이 포함될 수 있는 스크린샷, 위치 메타데이터)에 접근합니다.

TCC 권한을 통한 전체 자격 증명 탈취 익스플로잇 기법은 다음을 참조하세요:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>샌드박스 및 코드 서명 권한

### `com.apple.security.temporary-exception.mach-lookup.global-name`

**샌드박스 임시 예외**는 샌드박스가 일반적으로 차단하는 시스템 전역 Mach/XPC 서비스와의 통신을 허용해 App Sandbox를 약화합니다. 이는 **주요 샌드박스 탈출 수단**입니다. 침해된 샌드박스 앱은 mach-lookup 예외를 이용해 권한이 높은 데몬에 접근하고 해당 데몬의 XPC 인터페이스를 악용할 수 있습니다.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

자세한 익스플로잇 체인(샌드박스 앱 → mach-lookup 예외 → 취약한 데몬 → 샌드박스 탈출)은 다음을 참조하세요:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Apple이 승인한 이 권한은 확장 프로그램이 **사용자 공간 드라이버로 실행될** 수 있도록 허용하지만, 커널이나 하드웨어에 대한 포괄적인 접근 권한을 부여하지는 않습니다.<sup>[[17]](#references)</sup>

특정 하드웨어에 접근할 수 있다고 판단하기 전에 별도의 USB 및 PCI 전송 권한과 해당 장치 일치 사전을 확인하세요.<sup>[[18]](#references)[[19]](#references)</sup>

공격 표면을 검토할 때는 **드라이버**와 **클라이언트 앱**을 구분하세요. `com.apple.developer.driverkit.userclient-access`에는 클라이언트가 연결할 수 있는 드라이버가 나열됩니다. `com.apple.developer.driverkit.allow-any-userclient-access` 권한이 있는 드라이버는 모든 앱이 사용자 클라이언트로 연결할 수 있도록 허용합니다. 연결 가능하다는 사실만으로 취약점 악용이 성립하는 것은 아닙니다. 드라이버의 사용자 클라이언트 구현에서 외부에 노출된 셀렉터와 스칼라 개수, 구조체 크기 및 콜백에 대한 검증을 확인하세요. `IOConnectCallMethod`는 DriverKit 사용자 공간 드라이버에 도달할 수 있으므로, 이 호출이 커널 코드를 대상으로 한다고 단정할 수는 없습니다.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

자세한 IOKit/DriverKit 익스플로잇 정보는 다음을 참조하세요:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [XNU — `bsd/sys/codesign.h` (`CS_OPS_*` 작업 및 `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (`csops` / `CS_OPS_CLEAR_LV` 핸들러)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple 개발자 — 디버깅 도구 권한(`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple 개발자 — 라이브러리 검증 비활성화 권한](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple 개발자 — DYLD 환경 변수 허용 권한](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: TCC 우회](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — 음악을 재생하고 TCC 우회하기(CVE-2020-29621이라고도 함)](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: "Mac에서 일어난 일은 Apple의 iCloud에 남는다?!" - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Apple의 OTA 업데이트 악몽: 서명 검증 우회 및 커널 장악](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple 개발자 — JIT 컴파일 코드 실행 허용 권한(`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple 개발자 — 서명되지 않은 실행 메모리 허용 권한](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple 개발자 — 실행 메모리 보호 비활성화 권한](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple 개발자 — 권한](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Apple Developer 아카이브 — Authorization Services 프로그래밍 가이드](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: 코드 서명 내부 살펴보기: 프로비저닝 프로파일](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — get-task-allow 허용 여부: macOS 보안 분석](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — DriverKit 권한](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — DriverKit USB 전송 권한](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — DriverKit PCI 전송 권한](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — DriverKit 확장 프로그램과 클라이언트 앱 간 통신](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
