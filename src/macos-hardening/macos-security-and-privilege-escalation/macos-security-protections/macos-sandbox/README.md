# <span class="translation-source-anchor" id="macos-sandbox"></span>macOS 샌드박스

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>기본 정보

macOS 샌드박스(처음에는 Seatbelt이라고 불림)는 샌드박스 안에서 실행되는 **애플리케이션을 제한**하여 앱이 실행될 때 사용하는 샌드박스 프로필에 **지정된 허용 작업**만 수행하도록 합니다. 이를 통해 **애플리케이션이 예상된 리소스에만 접근하도록** 할 수 있습니다.

**권한** **`com.apple.security.app-sandbox`** 이 있는 앱은 샌드박스 안에서 실행됩니다. **Apple 바이너리**는 대개 샌드박스 안에서 실행되며, **App Store의 모든 애플리케이션에는 해당 권한이 있습니다**. 따라서 여러 애플리케이션이 샌드박스 안에서 실행됩니다.<sup>[[4]](#references)</sup>

프로세스가 수행할 수 있는 작업과 수행할 수 없는 작업을 제어하기 위해 **샌드박스는 후크를 설정하고** , **MACF**를 사용해 프로세스가 시도할 수 있는 거의 모든 작업(대부분의 시스템 호출 포함)을 가로챕니다. 그러나 앱의 **권한**에 **따라** 샌드박스는 프로세스에 더 많은 권한을 허용할 수 있습니다.

샌드박스의 주요 구성 요소는 다음과 같습니다.

- **커널 확장** `/System/Library/Extensions/Sandbox.kext`
- **비공개 프레임워크** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- 사용자 공간에서 실행되는 **데몬** `/usr/libexec/sandboxd`
- **컨테이너** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>컨테이너

샌드박스 처리된 각 애플리케이션에는 `~/Library/Containers/{CFBundleIdentifier}`에 자체 컨테이너가 있습니다:

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

각 번들 ID 폴더에는 홈 폴더와 유사한 구조로 된 앱의 **plist**와 **데이터 디렉터리**가 있습니다:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> 심볼릭 링크가 샌드박스에서 "벗어나" 다른 폴더에 접근할 수 있도록 있더라도, 앱에는 해당 폴더에 **접근할 권한**이 필요합니다. 이러한 권한은 `RedirectablePaths`의 **`.plist`** 에 지정됩니다.

**`SandboxProfileData`** 는 컴파일된 샌드박스 프로필의 CFData를 B64로 이스케이프한 값입니다.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> 샌드박스 처리된 애플리케이션이 생성하거나 수정한 모든 항목에는 **격리 속성**이 지정됩니다. 이로 인해 샌드박스 처리된 애플리케이션이 **`open`** 으로 무언가를 실행하려 할 때 Gatekeeper가 작동하여 샌드박스 탈출을 막을 수 있습니다.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>샌드박스 프로필

샌드박스 프로필은 해당 **샌드박스**에서 **허용되거나 금지될** 작업을 지정하는 구성 파일입니다. 샌드박스 프로필은 [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>) 프로그래밍 언어를 사용하는 **샌드박스 프로필 언어(SBPL)** 를 이용합니다.

여기에서 예제를 확인할 수 있습니다:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> 허용하거나 거부할 수 있는 작업을 더 알아보려면 이 [**연구**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)를 **확인하세요.**<sup>[[5]](#references)</sup>
>
> 프로필을 컴파일하면 작업 이름이 dylib와 kext에서 알고 있는 배열의 항목으로 대체되므로, 컴파일된 버전은 더 짧고 읽기 어려워집니다.

`mdnsresponder` 서비스처럼 중요한 **시스템 서비스**도 자체적으로 맞춤 설정된 **샌드박스**에서 실행됩니다. 다음 위치에서 이러한 맞춤 **샌드박스 프로필**을 확인할 수 있습니다:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- 다른 샌드박스 프로파일은 [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles)에서 확인할 수 있습니다.
- iOS에서 플랫폼 프로파일은 바이너리 내부의 샌드박스 `.kext` 안, `_platform_profile_data`에 들어 있습니다.

**App Store** 앱은 **`/System/Library/Sandbox/Profiles/application.sb`** 프로파일 **을** 사용합니다. 이 프로파일에서 **`com.apple.security.network.server`** 와 같은 권한이 프로세스의 네트워크 사용을 어떻게 허용하는지 확인할 수 있습니다.

그런 다음 일부 **Apple 데몬 서비스**는 `/System/Library/Sandbox/Profiles/*.sb` 또는 `/usr/share/sandbox/*.sb`에 있는 서로 다른 프로파일을 사용합니다. 이러한 샌드박스는 API `sandbox_init_XXX`를 호출하는 메인 함수에서 적용됩니다.<sup>[[3]](#references)</sup>

**SIP**는 `/System/Library/Sandbox/rootless.conf`에 있는 platform_profile이라는 샌드박스 프로파일입니다.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>샌드박스 프로파일 예시

애플리케이션을 **특정 샌드박스 프로파일**로 시작하려면 다음을 사용할 수 있습니다.

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> 참고로, **Windows**에서 실행되는 **Apple이 작성한** **소프트웨어**에는 애플리케이션 샌드박싱과 같은 **추가 보안 조치가 없습니다**.

우회 사례:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (샌드박스 외부에 이름이 `~$`로 시작하는 파일을 쓸 수 있습니다).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>샌드박스 추적

#### <span class="translation-source-anchor" id="via-profile"></span>프로파일을 통한 방법

작업을 확인할 때마다 샌드박스가 수행하는 모든 검사를 추적할 수 있습니다. 그러려면 다음 프로파일을 만들면 됩니다.

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

그런 다음 해당 프로파일을 사용해 명령을 실행하면 됩니다.

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

`/tmp/trace.out`에서 샌드박스 검사가 호출될 때마다 수행된 각 검사를 확인할 수 있습니다(따라서 중복 항목이 많이 나타납니다).

**`-t`** 매개변수를 사용해 샌드박스를 추적할 수도 있습니다. `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>API를 통한 방법

`libsystem_sandbox.dylib`에서 내보내는 함수 `sandbox_set_trace_path`를 사용하면 샌드박스 검사 결과를 기록할 추적 파일 이름을 지정할 수 있습니다.\
`sandbox_vtrace_enable()`을 호출한 다음 `sandbox_vtrace_report()`를 호출해 버퍼에서 오류 로그를 가져오는 방식으로도 비슷한 작업을 할 수 있습니다.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>샌드박스 검사

`libsandbox.dylib`는 sandbox_inspect_pid라는 함수를 내보내며, 이 함수는 확장 기능을 포함한 프로세스 샌드박스 상태 목록을 제공합니다. 하지만 플랫폼 바이너리만 이 함수를 사용할 수 있습니다.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>macOS 및 iOS 샌드박스 프로파일

macOS는 시스템 샌드박스 프로파일을 **/usr/share/sandbox/** 와 **/System/Library/Sandbox/Profiles** 두 위치에 저장합니다.

타사 애플리케이션에 _**com.apple.security.app-sandbox**_ 권한이 있으면 시스템은 해당 프로세스에 **/System/Library/Sandbox/Profiles/application.sb** 프로파일을 적용합니다.

iOS에서 기본 프로필은 **container**라고 하며, SBPL 텍스트 표현은 제공되지 않습니다. 메모리에서 이 샌드박스는 샌드박스의 각 권한에 대해 허용/거부 이진 트리로 표현됩니다.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>App Store 앱의 사용자 지정 SBPL

기업은 기본 프로필 대신 **사용자 지정 샌드박스 프로필을 사용하여** 앱을 실행할 수 있습니다. 이 경우 Apple의 승인이 필요한 권한 **`com.apple.security.temporary-exception.sbpl`** 을 사용해야 합니다.

이 권한의 정의는 **`/System/Library/Sandbox/Profiles/application.sb:`** 에서 확인할 수 있습니다.

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

이렇게 하면 이 권한 뒤의 문자열이 샌드박스 프로필로 **평가됩니다** .

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>샌드박스 프로필 컴파일 및 디컴파일

**`sandbox-exec`** 도구는 `libsandbox.dylib`의 `sandbox_compile_*` 함수를 사용합니다. 주요 내보내기 함수는 다음과 같습니다. `sandbox_compile_file`(파일 경로를 받으며 매개변수는 `-f`), `sandbox_compile_string`(문자열을 받으며 매개변수는 `-p`), `sandbox_compile_name`(컨테이너 이름을 받으며 매개변수는 `-n`), `sandbox_compile_entitlements`(entitlements plist를 받음).

이 리버스 엔지니어링된 [**오픈 소스 도구 sandbox-exec 버전**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c)을 사용하면 **`sandbox-exec`** 가 컴파일된 샌드박스 프로필을 파일에 기록하게 할 수 있습니다.

또한 프로세스를 컨테이너 안에 격리하려면 `sandbox_spawnattrs_set[container/profilename]`을 호출하고 컨테이너나 기존 프로필을 전달할 수 있습니다.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>샌드박스 디버깅 및 우회

커널이 처음부터 프로세스를 샌드박스 처리하는 iOS와 달리, macOS에서는 **프로세스가 직접 샌드박스 참여를 선택해야 합니다**. 즉, macOS의 프로세스는 샌드박스에 진입하기로 직접 선택할 때까지 제한되지 않습니다. 다만 App Store 앱은 항상 샌드박스 처리됩니다.

다음 권한이 있으면 사용자 공간에서 프로세스가 시작될 때 자동으로 샌드박스 처리됩니다: `com.apple.security.app-sandbox`. 이 과정에 대한 자세한 설명은 다음을 참조하세요.


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**샌드박스 확장**

확장을 사용하면 객체에 추가 권한을 부여할 수 있으며, 다음 함수 중 하나를 호출하여 부여합니다.

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

확장은 프로세스 자격 증명에서 접근할 수 있는 두 번째 MACF 레이블 슬롯에 저장됩니다. 다음 **`sbtool`** 을 사용하면 이 정보에 접근할 수 있습니다.

확장은 일반적으로 허용된 프로세스가 부여합니다. 예를 들어 프로세스가 사진에 접근하려 했고 XPC 메시지에서 허용되면 `tccd`가 `com.apple.tcc.kTCCServicePhotos`의 확장 토큰을 부여합니다. 그런 다음 프로세스는 확장 토큰을 사용해 이를 자신의 프로세스에 추가해야 합니다.\
확장 토큰은 부여된 권한을 인코딩하는 긴 16진수 문자열입니다. 하지만 허용된 PID가 하드코딩되어 있지 않으므로, 토큰에 접근할 수 있는 프로세스라면 누구나 이를 **여러 프로세스에서 사용할 수 있습니다**.

확장은 권한(entitlement)과도 밀접한 관련이 있으므로 특정 권한이 있으면 특정 확장이 자동으로 부여될 수 있습니다.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**PID 권한 확인**

[**이 자료에 따르면**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), **`sandbox_check`** 함수(`__mac_syscall`임)는 특정 PID에서 샌드박스가 **작업을 허용하는지 여부**를 확인할 수 있습니다. 감사 토큰 또는 고유 ID를 기준으로 확인할 수도 있습니다.<sup>[[8]](#references)</sup>

[**tool sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c)([여기에서 컴파일된 버전](https://newosxbook.com/articles/hitsb.html) 찾기)를 사용하면 PID가 특정 작업을 수행할 수 있는지 확인할 수 있습니다:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[일시]중지 해제

`sandbox_suspend` 및 `sandbox_unsuspend` 함수를 `libsystem_sandbox.dylib`에서 호출하여 샌드박스를 일시 중지하거나 다시 활성화할 수도 있습니다.

일시 중지 함수를 호출하려면 호출 권한을 부여하기 위해 다음과 같은 일부 엔타이틀먼트를 확인한다는 점에 유의하세요:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

이 시스템 호출(#381)은 첫 번째 인수로 모듈을 지정하는 문자열을 받고, 두 번째 인수로 실행할 함수를 지정하는 코드를 받습니다. 세 번째 인수는 실행되는 함수에 따라 달라집니다.<sup>[[2]](#references)</sup>

`___sandbox_ms` 함수 호출은 첫 번째 인수로 `"Sandbox"`를 지정하여 `mac_syscall`을 래핑합니다. `___sandbox_msp`가 `mac_set_proc`(#387)의 래퍼인 것과 같습니다. 그런 다음 `___sandbox_ms`에서 지원하는 일부 코드를 다음 표에서 확인할 수 있습니다:

- **set_profile (#0)**: 컴파일된 프로필 또는 이름이 지정된 프로필을 프로세스에 적용합니다.
- **platform_policy (#1)**: 플랫폼별 정책 검사를 적용합니다(macOS와 iOS 간에 차이가 있음).
- **check_sandbox (#2)**: 특정 샌드박스 작업을 수동으로 검사합니다.
- **note (#3)**: 샌드박스에 주석을 추가합니다.
- **container (#4)**: 샌드박스에 주석을 첨부합니다. 일반적으로 디버깅이나 식별을 위해 사용합니다.
- **extension_issue (#5)**: 프로세스에 사용할 새 확장 프로그램을 생성합니다.
- **extension_consume (#6)**: 지정된 확장 프로그램을 사용합니다.
- **extension_release (#7)**: 사용된 확장 프로그램에 연결된 메모리를 해제합니다.
- **extension_update_file (#8)**: 샌드박스 내 기존 파일 확장 프로그램의 매개변수를 수정합니다.
- **extension_twiddle (#9)**: 기존 파일 확장 프로그램(예: TextEdit, rtf, rtfd)을 조정하거나 수정합니다.
- **suspend (#10)**: 모든 샌드박스 검사를 일시적으로 중지합니다(적절한 엔타이틀먼트 필요).
- **unsuspend (#11)**: 이전에 일시 중지된 모든 샌드박스 검사를 다시 시작합니다.
- **passthrough_access (#12)**: 샌드박스 검사를 우회하여 리소스에 직접 통과 접근을 허용합니다.
- **set_container_path (#13)**: (iOS 전용) 앱 그룹 또는 서명 ID의 컨테이너 경로를 설정합니다.
- **container_map (#14)**: (iOS 전용) `containermanagerd`에서 컨테이너 경로를 가져옵니다.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) 샌드박스에서 사용자 모드 메타데이터를 설정합니다.
- **inspect (#16)**: 샌드박스 처리된 프로세스에 대한 디버그 정보를 제공합니다.
- **dump (#18)**: (macOS 11) 분석을 위해 샌드박스의 현재 프로필을 덤프합니다.
- **vtrace (#19)**: 모니터링 또는 디버깅을 위해 샌드박스 작업을 추적합니다.
- **builtin_profile_deactivate (#20)**: (macOS < 11) 지정된 프로파일(예: `pe_i_can_has_debugger`)을 비활성화합니다.
- **check_bulk (#21)**: 한 번의 호출로 여러 `sandbox_check` 작업을 수행합니다.
- **reference_retain_by_audit_token (#28)**: 샌드박스 검사에 사용할 감사 토큰의 참조를 생성합니다.
- **reference_release (#29)**: 이전에 보유한 감사 토큰 참조를 해제합니다.
- **rootless_allows_task_for_pid (#30)**: `task_for_pid`가 허용되는지 확인합니다(`csr` 검사와 유사).
- **rootless_whitelist_push (#31)**: (macOS) 시스템 무결성 보호(SIP) 매니페스트 파일을 적용합니다.
- **rootless_whitelist_check (preflight) (#32)**: 실행 전에 SIP 매니페스트 파일을 확인합니다.
- **rootless_protected_volume (#33)**: (macOS) 디스크 또는 파티션에 SIP 보호를 적용합니다.
- **rootless_mkdir_protected (#34)**: 디렉터리 생성 과정에 SIP/DataVault 보호를 적용합니다.

## Sandbox.kext

iOS에서는 커널 확장에 **모든 프로파일이 하드코딩되어** `__TEXT.__const` 세그먼트 안에 저장되므로 프로파일이 수정되지 않습니다. 다음은 커널 확장의 몇 가지 흥미로운 함수입니다.

- **`hook_policy_init`**: `mpo_policy_init`에 후크를 설치하며 `mac_policy_register` 이후에 호출됩니다. 샌드박스의 초기화 작업 대부분을 수행하며 SIP도 초기화합니다.
- **`hook_policy_initbsd`**: `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` 및 `security.mac.sandbox.debug_mode`를 등록해 sysctl 인터페이스를 설정합니다(`PE_i_can_has_debugger`로 부팅한 경우).
- **`hook_policy_syscall`**: 첫 번째 인수로 "Sandbox"를, 두 번째 인수로 작업을 나타내는 코드를 전달하는 `mac_syscall`에 의해 호출됩니다. switch 문을 사용해 요청된 코드에 따라 실행할 코드를 찾습니다.

### <span class="translation-source-anchor" id="macf-hooks"></span>MACF 후크

**`Sandbox.kext`** 는 MACF를 통해 100개가 넘는 후크를 사용합니다. 대부분의 후크는 작업 수행을 허용하는 몇 가지 간단한 조건만 확인하며, 그렇지 않으면 **`cred_sb_evalutate`** 를 호출해 MACF의 **자격 증명** , 수행할 **작업**에 해당하는 번호, 그리고 출력을 위한 **버퍼**를 전달합니다.<sup>[[1]](#references)</sup>

좋은 예로 **`_mpo_file_check_mmap`** 함수가 있습니다. 이 함수는 **`mmap`** 에 후크를 설치하고 새 메모리가 쓰기 가능한 상태가 될지 확인하기 시작합니다(쓰기가 불가능하면 실행을 허용합니다). 그런 다음 해당 메모리가 dyld 공유 캐시에 사용되는지 확인하고, 그렇다면 실행을 허용합니다. 마지막으로 추가적인 허용 여부 검사를 위해 **`sb_evaluate_internal`** (또는 그 래퍼 중 하나)을 호출합니다.

또한 샌드박스가 사용하는 100개가 넘는 후크 중 특히 흥미로운 후크가 세 가지 있습니다.

- `mpo_proc_check_for`: 필요한 경우 프로파일을 적용합니다. 이전에 적용되지 않은 경우에만 적용합니다.
- `mpo_vnode_check_exec`: 프로세스가 해당 바이너리를 로드할 때 호출되며, 프로파일을 검사하고 SUID/SGID 실행을 금지하는 검사도 수행합니다.
- `mpo_cred_label_update_execve`: 레이블이 할당될 때 호출됩니다. 바이너리가 완전히 로드되었지만 아직 실행되기 전 호출되므로 가장 긴 함수입니다. 샌드박스 객체 생성, kauth 자격 증명에 샌드박스 구조체 연결, Mach 포트에 대한 액세스 제거 등의 작업을 수행합니다...

**`_cred_sb_evalutate`** 는 **`sb_evaluate_internal`** 을 래핑하며, 이 함수는 전달된 자격 증명을 가져온 다음 **`eval`** 함수를 사용해 평가를 수행합니다. 이 함수는 일반적으로 모든 프로세스에 기본적으로 적용되는 **플랫폼 프로파일**을 평가한 다음 **특정 프로세스 프로파일**을 평가합니다. 플랫폼 프로파일은 macOS에서 **SIP**의 주요 구성 요소 중 하나입니다.

## Sandboxd

Sandbox에는 XPC Mach 서비스 `com.apple.sandboxd`를 노출하고 특수 포트 14(`HOST_SEATBELT_PORT`)를 바인딩하는 사용자 데몬도 실행됩니다. 커널 확장 프로그램은 이 포트를 사용해 데몬과 통신합니다. 데몬은 MIG를 사용해 일부 함수를 노출합니다.

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [XNU — `security/mac_policy.h` (Sandbox kext가 등록하는 MACF 후크)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, `__sandbox_ms`의 배후에 있는 진입점)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [`sandbox_init(3)` 매뉴얼 페이지](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple 개발자 — 앱 샌드박스](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Apple 샌드박스 가이드 v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Mac 샌드박스 탈출](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Office365 macOS 샌드박스 탈출](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Apple 샌드박스: 수렁 속으로 더 깊이 - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
