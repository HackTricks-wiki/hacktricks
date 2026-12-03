# <span class="translation-source-anchor" id="macos-security-protections"></span>macOS 보안 보호 기능

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Gatekeeper는 일반적으로 **Quarantine + Gatekeeper + XProtect**의 조합을 가리키는 말로 사용됩니다. 이 세 가지 macOS 보안 모듈은 **다운로드한 잠재적으로 악성인 소프트웨어를 사용자가 실행하지 못하도록** 합니다.

자세한 정보:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>프로세스 제한

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - 시스템 무결성 보호


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>샌드박스

macOS 샌드박스는 샌드박스에서 실행되는 애플리케이션이 **수행할 수 있는 동작을 제한**하며, 그 기준은 앱이 사용하는 샌드박스 프로필에 **허용된 동작으로 지정된 항목**입니다. 이를 통해 **애플리케이션이 예상된 리소스에만 접근하도록** 할 수 있습니다.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **투명성, 동의 및 제어**

**TCC(투명성, 동의 및 제어)** 는 보안 프레임워크입니다. 이 프레임워크는 특히 민감한 기능에 대한 애플리케이션의 접근을 규제하여 **권한을 관리**하도록 설계되었습니다. 여기에는 **위치 서비스, 연락처, 사진, 마이크, 카메라, 손쉬운 사용 및 전체 디스크 접근**과 같은 항목이 포함됩니다. TCC는 앱이 명시적인 사용자 동의를 받은 후에만 이러한 기능에 접근하도록 하여 개인정보 보호와 개인 데이터에 대한 제어를 강화합니다.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>실행/환경 제약 및 신뢰 캐시

macOS의 실행 제약은 프로세스를 **시작하는 방식을 규제**하는 보안 기능입니다. 프로세스를 **누가 실행할 수 있는지** , **어떻게**, **어디에서** 실행할 수 있는지를 정의합니다. macOS Ventura에서 도입된 이 기능은 시스템 바이너리를 **신뢰 캐시** 내 제약 범주로 분류합니다. 각 실행 바이너리에는 **규칙**이 설정되어 있으며, 여기에는 **실행**과 관련한 **자체**, **부모**, **책임자** 제약 조건이 포함됩니다. macOS Sonoma에서는 이 기능이 타사 앱으로 확대되어 **환경** 제약으로 적용됩니다. 이러한 기능은 프로세스 실행 조건을 관리하여 잠재적인 시스템 악용을 완화하는 데 도움이 됩니다.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - 맬웨어 제거 도구

맬웨어 제거 도구(MRT)는 macOS 보안 인프라의 또 다른 구성 요소입니다. 이름에서 알 수 있듯이 MRT의 주요 기능은 **감염된 시스템에서 알려진 맬웨어를 제거하는 것**입니다.

Mac에서 맬웨어가 탐지되면(XProtect에 의해 탐지되거나 다른 방식으로 탐지된 경우 모두), MRT를 사용해 **맬웨어를 자동으로 제거**할 수 있습니다. MRT는 백그라운드에서 조용히 작동하며, 일반적으로 시스템이 업데이트될 때나 새로운 맬웨어 정의가 다운로드될 때 실행됩니다(MRT가 맬웨어를 탐지하는 데 사용하는 규칙은 바이너리 안에 있는 것으로 보입니다).

XProtect와 MRT는 모두 macOS 보안 조치의 일부이지만, 서로 다른 기능을 수행합니다:

- **XProtect**는 예방 도구입니다. (특정 애플리케이션을 통해) 파일이 다운로드될 때 **파일을 검사하고** , 알려진 유형의 맬웨어를 탐지하면 **파일이 열리지 않도록 차단**하여 맬웨어가 애초에 시스템을 감염시키지 못하게 합니다.
- 반면 **MRT**는 **대응 도구**입니다. 시스템에서 맬웨어가 탐지된 후 작동하며, 문제를 일으킨 소프트웨어를 제거해 시스템을 정리하는 것을 목표로 합니다.

MRT 애플리케이션은 **`/Library/Apple/System/Library/CoreServices/MRT.app`** 에 있습니다.

## <span class="translation-source-anchor" id="background-tasks-management"></span>백그라운드 작업 관리

이제 **macOS**는 도구가 잘 알려진 **코드 실행 지속 기법** (로그인 항목, 데몬 등)을 사용할 때마다 **알림을 표시**하므로, 사용자는 **어떤 소프트웨어가 지속적으로 실행되는지** 더 잘 알 수 있습니다.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

이 기능은 `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd`에 있는 **데몬**과 `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>에 있는 **에이전트**를 통해 실행됩니다.

**`backgroundtaskmanagementd`** 는 FSEvents를 **가져오고** 해당 이벤트의 **핸들러**를 생성해, 무언가가 지속 실행 폴더에 설치된 사실을 파악합니다.<sup>[[1]](#references)</sup>

또한 Apple이 관리하는, 지속 실행되는 것으로 알려진 **애플리케이션**이 담긴 plist 파일이 다음 위치에 있습니다: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>열거

Apple의 CLI 도구를 실행하면 구성된 백그라운드 항목을 **모두 열거**할 수 있습니다:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

또한 [**DumpBTM**](https://github.com/objective-see/DumpBTM)으로도 이 정보를 확인할 수 있습니다.<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

이 정보는 **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** 에 저장되며, 터미널에 FDA 권한이 필요합니다.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>BTM 조작하기

새 지속 실행 항목이 발견되면 **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** 유형의 이벤트가 발생합니다. 따라서 이 **이벤트**가 전송되지 않도록 **막거나** , **에이전트가 사용자에게 알리지 못하게** 하는 방법은 공격자가 BTM을 _**우회**_ 하는 데 도움이 됩니다.<sup>[[1]](#references)</sup>

- **데이터베이스 재설정**: 다음 명령을 실행하면 데이터베이스가 재설정됩니다(처음부터 다시 생성되어야 합니다). 하지만 이렇게 하면 시스템을 재부팅할 때까지 **새로운 지속 실행 알림이 표시되지 않습니다**.<sup>[[1]](#references)</sup>
  - **root** 권한이 필요합니다.

```bash
# Reset the database
sfltool resettbtm
```

- **에이전트 중지**: 에이전트에 중지 신호를 보내 새 탐지 항목이 발견되어도 **사용자에게 알리지 않도록** 할 수 있습니다.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **버그**: **지속 실행 항목을 만든 프로세스가 직후 종료되면**, 데몬은 해당 프로세스에 대한 **정보를 가져오려다가** **실패하고**, 새 항목이 지속 실행 중임을 나타내는 **이벤트를 전송할 수 없습니다** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [OBTS v6.0: "macOS 백그라운드 작업 관리의 실체와 우회 방법" - Patrick Wardle & Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [새로운 (개발자) 도구: "DumpBTM" - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Mac에서 로그인 항목 및 백그라운드 작업 관리하기 - Apple 플랫폼 배포](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
