# <span class="translation-source-anchor" id="macos-apple-scripts"></span>macOS AppleScript

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>AppleScript

AppleScript는 스크립트 가능한 애플리케이션에 Apple 이벤트를 보낼 수 있는 자동화 언어입니다. 관련 권한이 있으면 멀웨어가 스크립트 가능한 브라우저 탭에 JavaScript를 삽입하거나, System Events/접근성 기능을 사용해 권한 대화상자를 클릭할 수 있습니다. Apple 이벤트와 접근성은 서로 다른 TCC 서비스이며, 일반적으로 각각 사용자 승인이 필요합니다.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

`abbeycode/AppleScripts` 저장소에는 자동화 예제가 있습니다.<sup>[[7]](#references)</sup>\
AppleScript를 사용하는 멀웨어에 대한 자세한 정보는 [**여기**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)에서 확인할 수 있습니다.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>자동화 / TCC 관련 특이사항

Apple 이벤트 승인은 **방향성**이 있습니다. 즉, **소스 프로세스 -> 대상 프로세스** 쌍에 대해 확인 메시지가 표시됩니다. 사용자가 **허용**을 클릭하면 해당 항목이 초기화될 때까지 같은 소스에서 같은 대상으로 보내는 후속 요청은 허용됩니다. 테스트 중에는 `Terminal -> Finder` 또는 `Terminal -> System Events`을 한 번 허용하면, 이후 팝업 없이 해당 권한을 다시 사용할 수 있습니다.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

이는 **대상**이 **Finder**인 경우 특히 중요합니다. FDA UI에 표시되지 않더라도 Finder에는 항상 **전체 디스크 접근 권한**이 있기 때문입니다. 따라서 Finder를 자동화할 수 있는 호스트라면 무엇이든 AppleScript/JXA 프록시로 사용해 TCC로 보호되는 파일에 접근할 수 있습니다.<sup>[[1]](#references)</sup> 일반적인 Finder 및 System Events 페이로드는 이미 [기본 TCC 페이지](../README.md)와 [Apple 이벤트 페이지](../macos-apple-events.md)에 문서화되어 있습니다.

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>최신 공격 기법

`/usr/bin/osascript`는 가장 눈에 띄는 진입점일 뿐입니다. AppleScript와 JXA는 **Mach-O 바이너리**에서도 **`NSAppleScript`** / **`OSAScript`** 를 통해 실행할 수 있습니다. 이는 탐지를 회피하는 데도, 이미 유용한 TCC 권한을 가진 호스트 안에서 실행하는 데도 도움이 됩니다.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Apple 이벤트를 직접 보내는 사용자 지정 헬퍼를 빌드하는 경우, **정식 앱 식별 정보**를 부여하면 테스트와 운영의 신뢰성이 훨씬 높아집니다. 실제로는 `Info.plist`와 `CFBundleIdentifier`이 포함된 `NSAppleEventsUsageDescription`를 넣고, 바이너리에 서명한 다음 `com.apple.security.automation.apple-events` 권한을 부여해야 합니다. 그렇지 않으면 Apple 이벤트 확인 메시지가 흔히 **상위 호스트** (예: `Terminal`)에 귀속되거나, `NSAppleScript` 실행이 설명하기 어려운 `-1750` / `errOSASystemError` 오류와 함께 실패합니다.<sup>[[2]](#references)</sup>

AppleScript는 컴파일된 형식으로 저장할 수 있으며, 일반적으로 `osadecompile`로 디컴파일할 수 있습니다.

그러나 이러한 스크립트는 "내보내기..." 옵션을 통해 **"읽기 전용"으로 내보낼 수도 있습니다** .

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

이 경우 `osadecompile`은 일반 소스 코드를 복구하지 못하지만, 바이트 코드와 Apple 이벤트 용어는 여전히 분석할 수 있습니다.

SentinelOne의 실행 전용 스크립트 연구에서는 이러한 제한에도 구조를 복구하는 방법을 설명합니다. `applescript-disassembler`와 `aevt_decompile`을 사용하면 컴파일된 스크립트와 Apple 이벤트 데이터를 살펴볼 수 있습니다.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [실수와 의도에 의한 macOS TCC 사용자 개인정보 보호 기능 우회](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [macOS CLI 도구에서 AppleScript 작동시키기: 문서화되지 않은 부분](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [공격자가 AppleScript를 사용해 macOS를 공격하는 방법](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | 악성 실행 전용 AppleScript 리버스 엔지니어링의 모험](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/AppleScripts 예제](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
