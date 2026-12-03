# <span class="translation-source-anchor" id="macos-file-extension--url-scheme-app-handlers"></span>macOS 파일 확장자 및 URL 스킴 앱 처리기

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="launchservices-database"></span>LaunchServices 데이터베이스

macOS에 설치된 모든 애플리케이션의 데이터베이스로, 각 설치된 애플리케이션이 지원하는 **URL 스킴**, **문서 유형**, **UTI**, 기본 처리기 등의 정보를 조회할 수 있습니다.

다음 명령으로 이 데이터베이스를 덤프할 수 있습니다.

```
/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister -dump
```

또는 [**lsdtrip**](https://newosxbook.com/tools/lsdtrip.html) 도구를 사용할 수 있습니다.

**`/usr/libexec/lsd`** 는 데이터베이스의 핵심입니다. `.lsd.installation`, `.lsd.open`, `.lsd.openurl` 등 **여러 XPC 서비스**를 제공합니다. 하지만 노출된 XPC 기능을 사용하려면 애플리케이션에 **일부 권한이 필요합니다** . 예를 들어 MIME 유형이나 URL 스킴의 기본 앱 등을 변경하려면 `.launchservices.changedefaulthandler` 또는 `.launchservices.changeurlschemehandler` 권한이 필요합니다.

**`/System/Library/CoreServices/launchservicesd`** 는 `com.apple.coreservices.launchservicesd` 서비스를 제공하며, 실행 중인 애플리케이션 정보를 조회하는 데 사용할 수 있습니다. 시스템 도구 **`/usr/bin/lsappinfo`** 또는 [**lsdtrip**](https://newosxbook.com/tools/lsdtrip.html)으로 조회할 수 있습니다.

운영자 관점에서 다음과 같은 **두 가지 유용한 보기**가 있다는 점을 기억하세요.

- LaunchServices / `lsd`가 관리하는 **등록 데이터베이스** (`.csstore` 파일에 저장됨).
- `LSHandlers` 배열의 `~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist`에 저장된 **사용자별 유효 기본값** .

이 구분은 중요합니다. 애플리케이션이 유형이나 스킴을 처리할 수 있도록 **등록**되어 있더라도, **현재 기본값**은 다른 번들 ID일 수 있습니다.

최신 macOS 릴리스에서는 등록 대상 검색이 `/Applications`에만 국한되지 않습니다. Spotlight에서 표시되고 접근할 수 있는 다른 폴더의 앱과 마운트된 공유 볼륨의 앱도 레지스트리에 포함될 수 있습니다. 따라서 문제를 조사할 때는 `lsregister -dump`에서 `path`와 볼륨 정보를 보존하고, 앱 번들이 검색 가능한 상태로 남아 있는 동안에는 등록 해제가 지속된다고 가정하지 마세요.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>파일 확장자 및 URL 스킴 앱 핸들러

다음 명령은 확장자별로 파일을 열 수 있는 애플리케이션을 찾는 데 유용합니다.

```bash
/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister -dump | grep -E "path:|bindings:|name:"
```

또는 [**SwiftDefaultApps**](https://github.com/Lord-Kamina/SwiftDefaultApps)와 같은 도구를 사용하세요.

```bash
./swda getSchemes #Get all the available schemes
./swda getApps #Get all the apps declared
./swda getUTIs #Get all the UTIs
./swda getHandler --URL ftp #Get ftp handler
```

다음 명령으로 애플리케이션이 지원하는 확장자도 확인할 수 있습니다.

```bash
cd /Applications/Safari.app/Contents
grep -A3 CFBundleTypeExtensions Info.plist  | grep string
				<string>css</string>
				<string>pdf</string>
				<string>webarchive</string>
				<string>webbookmark</string>
				<string>webhistory</string>
				<string>webloc</string>
				<string>download</string>
				<string>safariextz</string>
				<string>gif</string>
				<string>html</string>
				<string>htm</string>
				<string>js</string>
				<string>jpg</string>
				<string>jpeg</string>
				<string>jp2</string>
				<string>txt</string>
				<string>text</string>
				<string>png</string>
				<string>tiff</string>
				<string>tif</string>
				<string>url</string>
				<string>ico</string>
				<string>xhtml</string>
				<string>xht</string>
				<string>xml</string>
				<string>xbl</string>
				<string>svg</string>
```

## <span class="translation-source-anchor" id="enumerating-effective-handlers"></span>유효 처리기 열거

**현재 사용자의 기본값**을 확인할 때 가장 유용한 파일은 대개 다음과 같습니다.

```bash
~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist
```

여기서 **URL 스킴** 처리기를 덤프하려면 다음과 같이 합니다.

```bash
plutil -extract LSHandlers json -o - ~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist |
  jq '.[] | select(.LSHandlerURLScheme != null) |
      {scheme: .LSHandlerURLScheme, handler: (.LSHandlerRoleAll // .LSHandlerRoleViewer // .LSHandlerRoleEditor)}'
```

**콘텐츠 유형 / UTI** 처리기를 덤프하려면 다음과 같이 합니다.

```bash
plutil -extract LSHandlers json -o - ~/Library/Preferences/com.apple.LaunchServices/com.apple.launchservices.secure.plist |
  jq '.[] | select(.LSHandlerContentType != null) |
      {uti: .LSHandlerContentType, handler: (.LSHandlerRoleAll // .LSHandlerRoleViewer // .LSHandlerRoleEditor)}'
```

샘플 파일의 UTI 계층을 확인하려면 다음과 같이 합니다.

```bash
mdls -name kMDItemContentType -name kMDItemContentTypeTree ./sample.pdf
```

기본값을 조회하거나 변경할 때 더 친숙한 CLI를 원한다면:

```bash
# Classic tool
# https://github.com/moretension/duti
duti -x jpg                    # Show current default for extension
duti -s com.apple.Safari public.html all
duti -s com.apple.Finder ftp   # Set default for ftp://

# Newer tool
# https://github.com/jackchuka/dutix
dutix targets show public.html
dutix targets show ftp
dutix apps show Safari
```

### <span class="translation-source-anchor" id="per-file-open-with-overrides"></span>파일별 `Open With` 재정의

핸들러 확인 과정에는 **파일별** 계층도 있습니다. 파일의 UTI와 사용자의 전역 기본값을 확인하기 전에 LaunchServices는 `com.apple.LaunchServices.OpenWith` 확장 속성을 확인합니다. Finder는 파일 하나에 대해 **항상 다음으로 열기**를 선택하면 이 속성을 만들며, 값은 애플리케이션 경로, 번들 식별자, 버전 선택자가 포함된 바이너리 속성 목록입니다.<sup>[[3]](#references)</sup>

파일 확장자를 신뢰하지 않고 이를 검사하고 디코딩합니다:

```bash
xattr -px com.apple.LaunchServices.OpenWith ./suspicious.doc | xxd -r -p | plutil -p -
```

이 기능은 `duti`, `dutix` 또는 `LSHandlers`에 정상적인 전역 기본값이 표시되는데도 특정 미끼 파일이 예상치 못한 애플리케이션으로 열릴 때 유용합니다. 통제된 실험 환경에서는 Finder에서 설정한 파일로부터 정확한 불투명 값을 복사할 수 있으며, 이 값을 삭제하면 일반적인 유형 기반 확인이 복원됩니다:

```bash
# Clone an existing per-file association
value="$(xattr -px com.apple.LaunchServices.OpenWith ./seed.doc | tr -d '[:space:]')"
xattr -wx com.apple.LaunchServices.OpenWith "$value" ./test.doc

# Remove the override
xattr -d com.apple.LaunchServices.OpenWith ./test.doc
```

## <span class="translation-source-anchor" id="interesting-infoplist-keys"></span>살펴볼 만한 Info.plist 키

애플리케이션 번들을 분석할 때 가장 중요한 키는 다음과 같습니다:

- **`CFBundleDocumentTypes`**: 번들이 열 수 있다고 선언하는 문서 그룹입니다.
- **`LSItemContentTypes`**: 문서 유형을 UTI에 연결하는 **현대적이고 권장되는** 방식입니다.
- **`LSHandlerRank`**: LaunchServices에서 사용하는 순위(`Owner`, `Default`, `Alternate`, `None`)입니다.
- **`CFBundleURLTypes`** / **`CFBundleURLSchemes`**: 앱에서 구현하는 사용자 지정 URI 스킴입니다.
- **`UTExportedTypeDeclarations`**: 앱이 **소유하는** UTI입니다.
- **`UTImportedTypeDeclarations`**: 앱이 소유하지는 않지만 시스템에서 인식되기를 원하는 UTI입니다.

간단한 초기 분석에 유용한 명령은 다음과 같습니다:

```bash
plutil -p /Applications/Target.app/Contents/Info.plist | \
  rg 'CFBundleDocumentTypes|CFBundleURLTypes|LSItemContentTypes|LSHandlerRank|UTExportedTypeDeclarations|UTImportedTypeDeclarations'
```

미묘하지만 중요한 점은 **`LSItemContentTypes`** 가 있으면 **`CFBundleTypeExtensions`**, **`CFBundleTypeMIMETypes`** 와 같은 이전 키가 **`CFBundleTypeOSTypes`** 도 사실상 이전 버전과의 호환성을 위한 데이터라는 것입니다. 실제 핸들러 확인에서는 먼저 UTI 경로에 주목하세요.

## <span class="translation-source-anchor" id="offensive-notes"></span>공격 관점의 참고 사항

핸들러 선언이 주목할 만한지 확인하기 위해 애플리케이션을 실행할 필요는 없지만, **`.app` 번들을 만드는 것만으로는 즉시 등록되지 않습니다**. Finder는 앱을 발견하면 등록할 수 있으며, 여기에는 사용자가 해당 폴더를 탐색할 때도 포함됩니다. 시스템 부팅이나 로그인 시 또는 명시적인 등록 호출을 통해서도 등록될 수 있습니다. 선언을 테스트하기 전에 `lsregister -dump`를 확인하세요. 등록만으로 앱이 실행되거나 유효한 기본 앱이 되는 것은 아닙니다.<sup>[[5]](#references)</sup> 지속성에 필요한 조건은 [URL 스킴 및 파일 유형 핸들러](../macos-auto-start-locations.md#url-scheme--file-type-handlers-launchservices)를 참조하세요.

이는 **지속성 / 하이재킹 연구**와 **초기 액세스 공격 체인** 모두에 유용합니다:

- 악성 앱은 **드문 확장자** 또는 **사용자 지정 UTI**를 등록하고 피해자가 미끼 파일을 열 때까지 기다릴 수 있습니다.
- 악성 앱은 브라우저, Electron 앱, 오피스 문서, 채팅 클라이언트 또는 다른 보조 앱에서 접근할 수 있는 **사용자 지정 URL 스킴**을 등록할 수 있습니다.<sup>[[1]](#references)</sup>
- 특정 후보 핸들러를 테스트하는 것과 일반적인 기본 핸들러 확인을 구분하려면, LaunchServices를 통해 다음과 같이 스킴을 실행합니다. `open 'targetscheme://host/path?value=test'`, 그런 다음 `open -b com.vendor.Target 'targetscheme://host/path?value=test'`을 사용해 등록된 특정 번들을 대상으로 지정합니다. 이 방법은 수신 앱이 공격자가 제어하는 URL 구성 요소를 어떻게 검증하고 디코딩하는지 감사할 때 유용합니다.<sup>[[1]](#references)</sup>
- 앱을 빌드한 뒤 앱 번들을 수정했다면, 다음 명령으로 LaunchServices가 번들을 다시 파싱하게 할 수 있습니다.

```bash
/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/Support/lsregister -f /tmp/Evil.app
```

의심스러운 번들을 테스트할 때는 다음 사항에 특히 주의하세요.

- 흔치 않은 유형에 지정된 **`LSHandlerRank=Owner`** .
- 다양한 확장자를 등록하는 **광범위한 `CFBundleDocumentTypes`** 배열.
- 문서 또는 URI 핸들러를 통해서만 흥미로운 동작을 하는 **보조 앱/래퍼 앱** .
- 결국 LaunchServices로 전달되는 **바로가기와 유사한 파일** (`.webloc`, `.inetloc`, `.fileloc`). `.fileloc` 방식의 트릭과 관련 Gatekeeper 우회 가능성은 [이 다른 페이지](macos-security-protections/macos-fs-tricks/README.md)를 참조하세요.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="url-parameters-forwarded-into-downstream-options"></span>후속 옵션으로 전달되는 URL 매개변수

브라우저의 외부 프로토콜 확인 창은 핸들러를 여는 것만 승인할 뿐, URL 매개변수를 신뢰할 수 있게 만들지는 않습니다. 수신 앱의 URL 파서에서 라이브러리, 미디어 엔진, 보조 프로세스 또는 파일 쓰기 옵션으로 이어지는 흐름을 추적하세요. URL 필드를 후속 옵션 이름으로 바꾸는 쿼리 키 접두사를 찾아보세요. 폐기 가능한 계정에서 무해한 표식을 사용해 리터럴 구분자와 퍼센트 인코딩된 구분자를 모두 테스트하세요.<sup>[[6]](#references)</sup>

앱의 초기 파싱 결과만이 아니라 **후속 구성 요소가 실제로 허용하는 최종 옵션**을 확인하세요. 한 핸들러에서는 접두사가 붙은 쿼리 키가 mpv 입력 명령에 전달되었고, 해당 옵션을 차단해도 파일 쓰기 경로는 남아 있었습니다. 이미 알려진 위험 키 하나에만 한정하지 말고, 도달 가능한 옵션 유형을 테스트하세요.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="built-in-applescript-handler"></span>내장 `applescript://` 핸들러

`applescript://com.apple.scripteditor` URL 핸들러는 `action=new`과 URL 인코딩된 `script` 매개변수를 받습니다. 따라서 브라우저 링크를 통해 공격자가 제어하는 AppleScript가 편집기에 미리 입력된 상태로 Script Editor를 열 수 있어, 터미널에 붙여넣는 단계를 피할 수 있습니다. 이는 **자동 실행을 의미하지는 않습니다**. 브라우저에서 Script Editor를 열 것인지 확인할 수 있으며, 사용자가 스크립트를 실행해야 합니다.<sup>[[8]](#references)</sup>

최신 macOS 버전에서는 스크립트 문서 경고가 표시될 수 있으며, XProtect는 실행 시 AppleScript를 검사합니다.<sup>[[8]](#references)[[9]](#references)</sup>

평가 대상 macOS 릴리스에서 핸들러와 확인 창을 점검하려면 무해한 로컬 테스트를 사용하세요. **실행**을 클릭하기 전까지는 편집기에 내용만 입력되어야 합니다.<sup>[[8]](#references)</sup>

```bash
open 'applescript://com.apple.scripteditor?action=new&script=display%20dialog%20%22handler%20probe%22'
```

단순히 폴더를 둘러보거나 파일을 선택하는 것만으로 수동적인 코드 실행을 유도하려는 목적이라면, 전용 [Quick Look 생성기](macos-proces-abuse/macos-quicklook-generators.md) 페이지도 확인하세요. 이는 서로 다르지만 밀접하게 연관된 파일 처리기 공격 표면입니다.



## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [Objective-See - 사용자 지정 URL 스킴을 통한 원격 Mac 악용](https://objective-see.org/blog/blog_0x38.html)
- [2] [Jamf Threat Labs - 게이트 우회: macOS Gatekeeper 취약점 자세히 살펴보기](https://www.jamf.com/blog/gatekeeper-flaws-on-macos/)
- [3] [The Eclectic Light Company - macOS에서 올바른 앱으로 파일을 여는 방법](https://eclecticlight.co/2024/04/10/how-macos-opens-a-file-in-the-correct-app/)
- [4] [The Eclectic Light Company - macOS Sequoia에서 LaunchServices 제어하기](https://eclecticlight.co/2025/03/27/controlling-launchservices-in-macos-sequoia/)
- [5] [Apple - Launch Services 개념](https://developer.apple.com/library/archive/documentation/Carbon/Conceptual/LaunchServicesConcepts/LSCConcepts/LSCConcepts.html)
- [6] [stackpointer - IINA URL 스킴 명령 실행 연구](https://binary.stackpointer.re/iina-142-url-scheme-command-execution)
- [7] [IINA - URL 스킴에서 mpv 옵션을 안전하지 않게 처리하는 문제](https://github.com/iina/iina/security/advisories/GHSA-w5xh-98j7-jp5q)
- [8] [Jamf Threat Labs - ClickFix 기법, Terminal 대신 Script Editor 사용](https://www.jamf.com/blog/clickfix-macos-script-editor-atomic-stealer/)
- [9] [Apple - Terminal 및 스크립트 보호](https://support.apple.com/en-ie/guide/security/sece3b202c4b/web)
{{#include ../../banners/hacktricks-training.md}}
