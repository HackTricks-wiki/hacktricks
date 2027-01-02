# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>macOS 보안 및 권한 상승

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>macOS 기초

macOS에 익숙하지 않다면 아래에 나열된 기초 내용과 사고 대응, 악성 코드 분석 및 명령어 참고 자료부터 살펴보세요.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- macOS의 특수 **파일 및 권한:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- 일반적인 macOS **사용자**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **커널**의 **아키텍처**


{{#ref}}
mac-os-architecture/
{{#endref}}

- 일반적인 macOS **네트워크 서비스 및 프로토콜**


{{#ref}}
macos-protocols.md
{{#endref}}

- **오픈 소스 macOS:** [Apple 오픈 소스](https://opensource.apple.com/)에서 [릴리스 카탈로그](https://opensource.apple.com/releases/)를 통해 공개된 운영 체제 구성 요소로 연결합니다. 이전 `/source/...` URL 대신 카탈로그의 GitHub 링크를 사용해 소스 코드를 살펴보세요.<sup>[[6]](#references)</sup>
  - [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS)에서 macOS 릴리스 태그를 선택하고, 해당 릴리스에 공개된 소스를 확인하려면 구성 요소의 고정된 서브모듈을 따라가세요. 구성 요소의 `main` 브랜치가 해당 릴리스와 일치한다고 가정하지 마세요.<sup>[[7]](#references)</sup>
  - [dyld](https://github.com/apple-oss-distributions/dyld)와 같은 개별 구성 요소의 경우 **태그**에서 버전을 선택하고 **tar.gz** 또는 **zip** 스냅샷을 다운로드하세요(예: [dyld-852.2 소스 아카이브](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> [XNU 커널 아키텍처](mac-os-architecture/)도 참고하세요.

### macOS MDM

기업 환경에서는 macOS 시스템을 모바일 기기 관리(MDM)로 관리하는 경우가 많습니다. 따라서 공격자 관점에서 MDM의 작동 방식을 이해하는 것이 유용합니다.


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS - 검사, 디버깅 및 퍼징


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>macOS 보안 보호 기능


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>공격 표면

### <span class="translation-source-anchor" id="file-permissions"></span>파일 권한

사용자가 제어할 수 있는 파일을 **root 권한으로 실행되는 프로세스가 기록하면** , 사용자는 이를 악용해 **권한을 상승시킬** 수 있습니다.\
이는 다음과 같은 상황에서 발생할 수 있습니다:

- 사용자가 이미 파일을 만들었음(파일 소유자가 사용자임)
- 그룹 권한으로 사용자가 파일을 쓸 수 있음
- 사용자 소유 디렉터리 안에 파일이 있음(사용자가 파일을 만들 수 있음)
- root 소유 디렉터리 안에 파일이 있지만 그룹 권한으로 사용자가 디렉터리에 쓸 수 있음(사용자가 파일을 만들 수 있음)

root가 **사용할** **파일을 만들** 수 있으면, 사용자는 그 파일의 **내용을 이용해 이득을 취하거나** 파일이 다른 위치를 가리키도록 **심볼릭 링크/하드 링크**를 만들 수도 있습니다.

이러한 유형의 취약점에서는 취약한 `.pkg` 설치 프로그램을 **확인하는 것도 잊지 마세요**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>파일 확장자 및 URL 스킴 앱 핸들러

파일 확장자 또는 URL 스킴에 등록된 예상치 못한 애플리케이션은 유용한 공격 표면이나 핸들러 하이재킹 기회를 노출할 수 있습니다.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>macOS TCC / SIP 권한 상승

macOS에서는 **애플리케이션과 바이너리에 폴더나 설정에 접근할 수 있는 권한**이 부여되어 다른 애플리케이션보다 더 높은 권한을 가질 수 있습니다.

따라서 macOS 시스템을 성공적으로 침해하려는 공격자는 **TCC 권한을 상승**시켜야 합니다(필요에 따라 **SIP를 우회**할 수도 있습니다).

이러한 권한은 일반적으로 코드 서명 **엔타이틀먼트**를 통해 부여되거나, 사용자가 승인하고 **TCC 데이터베이스**에 기록된 접근 권한을 통해 부여됩니다. 보호 및 실행 체인에 따라 일부 권한은 상위 프로세스에서 상속될 수도 있습니다.<sup>[[5]](#references)</sup>

다음 링크에서 [**TCC 권한을 상승**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses)시키고, [**TCC를 우회**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html)하는 방법을 살펴보고, 과거에 [**SIP가 우회된 방식**](macos-security-protections/macos-sip.md#sip-bypasses)도 알아보세요.

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>macOS의 전통적인 권한 상승

레드팀 관점에서 루트 권한으로 상승하는 것도 중요한 목표입니다. 다음 페이지에서 일반적인 접근 방식을 다룹니다:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>macOS 규정 준수

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>참고 자료

- [1] [OS X 인시던트 대응: 스크립팅 및 분석](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Mac 악성코드 분석의 기술, 1권 - 분석](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - macOS/Linux/Windows 명령 및 보안 도구](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - macOS 보안 리소스](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - macOS 로컬 보안: 샌드박스 탈출 및 TCC 우회(YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple 오픈 소스 - 릴리스](https://opensource.apple.com/releases/)
- [7] [Apple 오픈 소스 - macOS 배포](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Apple 오픈 소스 - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [GitHub 문서 - 소스 코드 아카이브 다운로드](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
